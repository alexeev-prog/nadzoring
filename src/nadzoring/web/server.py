"""Local aiohttp application serving the Nadzoring dashboard."""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
import secrets
import threading
import time
import uuid
import webbrowser
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit

from aiohttp import web

from nadzoring import __version__
from nadzoring.config import NadzoringConfig, default_history_path, load_config, resolve_config_path
from nadzoring.history import (
    Observation,
    append_observation,
    filter_history,
    history_summary,
    history_trend,
    load_history,
    utc_now,
)
from nadzoring.logger import get_logger
from nadzoring.pipeline.diff import diff_pipelines
from nadzoring.pipeline.files import parse_pipeline_text
from nadzoring.pipeline.library import template_document, template_summaries
from nadzoring.pipeline.store import (
    append_run,
    artifact_path,
    export_pipeline_text,
    get_version,
    load_runs,
    load_versions,
    prune_runs,
    save_run_artifacts,
)
from nadzoring.web.analytics import history_series, run_series, status_counts
from nadzoring.web.auth import AuthConfig, AuthError, default_auth_path, load_auth
from nadzoring.web.catalog import build_catalog, catalog_groups
from nadzoring.web.export import EXPORT_FORMATS, export_result
from nadzoring.web.logs import EventLog, default_log_path
from nadzoring.web.metrics import render_metrics
from nadzoring.web.pipelines import (
    create_pipeline,
    delete_pipeline,
    execute_pipeline,
    load_pipelines,
    pipelines_path,
    update_pipeline,
)
from nadzoring.web.alerts import (
    MAX_ALERTS,
    alerts_path,
    create_rule,
    evaluate_alerts,
    load_rules,
    save_rules,
    update_rule,
)
from nadzoring.web.backup import export_backup, import_backup
from nadzoring.web.notifications import send_telegram_message
from nadzoring.web.preferences import (
    DashboardPreferences,
    default_preferences,
    load_preferences,
    preferences_path,
    save_preferences,
    update_preferences,
    update_ui_state,
)
from nadzoring.web.reports import (
    ReportError,
    default_reports_dir,
    delete_report,
    find_report,
    generate_report,
    load_reports,
    prune_reports,
    report_file,
)
from nadzoring.web.runner import CommandResult, run_command
from nadzoring.thirdparty.config_store import load_editor_payload, save_editor_payload
from nadzoring.web.tokens import (
    ROLE_CHOICES,
    create_token,
    list_tokens,
    revoke_token,
    tokens_path,
    verify_token,
)
from nadzoring.web.widgets import (
    DEFAULT_GROUP,
    MAX_WIDGETS,
    MONITORABLE_COMMANDS,
    MonitoringWidget,
    create_widget,
    execution_values,
    extract_observations,
    load_widgets,
    monitoring_path,
    reorder_widgets,
    reset_layout,
    save_widgets,
    update_widget,
)

logger = get_logger(__name__)

_MAX_BODY: int = 1_000_000
_RECENT_RUNS: int = 50
_HISTORY_ROWS: int = 200
_SESSION_COOKIE: str = "nadzoring_session"
_PUBLIC_PATHS: frozenset[str] = frozenset({"/", "/api/health", "/api/auth/status", "/api/auth/login"})
_UNSAFE_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_ADMIN_ONLY_PREFIXES: tuple[str, ...] = (
    "/api/settings",
    "/api/tokens",
    "/api/backup",
    "/api/thirdparty",
    "/api/retention",
)
_LOGIN_WINDOW_SECONDS: float = 60.0
_LOGIN_MAX_FAILURES: int = 5
_MAX_HISTORY_HOURS: float = 8760.0
_MAX_QUERY_TEXT: int = 512
_MAX_LOGS_LIMIT: int = 1000
_MAX_SESSIONS: int = 100
_MONITOR_TICK_SECONDS: float = 1.0
_CSP: str = (
    "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; "
    "form-action 'self'; frame-src 'self'; img-src 'self' data:; font-src 'self'; "
    "style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'"
)
_REPORT_CONTENT_TYPES: dict[str, str] = {
    "html": "text/html; charset=utf-8",
    "html_table": "text/html; charset=utf-8",
    "json": "application/json; charset=utf-8",
    "csv": "text/csv; charset=utf-8",
    "markdown": "text/markdown; charset=utf-8",
}
_ARTIFACT_CONTENT_TYPES: frozenset[str] = frozenset({
    "text/plain; charset=utf-8",
    "application/json",
})


def _safe_filename_part(value: Any, fallback: str = "pipeline") -> str:
    """Sanitise a pipeline identifier for use in a download filename."""
    cleaned = "".join(character for character in str(value or "") if character.isalnum() or character in {"_", "-"})
    return cleaned[:48] or fallback


@dataclass(frozen=True)
class WebSettings:
    """Runtime settings for the dashboard.

    Attributes:
        static_dir: Directory containing the SPA assets.
        pipelines_file: JSON file storing pipelines.
        history_file: JSONL observation history.
        reports_dir: Directory containing generated reports.
        log_file: JSONL dashboard audit and activity log.
        auth_file: Optional credential store (password + TOTP).
        run_timeout: Default per-command timeout in seconds.
        session_ttl_hours: Authenticated session lifetime in hours.
        cookie_secure: Mark session cookies Secure (HTTPS deployments).
        metrics_enabled: Expose Prometheus metrics on ``/metrics``.
        metrics_token: Optional bearer token protecting ``/metrics``.
        config_file: Path to ``nadzoring.toml`` used by the thirdparty editor.
    """

    static_dir: Path
    pipelines_file: Path
    history_file: Path
    reports_dir: Path
    log_file: Path
    auth_file: Path
    run_timeout: float = 120.0
    session_ttl_hours: float = 24.0
    cookie_secure: bool = False
    metrics_enabled: bool = True
    metrics_token: str | None = None
    config_file: Path | None = None


@dataclass
class Session:
    """Server-side authenticated session."""

    username: str
    csrf_token: str
    expires_at: float


def _resolve_path(value: str | Path | None, fallback: Path) -> Path:
    """Resolve an explicit or configured path with a default fallback."""
    return Path(value).expanduser() if value else fallback


def settings_from_config(
    config: NadzoringConfig,
    *,
    auth_file: str | Path | None = None,
    reports_dir: str | Path | None = None,
    log_file: str | Path | None = None,
    session_hours: float | None = None,
    cookie_secure: bool | None = None,
) -> WebSettings:
    """Build dashboard settings from CLI overrides and ``nadzoring.toml``.

    Args:
        config: Active Nadzoring configuration.
        auth_file: Optional auth-store path override.
        reports_dir: Optional report-directory override.
        log_file: Optional event-log path override.
        session_hours: Optional session lifetime override.
        cookie_secure: Optional Secure cookie override.

    Returns:
        Resolved dashboard settings.
    """
    return WebSettings(
        static_dir=Path(__file__).parent / "static",
        pipelines_file=pipelines_path(),
        history_file=default_history_path(),
        reports_dir=_resolve_path(reports_dir or config.web_reports_dir, default_reports_dir()),
        log_file=_resolve_path(log_file or config.web_log_file, default_log_path()),
        auth_file=_resolve_path(auth_file or config.web_auth_file, default_auth_path()),
        session_ttl_hours=session_hours if session_hours is not None else config.web_session_hours,
        cookie_secure=config.web_cookie_secure if cookie_secure is None else cookie_secure,
        metrics_enabled=config.web_metrics_enabled,
        metrics_token=config.web_metrics_token,
        config_file=config.source or resolve_config_path(),
    )


def default_settings() -> WebSettings:
    """Return settings rooted at the package static directory and XDG state.

    Returns:
        Default web settings.
    """
    return settings_from_config(load_config())


def _dump(value: Any) -> str:
    """Serialise dashboard responses with a safe fallback."""
    return json.dumps(value, ensure_ascii=False, default=str)


def _json(value: Any, *, status: int = 200) -> web.Response:
    """Build a JSON response."""
    return web.json_response(value, status=status, dumps=_dump)


def _error(message: str, *, status: int = 400, headers: dict[str, str] | None = None) -> web.Response:
    """Build a JSON error response with optional headers."""
    response = web.json_response({"error": message}, status=status, dumps=_dump)
    if headers:
        response.headers.update(headers)
    return response


@web.middleware
async def error_middleware(request: web.Request, handler: Any) -> web.StreamResponse:
    """Convert expected exceptions into JSON API errors."""
    try:
        return cast(web.StreamResponse, await handler(request))
    except web.HTTPException:
        raise
    except (TypeError, ValueError) as exc:
        return _error(str(exc), status=400)
    except Exception:
        logger.exception("Unhandled web error for %s %s", request.method, request.path)
        return _error("Internal server error", status=500)


async def _body(request: web.Request) -> dict[str, Any]:
    """Read and validate a JSON object body."""
    if request.content_type != "application/json":
        raise ValueError("Request Content-Type must be application/json")
    try:
        payload = await request.json()
    except ValueError as exc:
        raise ValueError("Request body must be valid JSON") from exc
    if not isinstance(payload, dict):
        raise TypeError("Request body must be a JSON object")
    return payload


async def _optional_body(request: web.Request) -> dict[str, Any]:
    """Read a JSON object body, returning an empty mapping when absent."""
    if request.content_length in {None, 0}:
        return {}
    return await _body(request)


def _api_token_from_request(request: web.Request) -> str | None:
    """Extract an API token from Authorization or X-API-Token headers."""
    authorization = request.headers.get("Authorization", "").strip()
    if authorization:
        scheme, _, value = authorization.partition(" ")
        if scheme.lower() == "bearer" and value.strip():
            return value.strip()
    header_token = request.headers.get("X-API-Token", "").strip()
    return header_token or None


def _role_allows(role: str, method: str, path: str) -> bool:
    """Return whether an API role may perform a method on a path."""
    if role == "admin":
        return True
    if role == "viewer":
        return method in {"GET", "HEAD", "OPTIONS"}
    if role != "operator":
        return False
    if method in {"GET", "HEAD", "OPTIONS"}:
        return True
    if path.startswith(_ADMIN_ONLY_PREFIXES) or path.startswith("/api/auth"):
        return False
    return True


def _same_origin(request: web.Request) -> bool:
    """Reject cross-site unsafe requests using Origin and Fetch Metadata."""
    site = request.headers.get("Sec-Fetch-Site")
    if site is not None and site not in {"same-origin", "same-site", "none"}:
        return False
    origin = request.headers.get("Origin")
    if origin is None:
        return True
    try:
        parsed = urlsplit(origin)
    except ValueError:
        return False
    return parsed.scheme in {"http", "https"} and parsed.netloc == request.host


def _query_text(request: web.Request, key: str, *, max_length: int = _MAX_QUERY_TEXT) -> str | None:
    """Read and length-limit an optional query parameter."""
    value = request.query.get(key) or None
    if value is not None and len(value) > max_length:
        raise ValueError(f"{key} is too long")
    return value


def _parse_hours(raw: str | None, default: float | None) -> float | None:
    """Parse a bounded history window query value."""
    if raw is None:
        return default
    if raw in {"all", "0"}:
        return None
    try:
        hours = float(raw)
    except ValueError as exc:
        raise ValueError("hours must be a number or 'all'") from exc
    if hours <= 0 or hours > _MAX_HISTORY_HOURS:
        raise ValueError(f"hours must be between 0 and {_MAX_HISTORY_HOURS:.0f}, or 'all'")
    return hours


def _requested_timeout(payload: dict[str, Any], default: float) -> float:
    """Validate a request timeout override."""
    value = payload.get("timeout")
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int | float) or value <= 0:
        raise ValueError("'timeout' must be a positive number")
    return float(value)


def _run_summary(result: CommandResult) -> dict[str, Any]:
    """Build the compact run record used by the dashboard."""
    return {
        "id": uuid.uuid4().hex[:12],
        "timestamp": utc_now(),
        "command": result.command,
        "ok": result.ok,
        "exit_code": result.exit_code,
        "duration_ms": result.duration_ms,
        "error": result.error,
    }


def _history_payload(
    path: Path,
    hours: float | None,
    kind: str | None,
    target: str | None,
    *,
    max_points: int = 120,
) -> dict[str, Any]:
    """Aggregate stored observations for the history view and charts."""
    records = load_history(path)
    filtered = filter_history(records, hours=hours, kind=kind, target=target)
    return {
        "total": len(filtered),
        "records": filtered[-_HISTORY_ROWS:],
        "summary": history_summary(filtered),
        "trend": history_trend(filtered),
        "status_counts": status_counts(filtered),
        "series": history_series(filtered, max_points=max_points),
    }


class Dashboard:
    """State and handlers for one dashboard application instance."""

    def __init__(self, settings: WebSettings) -> None:
        """Initialise catalog, persisted logs, sessions and concurrency limits."""
        self.settings = settings
        self.auth_required = settings.auth_file.exists()
        self.catalog = build_catalog()
        self.command_ids = {entry["id"] for entry in self.catalog}
        self.groups = catalog_groups(self.catalog)
        self.events = EventLog(settings.log_file)
        self.tokens_file = tokens_path(settings.log_file)
        self.alerts_file = alerts_path(settings.log_file)
        self.config_file = settings.config_file or resolve_config_path()
        self.preferences_path = preferences_path(settings.log_file)
        self.preferences: DashboardPreferences = load_preferences(
            self.preferences_path,
            default_run_timeout=settings.run_timeout,
        )
        self.widgets_path = monitoring_path(settings.log_file)
        self.widgets: list[MonitoringWidget] = load_widgets(self.widgets_path, entries=self.catalog)
        self.widget_runtime: dict[str, dict[str, Any]] = {}
        self.widget_next_run: dict[str, float] = {}
        self._monitor_task: asyncio.Task[None] | None = None
        recent = [self._event_to_run(record) for record in self.events.read(limit=_RECENT_RUNS, event="run")]
        self.runs: deque[dict[str, Any]] = deque(recent, maxlen=_RECENT_RUNS)
        self.total_runs = self.events.count(event="run")
        self.sessions: dict[str, Session] = {}
        self.login_failures: dict[str, deque[float]] = {}
        self.started_at = utc_now()
        self.started_ts = time.time()
        self.semaphore = asyncio.Semaphore(4)

    @staticmethod
    def _event_to_run(record: dict[str, Any]) -> dict[str, Any]:
        """Rebuild a recent-run summary from a persisted event record."""
        data = record.get("data")
        payload = data if isinstance(data, dict) else {}
        return {
            "id": str(payload.get("run_id") or ""),
            "timestamp": str(record.get("timestamp") or ""),
            "command": str(payload.get("command") or ""),
            "ok": bool(payload.get("ok")),
            "exit_code": payload.get("exit_code"),
            "duration_ms": payload.get("duration_ms") or 0.0,
            "error": payload.get("error"),
        }

    def _record_run(self, result: CommandResult) -> dict[str, Any]:
        """Store one command run in memory and in the event log."""
        summary = _run_summary(result)
        self.runs.appendleft(summary)
        self.total_runs += 1
        self.events.append(
            "run",
            f"{result.command}: {'ok' if result.ok else 'failed'}",
            level="info" if result.ok else "error",
            run_id=summary["id"],
            command=result.command,
            ok=result.ok,
            exit_code=result.exit_code,
            duration_ms=result.duration_ms,
            error=result.error,
        )
        return summary

    def _auth_config(self) -> AuthConfig | None:
        """Return startup-latched auth settings, failing closed on corruption."""
        if not self.auth_required:
            return None
        config = load_auth(self.settings.auth_file)
        if config is None:
            raise AuthError("Authentication store is missing")
        return config

    def _session_from_request(self, request: web.Request) -> Session | None:
        """Resolve and validate the session cookie for a request."""
        token = request.cookies.get(_SESSION_COOKIE)
        if not token:
            return None
        session = self.sessions.get(token)
        if session is None:
            return None
        if session.expires_at <= time.time():
            self.sessions.pop(token, None)
            return None
        return session

    def _cookie_max_age(self) -> int:
        """Return the session cookie lifetime in whole seconds."""
        return max(1, int(self.settings.session_ttl_hours * 3600))

    def _set_session_cookie(self, response: web.Response, token: str) -> None:
        """Attach the session cookie with hardened attributes."""
        response.set_cookie(
            _SESSION_COOKIE,
            token,
            max_age=self._cookie_max_age(),
            httponly=True,
            samesite="Strict",
            secure=self.settings.cookie_secure,
            path="/",
        )

    def _too_many_failures(self, key: str) -> bool:
        """Return whether an IP has exceeded the recent login-failure budget."""
        now = time.time()
        bucket = self.login_failures.get(key)
        if bucket is None:
            return False
        while bucket and now - bucket[0] > _LOGIN_WINDOW_SECONDS:
            bucket.popleft()
        return len(bucket) >= _LOGIN_MAX_FAILURES

    def _record_failure(self, key: str) -> None:
        """Record one failed login timestamp for an IP."""
        self.login_failures.setdefault(key, deque()).append(time.time())

    def _pipeline_by_id(self, pipeline_id: str) -> dict[str, Any] | None:
        """Return a stored pipeline by id."""
        return next(
            (item for item in load_pipelines(self.settings.pipelines_file) if item.get("id") == pipeline_id),
            None,
        )

    async def _notify_event(self, event_type: str, text: str) -> bool:
        """Send a Telegram notification when enabled for an event type."""
        preferences = self.preferences
        if not preferences.telegram_enabled or event_type not in preferences.telegram_events:
            return False
        try:
            await asyncio.to_thread(
                send_telegram_message,
                preferences.telegram_bot_token,
                preferences.telegram_chat_id,
                text,
            )
        except Exception as exc:
            logger.warning("Telegram notification failed for %s: %s", event_type, exc)
            self.events.append(
                "telegram_failed",
                f"Telegram notification failed: {exc}",
                level="warning",
                notification_event=event_type,
            )
            return False
        self.events.append(
            "telegram",
            f"Telegram notification sent: {event_type}",
            notification_event=event_type,
        )
        return True

    async def _check_alerts(self) -> list[dict[str, Any]]:
        """Evaluate alert rules and emit events plus Telegram notifications."""
        rules = load_rules(self.alerts_file)
        if not rules:
            return []
        updated, triggered = evaluate_alerts(
            rules,
            load_history(self.settings.history_file),
            list(self.runs),
        )
        if updated != rules:
            save_rules(updated, self.alerts_file)
        for event in triggered:
            level = "error" if event["severity"] == "critical" else "warning" if event["severity"] == "warning" else "info"
            self.events.append("alert", event["message"], level=level, **event)
            await self._notify_event("alert_triggered", f"[{event['severity']}] {event['message']}")
        return triggered

    def _apply_retention(self) -> dict[str, int]:
        """Apply run, artifact and report retention preferences."""
        removed_runs = prune_runs(
            self.settings.pipelines_file,
            keep=self.preferences.retention_runs,
            artifact_days=self.preferences.retention_artifact_days,
        )
        reports_removed = prune_reports(
            self.settings.reports_dir,
            days=self.preferences.retention_report_days,
        )
        return {
            "runs_removed": removed_runs["runs_removed"],
            "artifacts_removed": removed_runs["artifacts_removed"],
            "reports_removed": reports_removed,
        }

    async def _after_pipeline_result(
        self,
        pipeline_id: str,
        pipeline: dict[str, Any],
        stored: dict[str, Any],
    ) -> None:
        """Emit events, notifications, alerts and retention after a pipeline run."""
        self.events.append(
            "pipeline_run",
            f"Pipeline {pipeline.get('name')}: {'ok' if stored.get('ok') else 'failed'}",
            level="info" if stored.get("ok") else "error",
            pipeline_id=pipeline_id,
            name=pipeline.get("name"),
            ok=stored.get("ok"),
            duration_ms=stored.get("duration_ms"),
            steps=len(stored.get("steps", [])),
            run_id=stored.get("run_id"),
            artifacts=len(stored.get("artifacts", [])),
        )
        event_type = "pipeline_passed" if stored.get("ok") else "pipeline_failed"
        await self._notify_event(
            event_type,
            f"Pipeline {pipeline.get('name')} {'passed' if stored.get('ok') else 'failed'} in {stored.get('duration_ms', 0)} ms",
        )
        await self._check_alerts()
        self._apply_retention()

    async def security_middleware(self, request: web.Request, handler: Any) -> web.StreamResponse:
        """Attach security headers and cache policy to every response."""
        response = cast(web.StreamResponse, await handler(request))
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Robots-Tag", "noindex, nofollow")
        response.headers.setdefault("X-XSS-Protection", "0")
        response.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
        response.headers.setdefault(
            "Permissions-Policy",
            "geolocation=(), microphone=(), camera=(), payment=(), usb=()",
        )
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        response.headers.setdefault("Content-Security-Policy", _CSP)
        response.headers["Server"] = "Nadzoring"
        if request.path.startswith("/api/") or request.path == "/":
            response.headers.setdefault("Cache-Control", "no-store")
        if self.settings.cookie_secure:
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return response

    async def auth_middleware(self, request: web.Request, handler: Any) -> web.StreamResponse:
        """Enforce sessions/API tokens, roles and CSRF policy."""
        if request.method in _UNSAFE_METHODS and not _same_origin(request):
            return _error("Cross-origin request rejected", status=403)
        if request.path in _PUBLIC_PATHS or request.path.startswith("/static/"):
            return cast(web.StreamResponse, await handler(request))
        try:
            config = self._auth_config()
        except AuthError as exc:
            logger.warning("Invalid authentication store: %s", exc)
            return _error("Authentication configuration is invalid", status=503)
        raw_token = _api_token_from_request(request)
        if raw_token is not None:
            token = verify_token(raw_token, path=self.tokens_file)
            if token is None:
                return _error("Invalid API token", status=401)
            if not _role_allows(token.role, request.method, request.path):
                return _error("Insufficient API token permissions", status=403)
            request["username"] = f"token:{token.name}"
            request["api_role"] = token.role
            request["api_token_id"] = token.id
            return cast(web.StreamResponse, await handler(request))
        if config is None:
            request["api_role"] = "admin"
            return cast(web.StreamResponse, await handler(request))
        if request.path == "/metrics" and self.settings.metrics_enabled and self.settings.metrics_token:
            request["api_role"] = "viewer"
            return cast(web.StreamResponse, await handler(request))
        session = self._session_from_request(request)
        if session is None:
            return _error("Authentication required", status=401)
        request["username"] = session.username
        request["api_role"] = "admin"
        request["csrf_token"] = session.csrf_token
        if request.method in _UNSAFE_METHODS:
            provided = request.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(provided, session.csrf_token):
                return _error("Invalid CSRF token", status=403)
        return cast(web.StreamResponse, await handler(request))

    async def index(self, _request: web.Request) -> web.StreamResponse:
        """Serve the SPA shell."""
        return web.FileResponse(self.settings.static_dir / "index.html")

    async def health(self, _request: web.Request) -> web.Response:
        """Expose a lightweight health probe."""
        return _json({"status": "ok", "version": __version__})

    async def auth_status(self, request: web.Request) -> web.Response:
        """Return public auth requirements and the current session state."""
        try:
            config = self._auth_config()
        except AuthError as exc:
            logger.warning("Invalid authentication store: %s", exc)
            return _error("Authentication configuration is invalid", status=503)
        if config is None:
            return _json({
                "auth_required": False,
                "authenticated": True,
                "totp_enabled": False,
                "username": None,
                "csrf_token": None,
            })
        session = self._session_from_request(request)
        return _json({
            "auth_required": True,
            "authenticated": session is not None,
            "totp_enabled": config.totp_enabled,
            "username": session.username if session else None,
            "csrf_token": session.csrf_token if session else None,
        })

    async def login(self, request: web.Request) -> web.Response:
        """Authenticate with username, password and optional TOTP."""
        try:
            config = self._auth_config()
        except AuthError as exc:
            logger.warning("Invalid authentication store: %s", exc)
            return _error("Authentication configuration is invalid", status=503)
        if config is None:
            return _error("Authentication is not configured", status=400)
        payload = await _body(request)
        username = payload.get("username")
        password = payload.get("password")
        totp = payload.get("totp")
        if not isinstance(username, str) or not isinstance(password, str):
            raise TypeError("'username' and 'password' must be strings")
        if totp is not None and not isinstance(totp, str):
            raise TypeError("'totp' must be a string")
        if len(username) > 64 or len(password) > 1024 or (totp is not None and len(totp) > 16):
            raise ValueError("Credentials are too long")
        remote = request.remote or "unknown"
        if self._too_many_failures(remote):
            self.events.append(
                "login_failed",
                "Login rate limit exceeded",
                level="warning",
                username=username[:64],
                ip=remote,
            )
            return _error(
                "Too many failed login attempts. Try again later.",
                status=429,
                headers={"Retry-After": str(int(_LOGIN_WINDOW_SECONDS))},
            )
        if not config.verify(username, password, totp):
            self._record_failure(remote)
            self.events.append(
                "login_failed",
                "Invalid credentials",
                level="warning",
                username=username[:64],
                ip=remote,
            )
            return _error("Invalid username, password or TOTP code", status=401)
        self.login_failures.pop(remote, None)
        self.sessions = {key: item for key, item in self.sessions.items() if item.expires_at > time.time()}
        if len(self.sessions) >= _MAX_SESSIONS:
            oldest = min(self.sessions, key=lambda key: self.sessions[key].expires_at)
            self.sessions.pop(oldest, None)
        token = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(24)
        self.sessions[token] = Session(
            username=config.username,
            csrf_token=csrf_token,
            expires_at=time.time() + self._cookie_max_age(),
        )
        self.events.append("login", f"User {config.username} signed in", username=config.username, ip=remote)
        response = _json({"ok": True, "username": config.username, "csrf_token": csrf_token})
        self._set_session_cookie(response, token)
        return response

    async def logout(self, request: web.Request) -> web.Response:
        """Destroy the current session and clear its cookie."""
        token = request.cookies.get(_SESSION_COOKIE)
        if token:
            self.sessions.pop(token, None)
        username = request.get("username")
        self.events.append("logout", f"User {username or 'local'} signed out", username=username)
        response = _json({"ok": True})
        response.del_cookie(_SESSION_COOKIE, path="/")
        return response

    async def commands(self, _request: web.Request) -> web.Response:
        """Return the complete command catalog and available export formats."""
        return _json({
            "version": __version__,
            "commands": self.catalog,
            "groups": self.groups,
            "export_formats": list(EXPORT_FORMATS),
            "monitorable_commands": self._monitorable_commands(),
        })

    async def overview(self, _request: web.Request) -> web.Response:
        """Aggregate dashboard counters, recent runs, reports and history."""
        runs = list(self.runs)
        success = sum(1 for run in runs if run["ok"])
        success_pct = round(success / len(runs) * 100, 1) if runs else 0.0
        history_payload = _history_payload(
            self.settings.history_file,
            None,
            None,
            None,
            max_points=self.preferences.chart_points,
        )
        reports = load_reports(self.settings.reports_dir)
        return _json({
            "version": __version__,
            "commands": len(self.catalog),
            "groups": len(self.groups),
            "pipelines": len(load_pipelines(self.settings.pipelines_file)),
            "reports": len(reports),
            "logs": self.events.count(),
            "started_at": self.started_at,
            "runs": {
                "total": self.total_runs,
                "recent": runs,
                "success_pct": success_pct,
                "series": run_series(runs, max_points=self.preferences.chart_points),
            },
            "history": {
                "records": history_payload["total"],
                "summary": history_payload["summary"][:10],
                "trend": history_payload["trend"][:10],
                "status_counts": history_payload["status_counts"],
                "series": history_payload["series"][:20],
            },
        })

    async def history_view(self, request: web.Request) -> web.Response:
        """Return filtered history with summary, trend and chart series."""
        hours = _parse_hours(
            request.query.get("hours"),
            float(self.preferences.history_default_hours),
        )
        payload = _history_payload(
            self.settings.history_file,
            hours,
            _query_text(request, "kind", max_length=64),
            _query_text(request, "target"),
            max_points=self.preferences.chart_points,
        )
        return _json(payload)

    async def logs_view(self, request: web.Request) -> web.Response:
        """Return persisted dashboard events with optional filters."""
        raw_limit = request.query.get("limit", str(self.preferences.logs_default_limit))
        try:
            limit = int(raw_limit)
        except ValueError as exc:
            raise ValueError("limit must be an integer") from exc
        if not 1 <= limit <= _MAX_LOGS_LIMIT:
            raise ValueError(f"limit must be between 1 and {_MAX_LOGS_LIMIT}")
        level = request.query.get("level") or None
        if level is not None and level not in {"debug", "info", "warning", "error"}:
            raise ValueError("level must be one of: debug, info, warning, error")
        events = self.events.read(
            limit=limit,
            level=level,
            event=_query_text(request, "event", max_length=64),
        )
        return _json({"events": events, "total": len(events)})

    async def run_view(self, request: web.Request) -> web.Response:
        """Execute one command in a subprocess."""
        payload = await _body(request)
        command = payload.get("command")
        values = payload.get("values")
        if values is None:
            values = {}
        if not isinstance(command, str) or not command:
            raise TypeError("'command' is required")
        if command not in self.command_ids:
            return _error(f"Unknown command: {command}", status=404)
        if not isinstance(values, dict):
            raise TypeError("'values' must be an object")
        timeout = _requested_timeout(payload, self.preferences.run_timeout)
        async with self.semaphore:
            result = await run_command(
                command,
                values,
                timeout=timeout,
                entries=self.catalog,
            )
        self._record_run(result)
        if not result.ok:
            await self._notify_event("command_failed", f"Command {command} failed: {result.error or result.exit_code}")
        await self._check_alerts()
        return _json(result.as_dict())

    async def list_pipelines(self, _request: web.Request) -> web.Response:
        """Return stored pipelines."""
        return _json({"pipelines": load_pipelines(self.settings.pipelines_file)})

    async def create_pipeline_view(self, request: web.Request) -> web.Response:
        """Create a pipeline."""
        payload = await _body(request)
        pipeline = create_pipeline(payload, entries=self.catalog, path=self.settings.pipelines_file)
        self.events.append("pipeline", "Pipeline created", pipeline_id=pipeline["id"], name=pipeline["name"])
        return _json(pipeline, status=201)

    async def update_pipeline_view(self, request: web.Request) -> web.Response:
        """Update a pipeline by id."""
        payload = await _body(request)
        pipeline = update_pipeline(
            request.match_info["pipeline_id"],
            payload,
            entries=self.catalog,
            path=self.settings.pipelines_file,
        )
        if pipeline is None:
            return _error("Pipeline not found", status=404)
        self.events.append("pipeline", "Pipeline updated", pipeline_id=pipeline["id"], name=pipeline["name"])
        return _json(pipeline)

    async def delete_pipeline_view(self, request: web.Request) -> web.Response:
        """Delete a pipeline by id."""
        pipeline_id = request.match_info["pipeline_id"]
        removed = delete_pipeline(pipeline_id, path=self.settings.pipelines_file)
        if not removed:
            return _error("Pipeline not found", status=404)
        self.events.append("pipeline", "Pipeline deleted", pipeline_id=pipeline_id)
        return _json({"deleted": True})

    async def import_pipeline_view(self, request: web.Request) -> web.Response:
        """Import a portable YAML/JSON pipeline into the dashboard store."""
        payload = await _body(request)
        if "content" in payload:
            content = payload["content"]
            if not isinstance(content, str):
                raise TypeError("'content' must be a string")
            document = parse_pipeline_text(content)
        elif "pipeline" in payload:
            document = payload["pipeline"]
            if not isinstance(document, dict):
                raise TypeError("'pipeline' must be an object")
        else:
            document = payload
        pipeline = create_pipeline(document, entries=self.catalog, path=self.settings.pipelines_file)
        self.events.append(
            "pipeline_import",
            "Pipeline imported",
            pipeline_id=pipeline["id"],
            name=pipeline["name"],
            steps=len(pipeline.get("steps", [])),
        )
        return _json(pipeline, status=201)

    async def export_pipeline_view(self, request: web.Request) -> web.StreamResponse:
        """Export a stored pipeline as a YAML or JSON configuration file."""
        pipeline_id = request.match_info["pipeline_id"]
        pipeline = next(
            (item for item in load_pipelines(self.settings.pipelines_file) if item.get("id") == pipeline_id),
            None,
        )
        if pipeline is None:
            return _error("Pipeline not found", status=404)
        fmt = (request.query.get("format") or "yaml").lower()
        if fmt not in {"yaml", "json"}:
            raise ValueError("format must be yaml or json")
        text = export_pipeline_text(pipeline, fmt=fmt)
        filename = f"nadzoring-{_safe_filename_part(pipeline_id)}.{fmt}"
        self.events.append(
            "pipeline_export",
            "Pipeline exported",
            pipeline_id=pipeline_id,
            name=pipeline.get("name"),
            format=fmt,
        )
        return web.Response(
            text=text,
            content_type="application/json" if fmt == "json" else "application/x-yaml",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    def _pipeline_run_options(self, payload: dict[str, Any]) -> tuple[float, dict[str, Any] | None]:
        """Validate common pipeline run options from a request body."""
        timeout = _requested_timeout(payload, self.preferences.run_timeout)
        inputs = payload.get("inputs")
        if inputs is not None and not isinstance(inputs, dict):
            raise TypeError("'inputs' must be an object")
        return timeout, inputs

    async def run_pipeline_view(self, request: web.Request) -> web.Response:
        """Execute a stored pipeline and persist its run, logs and artifacts."""
        pipeline_id = request.match_info["pipeline_id"]
        pipeline = self._pipeline_by_id(pipeline_id)
        if pipeline is None:
            return _error("Pipeline not found", status=404)
        payload = await _optional_body(request)
        timeout, inputs = self._pipeline_run_options(payload)
        result = await execute_pipeline(
            pipeline,
            entries=self.catalog,
            timeout=timeout,
            inputs=inputs,
        )
        stored = self._store_pipeline_run(pipeline_id, pipeline, result)
        await self._after_pipeline_result(pipeline_id, pipeline, stored)
        return _json(stored)

    async def run_pipeline_stream_view(self, request: web.Request) -> web.StreamResponse:
        """Execute a pipeline while streaming execution events over SSE."""
        pipeline_id = request.match_info["pipeline_id"]
        pipeline = self._pipeline_by_id(pipeline_id)
        if pipeline is None:
            return _error("Pipeline not found", status=404)
        payload = await _optional_body(request)
        timeout, inputs = self._pipeline_run_options(payload)
        response = web.StreamResponse(
            status=200,
            headers={
                "Content-Type": "text/event-stream; charset=utf-8",
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )
        await response.prepare(request)
        queue: asyncio.Queue[tuple[str, dict[str, Any]] | None] = asyncio.Queue()

        def observer(event: str, data: dict[str, Any]) -> None:
            queue.put_nowait((event, data))

        async def runner() -> None:
            try:
                result = await execute_pipeline(
                    pipeline,
                    entries=self.catalog,
                    timeout=timeout,
                    inputs=inputs,
                    observer=observer,
                )
                stored = self._store_pipeline_run(pipeline_id, pipeline, result)
                await self._after_pipeline_result(pipeline_id, pipeline, stored)
                await queue.put(("saved", {"run": stored}))
            except Exception as exc:
                logger.exception("Streaming pipeline run failed")
                await queue.put(("error", {"error": str(exc)}))
            finally:
                await queue.put(None)

        task = asyncio.create_task(runner())
        try:
            while True:
                item = await queue.get()
                if item is None:
                    break
                event, data = item
                await response.write(
                    f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False, default=str)}\n\n".encode(),
                )
            await response.write_eof()
        finally:
            if not task.done():
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
        return response

    def _store_pipeline_run(
        self,
        pipeline_id: str,
        pipeline: dict[str, Any],
        result: dict[str, Any],
    ) -> dict[str, Any]:
        """Persist a pipeline run and its artifacts, returning the stored record."""
        run_id = result.get("run_id")
        if not isinstance(run_id, str) or not run_id:
            run_id = uuid.uuid4().hex[:12]
        raw_artifacts = result.get("artifacts")
        artifacts = raw_artifacts if isinstance(raw_artifacts, list) else []
        metadata = save_run_artifacts(self.settings.pipelines_file, run_id, artifacts) if artifacts else []
        metadata_by_name = {item["name"]: item for item in metadata}
        now = utc_now()
        raw_pipeline = result.get("pipeline")
        pipeline_info = raw_pipeline if isinstance(raw_pipeline, dict) else {}
        pipeline_info = {**pipeline_info, "id": pipeline_id, "name": pipeline.get("name")}
        raw_steps_value = result.get("steps")
        raw_steps: list[Any] = raw_steps_value if isinstance(raw_steps_value, list) else []
        stored_steps: list[dict[str, Any]] = []
        for step in raw_steps:
            if not isinstance(step, dict):
                continue
            cleaned = dict(step)
            if isinstance(step.get("artifacts"), list):
                cleaned["artifacts"] = [
                    metadata_by_name.get(str(item.get("name") or ""), {
                        key: value for key, value in item.items() if key != "content"
                    })
                    for item in step["artifacts"]
                    if isinstance(item, dict)
                ]
            stored_steps.append(cleaned)
        stored = {
            **result,
            "id": run_id,
            "run_id": run_id,
            "pipeline_id": pipeline_id,
            "pipeline": pipeline_info,
            "status": result.get("status") or ("passed" if result.get("ok") else "failed"),
            "ok": bool(result.get("ok")),
            "steps": stored_steps,
            "stages": result.get("stages") if isinstance(result.get("stages"), list) else [],
            "logs": result.get("logs") if isinstance(result.get("logs"), list) else [],
            "artifacts": metadata,
            "started_at": result.get("started_at") or now,
            "finished_at": result.get("finished_at") or now,
        }
        append_run(self.settings.pipelines_file, stored, limit=self.preferences.retention_runs)
        return stored

    def _pipeline_runs(self, pipeline_id: str | None = None) -> list[dict[str, Any]]:
        """Return persisted pipeline runs, optionally filtered by pipeline."""
        runs = load_runs(self.settings.pipelines_file)
        if pipeline_id is None:
            return runs
        filtered: list[dict[str, Any]] = []
        for run in runs:
            pipeline_info = run.get("pipeline")
            nested_id = pipeline_info.get("id") if isinstance(pipeline_info, dict) else None
            if run.get("pipeline_id") == pipeline_id or nested_id == pipeline_id:
                filtered.append(run)
        return filtered

    @staticmethod
    def _run_summary(run: dict[str, Any]) -> dict[str, Any]:
        """Build a compact run summary for history listings."""
        raw_pipeline = run.get("pipeline")
        pipeline_info = raw_pipeline if isinstance(raw_pipeline, dict) else {}
        return {
            "id": run.get("run_id") or run.get("id", ""),
            "run_id": run.get("run_id") or run.get("id", ""),
            "pipeline_id": run.get("pipeline_id", ""),
            "pipeline": pipeline_info,
            "status": run.get("status") or ("passed" if run.get("ok") else "failed"),
            "ok": bool(run.get("ok")),
            "duration_ms": run.get("duration_ms", 0.0),
            "started_at": run.get("started_at", ""),
            "finished_at": run.get("finished_at", ""),
            "steps": len(run.get("steps") or []),
            "artifacts": len(run.get("artifacts") or []),
        }

    async def pipeline_templates_view(self, _request: web.Request) -> web.Response:
        """Return built-in pipeline templates with portable documents."""
        templates = [
            {**summary, "document": template_document(summary["id"])}
            for summary in template_summaries()
        ]
        return _json({"templates": templates})

    async def list_pipeline_versions_view(self, request: web.Request) -> web.Response:
        """List version summaries for one pipeline."""
        pipeline_id = request.match_info["pipeline_id"]
        if self._pipeline_by_id(pipeline_id) is None:
            return _error("Pipeline not found", status=404)
        versions = []
        for item in load_versions(self.settings.pipelines_file, pipeline_id):
            snapshot = item["snapshot"]
            versions.append({
                "version": item["version"],
                "label": item["label"],
                "created": item["created"],
                "name": snapshot.get("name", ""),
                "stages": len(snapshot.get("stages") or []),
                "steps": len(snapshot.get("steps") or []),
            })
        return _json({"versions": versions})

    async def get_pipeline_version_view(self, request: web.Request) -> web.Response:
        """Return one stored pipeline version with its snapshot."""
        pipeline_id = request.match_info["pipeline_id"]
        if self._pipeline_by_id(pipeline_id) is None:
            return _error("Pipeline not found", status=404)
        version_number = int(request.match_info["version"])
        record = get_version(self.settings.pipelines_file, pipeline_id, version_number)
        if record is None:
            return _error("Pipeline version not found", status=404)
        return _json(record)

    async def diff_pipeline_versions_view(self, request: web.Request) -> web.Response:
        """Compare two pipeline versions or the two newest versions."""
        pipeline_id = request.match_info["pipeline_id"]
        if self._pipeline_by_id(pipeline_id) is None:
            return _error("Pipeline not found", status=404)
        versions = load_versions(self.settings.pipelines_file, pipeline_id)
        from_raw = request.query.get("from")
        to_raw = request.query.get("to")
        if from_raw is None and to_raw is None:
            if len(versions) < 2:
                return _error("At least two versions are required to compare", status=400)
            newer, older = versions[0], versions[1]
            from_version, to_version = int(older["version"]), int(newer["version"])
        else:
            if from_raw is None or to_raw is None:
                return _error("Both 'from' and 'to' version parameters are required", status=400)
            from_version, to_version = int(from_raw), int(to_raw)
        old_record = get_version(self.settings.pipelines_file, pipeline_id, from_version)
        new_record = get_version(self.settings.pipelines_file, pipeline_id, to_version)
        if old_record is None or new_record is None:
            return _error("Pipeline version not found", status=404)
        return _json(diff_pipelines(
            old_record["snapshot"],
            new_record["snapshot"],
            from_version=from_version,
            to_version=to_version,
        ))

    async def restore_pipeline_version_view(self, request: web.Request) -> web.Response:
        """Restore a pipeline configuration from a stored version snapshot."""
        pipeline_id = request.match_info["pipeline_id"]
        if self._pipeline_by_id(pipeline_id) is None:
            return _error("Pipeline not found", status=404)
        version_number = int(request.match_info["version"])
        record = get_version(self.settings.pipelines_file, pipeline_id, version_number)
        if record is None:
            return _error("Pipeline version not found", status=404)
        updated = update_pipeline(
            pipeline_id,
            record["snapshot"],
            entries=self.catalog,
            path=self.settings.pipelines_file,
        )
        if updated is None:
            return _error("Pipeline not found", status=404)
        self.events.append(
            "pipeline_restore",
            f"Pipeline restored from version {version_number}",
            pipeline_id=pipeline_id,
            version=version_number,
        )
        return _json(updated)

    async def list_pipeline_runs_view(self, request: web.Request) -> web.Response:
        """List stored runs for one pipeline."""
        pipeline_id = request.match_info["pipeline_id"]
        exists = any(item.get("id") == pipeline_id for item in load_pipelines(self.settings.pipelines_file))
        if not exists:
            return _error("Pipeline not found", status=404)
        runs = self._pipeline_runs(pipeline_id)
        return _json({"runs": [self._run_summary(run) for run in runs]})

    def _find_run(self, run_id: str) -> dict[str, Any] | None:
        """Find a persisted pipeline run by id."""
        return next(
            (
                item
                for item in load_runs(self.settings.pipelines_file)
                if (item.get("run_id") or item.get("id")) == run_id
            ),
            None,
        )

    async def get_pipeline_run_view(self, request: web.Request) -> web.Response:
        """Return one stored pipeline run with logs, stages and artifacts."""
        run_id = request.match_info["run_id"]
        run = self._find_run(run_id)
        if run is None:
            return _error("Pipeline run not found", status=404)
        return _json(run)

    async def download_pipeline_artifact_view(self, request: web.Request) -> web.StreamResponse:
        """Download or preview an artifact produced by a pipeline run."""
        run_id = request.match_info["run_id"]
        name = request.match_info["artifact_name"]
        run = self._find_run(run_id)
        if run is None:
            return _error("Pipeline run not found", status=404)
        metadata = next(
            (item for item in run.get("artifacts", []) if isinstance(item, dict) and item.get("name") == name),
            None,
        )
        if metadata is None:
            return _error("Artifact not found", status=404)
        path = artifact_path(self.settings.pipelines_file, run_id, name)
        if not path.is_file():
            return _error("Artifact file is missing", status=404)
        content_type = str(metadata.get("content_type") or "")
        if content_type not in _ARTIFACT_CONTENT_TYPES:
            content_type = "text/plain; charset=utf-8"
        disposition = "inline" if request.query.get("inline") in {"1", "true"} else "attachment"
        response = web.FileResponse(path)
        response.headers["Content-Type"] = content_type
        response.headers["Content-Disposition"] = f'{disposition}; filename="{name}"'
        response.headers["Content-Security-Policy"] = "sandbox; default-src 'none'"
        return response

    async def list_reports_view(self, _request: web.Request) -> web.Response:
        """Return generated report metadata."""
        return _json({"reports": load_reports(self.settings.reports_dir)})

    async def create_report_view(self, request: web.Request) -> web.Response:
        """Generate a report from any catalogued command."""
        payload = await _body(request)
        command = payload.get("command")
        if not isinstance(command, str) or not command:
            raise TypeError("'command' is required")
        fmt = payload.get("format")
        if not isinstance(fmt, str) or not fmt:
            raise TypeError("'format' is required")
        values = payload.get("values")
        title = payload.get("title", "")
        if not isinstance(title, str):
            raise TypeError("'title' must be a string")
        timeout = _requested_timeout(payload, self.preferences.run_timeout)
        try:
            record = await generate_report(
                command,
                values,
                fmt=fmt,
                title=title,
                entries=self.catalog,
                reports_dir=self.settings.reports_dir,
                timeout=timeout,
            )
        except ReportError as exc:
            return _json({"error": str(exc), "result": exc.result}, status=422)
        self.events.append(
            "report",
            f"Report generated: {record['title']}",
            report_id=record["id"],
            command=record["command"],
            format=record["format"],
            size=record["size"],
        )
        return _json(record, status=201)

    async def delete_report_view(self, request: web.Request) -> web.Response:
        """Delete a generated report."""
        report_id = request.match_info["report_id"]
        if not delete_report(report_id, self.settings.reports_dir):
            return _error("Report not found", status=404)
        self.events.append("report", "Report deleted", report_id=report_id)
        return _json({"deleted": True})

    async def download_report_view(self, request: web.Request) -> web.StreamResponse:
        """Download or inline-preview a report artifact."""
        report_id = request.match_info["report_id"]
        record = find_report(report_id, self.settings.reports_dir)
        if record is None:
            return _error("Report not found", status=404)
        path = report_file(record, self.settings.reports_dir)
        if not path.is_file():
            return _error("Report file is missing", status=404)
        response = web.FileResponse(path)
        response.headers["Content-Type"] = _REPORT_CONTENT_TYPES[str(record["format"])]
        disposition = "inline" if request.query.get("inline") in {"1", "true"} else "attachment"
        response.headers["Content-Disposition"] = f'{disposition}; filename="{record["filename"]}"'
        if record["format"] in {"html", "html_table"}:
            response.headers["Content-Security-Policy"] = "sandbox; default-src 'none'; style-src 'unsafe-inline'"
        return response

    def _monitorable_commands(self) -> list[str]:
        """Return monitorable command ids that exist in the active catalog."""
        return [command for command in MONITORABLE_COMMANDS if command in self.command_ids]

    def _ensure_widget_runtime(self, widget_id: str) -> dict[str, Any]:
        """Return mutable runtime state for one monitoring widget."""
        runtime = self.widget_runtime.get(widget_id)
        if runtime is None:
            runtime = {
                "running": False,
                "last_run_at": None,
                "last_status": None,
                "last_error": None,
                "last_duration_ms": None,
                "last_samples": 0,
            }
            self.widget_runtime[widget_id] = runtime
        return runtime

    def _widget_payload(
        self,
        widget: MonitoringWidget,
        records: list[dict[str, Any]],
        *,
        hours: float | None,
    ) -> dict[str, Any]:
        """Enrich one widget with its chart series and runtime information."""
        selected: list[dict[str, Any]] = []
        for record in records:
            details = record.get("details")
            if isinstance(details, dict) and details.get("widget_id") == widget.id:
                selected.append(record)
        if hours is not None:
            selected = filter_history(selected, hours=hours)
        samples = len(selected)
        ok_count = sum(1 for record in selected if record.get("status") == "ok")
        success_pct = round(ok_count / samples * 100, 1) if samples else 0.0
        last = selected[-1] if selected else None
        payload: dict[str, Any] = widget.to_dict()
        payload.update({
            "runtime": dict(self._ensure_widget_runtime(widget.id)),
            "series": history_series(selected, max_points=self.preferences.chart_points),
            "samples": samples,
            "success_pct": success_pct,
            "last_observation": None if last is None else {
                "timestamp": last.get("timestamp"),
                "status": last.get("status"),
                "latency_ms": last.get("latency_ms"),
            },
        })
        return payload

    def _monitoring_payload(self, *, hours: float | None) -> dict[str, Any]:
        """Return widgets, groups and selectable commands for the monitoring view."""
        records = load_history(self.settings.history_file)
        widgets = [self._widget_payload(widget, records, hours=hours) for widget in self.widgets]
        return {
            "widgets": widgets,
            "groups": sorted({widget.group for widget in self.widgets}),
            "available_commands": self._monitorable_commands(),
            "default_group": DEFAULT_GROUP,
        }

    def _widget_response(
        self,
        widget: MonitoringWidget,
        *,
        status: int = 200,
        result: CommandResult | None = None,
    ) -> web.Response:
        """Build a single-widget API response with chart data."""
        records = load_history(self.settings.history_file)
        payload: dict[str, Any] = {
            "widget": self._widget_payload(
                widget,
                records,
                hours=float(self.preferences.monitoring_history_hours),
            ),
            "groups": sorted({item.group for item in self.widgets}),
            "available_commands": self._monitorable_commands(),
            "default_group": DEFAULT_GROUP,
        }
        if result is not None:
            payload["result"] = {
                "command": result.command,
                "ok": result.ok,
                "exit_code": result.exit_code,
                "duration_ms": result.duration_ms,
                "error": result.error,
            }
        return _json(payload, status=status)

    def _find_widget(self, widget_id: str) -> tuple[int, MonitoringWidget] | None:
        """Find a widget by id and return its index and value."""
        for index, widget in enumerate(self.widgets):
            if widget.id == widget_id:
                return index, widget
        return None

    def _save_widgets(self) -> None:
        """Persist monitoring widgets atomically."""
        save_widgets(self.widgets, self.widgets_path)

    def _widget_entry(self, widget: MonitoringWidget) -> dict[str, Any]:
        """Return the catalog entry for a widget command."""
        entry = next((item for item in self.catalog if item["id"] == widget.command), None)
        if entry is None:
            raise ValueError(f"Unknown monitoring command: {widget.command}")
        return entry

    def _record_widget_success(
        self,
        widget: MonitoringWidget,
        runtime: dict[str, Any],
        result: CommandResult,
        observations: list[Observation],
    ) -> None:
        """Store runtime state and an audit event for a completed sample."""
        status = observations[-1].status
        runtime.update({
            "last_run_at": utc_now(),
            "last_status": status,
            "last_error": result.error,
            "last_duration_ms": result.duration_ms,
            "last_samples": len(observations),
        })
        self.events.append(
            "monitoring_widget_run",
            f"Monitoring chart {widget.title}: {status}",
            level="info" if result.ok else "error",
            widget_id=widget.id,
            command=widget.command,
            ok=result.ok,
            status=status,
            duration_ms=result.duration_ms,
            samples=len(observations),
            error=result.error,
        )

    def _record_widget_error(self, widget: MonitoringWidget, runtime: dict[str, Any], exc: Exception) -> None:
        """Store runtime state and an audit event for a failed sample."""
        runtime.update({
            "last_run_at": utc_now(),
            "last_status": "error",
            "last_error": str(exc),
            "last_duration_ms": None,
            "last_samples": 0,
        })
        self.events.append(
            "monitoring_widget_run",
            f"Monitoring chart {widget.title}: error",
            level="error",
            widget_id=widget.id,
            command=widget.command,
            ok=False,
            status="error",
            error=str(exc),
        )
        logger.warning("Monitoring widget %s failed: %s", widget.id, exc)

    async def _run_widget(self, widget: MonitoringWidget) -> CommandResult | None:
        """Execute one monitoring widget, store observations and update runtime."""
        runtime = self._ensure_widget_runtime(widget.id)
        if runtime["running"]:
            return None
        runtime["running"] = True
        self.widget_next_run[widget.id] = time.time() + widget.interval_seconds
        try:
            entry = self._widget_entry(widget)
            async with self.semaphore:
                result = await run_command(
                    widget.command,
                    execution_values(widget, entry),
                    timeout=self.preferences.run_timeout,
                    entries=self.catalog,
                )
        except Exception as exc:
            self._record_widget_error(widget, runtime, exc)
            return None
        else:
            observations = extract_observations(result, widget)
            for observation in observations:
                append_observation(observation, self.settings.history_file)
            self._record_widget_success(widget, runtime, result, observations)
            return result
        finally:
            runtime["running"] = False

    async def _run_due_widgets(self) -> list[CommandResult | None]:
        """Run every enabled widget whose interval has elapsed."""
        now = time.time()
        due = [
            widget
            for widget in self.widgets
            if widget.enabled
            and not self._ensure_widget_runtime(widget.id)["running"]
            and now >= self.widget_next_run.get(widget.id, 0.0)
        ]
        if not due:
            return []
        return list(await asyncio.gather(*(self._run_widget(widget) for widget in due)))

    async def _safe_monitoring_tick(self) -> None:
        """Run one scheduler tick without letting errors kill the task."""
        try:
            await self._run_due_widgets()
        except Exception:
            logger.exception("Monitoring scheduler tick failed")

    async def _monitoring_loop(self) -> None:
        """Continuously schedule due monitoring widgets."""
        while True:
            await self._safe_monitoring_tick()
            await asyncio.sleep(_MONITOR_TICK_SECONDS)

    async def _on_startup(self, _app: web.Application) -> None:
        """Start the background monitoring scheduler."""
        self._monitor_task = asyncio.create_task(self._monitoring_loop())

    async def _on_cleanup(self, _app: web.Application) -> None:
        """Stop the background monitoring scheduler cleanly."""
        task = self._monitor_task
        self._monitor_task = None
        if task is None:
            return
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    async def list_widgets_view(self, request: web.Request) -> web.Response:
        """Return monitoring charts with series, runtime and layout groups."""
        hours = _parse_hours(
            request.query.get("hours"),
            float(self.preferences.monitoring_history_hours),
        )
        return _json(self._monitoring_payload(hours=hours))

    async def create_widget_view(self, request: web.Request) -> web.Response:
        """Create and persist a chart widget."""
        payload = await _body(request)
        if len(self.widgets) >= MAX_WIDGETS:
            return _error(f"At most {MAX_WIDGETS} monitoring charts are supported", status=400)
        widget = create_widget(payload, self.catalog)
        self.widgets.append(widget)
        self._save_widgets()
        self._ensure_widget_runtime(widget.id)
        self.events.append(
            "monitoring_widget",
            "Monitoring chart created",
            widget_id=widget.id,
            command=widget.command,
            title=widget.title,
            group=widget.group,
        )
        return self._widget_response(widget, status=201)

    async def update_widget_view(self, request: web.Request) -> web.Response:
        """Update a chart widget."""
        found = self._find_widget(request.match_info["widget_id"])
        if found is None:
            return _error("Monitoring widget not found", status=404)
        index, widget = found
        updated = update_widget(widget, await _body(request), self.catalog)
        self.widgets[index] = updated
        self._save_widgets()
        self.widget_next_run[updated.id] = 0.0
        self.events.append(
            "monitoring_widget",
            "Monitoring chart updated",
            widget_id=updated.id,
            command=updated.command,
            title=updated.title,
            group=updated.group,
        )
        return self._widget_response(updated)

    async def delete_widget_view(self, request: web.Request) -> web.Response:
        """Delete a chart widget."""
        found = self._find_widget(request.match_info["widget_id"])
        if found is None:
            return _error("Monitoring widget not found", status=404)
        index, widget = found
        self.widgets.pop(index)
        self._save_widgets()
        self.widget_runtime.pop(widget.id, None)
        self.widget_next_run.pop(widget.id, None)
        self.events.append(
            "monitoring_widget",
            "Monitoring chart removed",
            widget_id=widget.id,
            command=widget.command,
            title=widget.title,
        )
        return _json({"deleted": True})

    async def save_layout_view(self, request: web.Request) -> web.Response:
        """Persist widget ordering and grouping."""
        ordered = reorder_widgets(self.widgets, await _body(request))
        self.widgets = ordered
        self._save_widgets()
        self.events.append("monitoring_widget", "Monitoring chart layout saved", widgets=len(ordered))
        return _json(self._monitoring_payload(hours=float(self.preferences.monitoring_history_hours)))

    async def reset_layout_view(self, _request: web.Request) -> web.Response:
        """Reset widget order and grouping to defaults."""
        self.widgets = reset_layout(self.widgets)
        self._save_widgets()
        self.events.append("monitoring_widget", "Monitoring chart layout reset", widgets=len(self.widgets))
        return _json(self._monitoring_payload(hours=float(self.preferences.monitoring_history_hours)))

    async def run_widget_view(self, request: web.Request) -> web.Response:
        """Run one monitoring widget immediately."""
        found = self._find_widget(request.match_info["widget_id"])
        if found is None:
            return _error("Monitoring widget not found", status=404)
        _index, widget = found
        if self._ensure_widget_runtime(widget.id)["running"]:
            return _error("Monitoring chart is already running", status=409)
        result = await self._run_widget(widget)
        return self._widget_response(widget, result=result)

    def _integrations_info(self) -> dict[str, Any]:
        """Describe integration endpoints without exposing secret values."""
        return {
            "metrics_path": "/metrics",
            "metrics_enabled": self.settings.metrics_enabled,
            "metrics_token_configured": bool(self.settings.metrics_token),
            "metrics_token_required": bool(self.settings.metrics_enabled and self.settings.metrics_token),
            "auth_required": self.auth_required,
        }

    def _metrics_snapshot(self) -> dict[str, Any]:
        """Build the current dashboard state snapshot for Prometheus rendering."""
        return {
            "version": __version__,
            "uptime_seconds": max(0.0, time.time() - self.started_ts),
            "commands": len(self.catalog),
            "groups": len(self.groups),
            "pipelines": len(load_pipelines(self.settings.pipelines_file)),
            "reports": len(load_reports(self.settings.reports_dir)),
            "events": self.events.count(),
            "runs_total": self.total_runs,
            "runs": list(self.runs),
            "history": load_history(self.settings.history_file),
            "widgets": [
                {
                    "id": widget.id,
                    "title": widget.title,
                    "command": widget.command,
                    "group": widget.group,
                    "enabled": widget.enabled,
                    "running": bool(self._ensure_widget_runtime(widget.id)["running"]),
                }
                for widget in self.widgets
            ],
        }

    async def metrics_view(self, request: web.Request) -> web.Response:
        """Serve Prometheus metrics with optional bearer-token protection."""
        if not self.settings.metrics_enabled:
            return _error("Metrics endpoint is disabled", status=404)
        token = self.settings.metrics_token
        if token:
            provided = request.headers.get("Authorization", "")
            if not hmac.compare_digest(provided, f"Bearer {token}"):
                return _error(
                    "Invalid metrics token",
                    status=401,
                    headers={"WWW-Authenticate": "Bearer"},
                )
        response = web.Response(text=render_metrics(self._metrics_snapshot()))
        response.headers["Content-Type"] = "text/plain; version=0.0.4; charset=utf-8"
        response.headers["Cache-Control"] = "no-store"
        return response

    async def update_ui_state_view(self, request: web.Request) -> web.Response:
        """Merge a partial persisted UI-state patch into preferences."""
        payload = await _body(request)
        updated = update_ui_state(self.preferences, payload)
        save_preferences(updated, self.preferences_path)
        self.preferences = updated
        return _json({"ui_state": updated.ui_state})

    async def list_alerts_view(self, _request: web.Request) -> web.Response:
        """Return alert rules and recent alert events."""
        return _json({
            "rules": [rule.to_dict() for rule in load_rules(self.alerts_file)],
            "events": self.events.read(limit=50, event="alert"),
            "severities": ["info", "warning", "critical"],
        })

    async def create_alert_view(self, request: web.Request) -> web.Response:
        """Create a validated alert rule."""
        payload = await _body(request)
        rules = load_rules(self.alerts_file)
        if len(rules) >= MAX_ALERTS:
            raise ValueError(f"Alert rule limit of {MAX_ALERTS} reached")
        rule = create_rule(payload)
        save_rules([*rules, rule], self.alerts_file)
        self.events.append("alert_rule", f"Alert rule created: {rule.name}", rule_id=rule.id)
        return _json(rule.to_dict(), status=201)

    async def update_alert_view(self, request: web.Request) -> web.Response:
        """Update one alert rule."""
        rule_id = request.match_info["rule_id"]
        rules = load_rules(self.alerts_file)
        target = next((rule for rule in rules if rule.id == rule_id), None)
        if target is None:
            return _error("Alert rule not found", status=404)
        payload = await _body(request)
        updated = update_rule(target, payload)
        save_rules([updated if rule.id == rule_id else rule for rule in rules], self.alerts_file)
        self.events.append("alert_rule", f"Alert rule updated: {updated.name}", rule_id=rule_id)
        return _json(updated.to_dict())

    async def delete_alert_view(self, request: web.Request) -> web.Response:
        """Delete one alert rule."""
        rule_id = request.match_info["rule_id"]
        rules = load_rules(self.alerts_file)
        remaining = [rule for rule in rules if rule.id != rule_id]
        if len(remaining) == len(rules):
            return _error("Alert rule not found", status=404)
        save_rules(remaining, self.alerts_file)
        self.events.append("alert_rule", "Alert rule deleted", rule_id=rule_id)
        return _json({"deleted": True})

    async def check_alerts_view(self, _request: web.Request) -> web.Response:
        """Evaluate alert rules on demand."""
        triggered = await self._check_alerts()
        return _json({
            "rules": [rule.to_dict() for rule in load_rules(self.alerts_file)],
            "triggered": triggered,
            "events": self.events.read(limit=50, event="alert"),
        })

    async def list_tokens_view(self, _request: web.Request) -> web.Response:
        """List public metadata for API tokens."""
        return _json({"tokens": list_tokens(self.tokens_file), "roles": list(ROLE_CHOICES)})

    async def create_token_view(self, request: web.Request) -> web.Response:
        """Create a scoped API token and return its secret once."""
        payload = await _body(request)
        token, secret = create_token(
            payload.get("name"),
            payload.get("role"),
            path=self.tokens_file,
            expires_in_days=payload.get("expires_in_days"),
        )
        self.events.append(
            "token_created",
            f"API token created: {token.name}",
            token_id=token.id,
            role=token.role,
        )
        return _json({"token": token.public_dict(), "secret": secret}, status=201)

    async def revoke_token_view(self, request: web.Request) -> web.Response:
        """Revoke one API token by id."""
        token_id = request.match_info["token_id"]
        if not revoke_token(token_id, path=self.tokens_file):
            return _error("API token not found", status=404)
        self.events.append("token_revoked", "API token revoked", token_id=token_id)
        return _json({"deleted": True})

    async def export_backup_view(self, _request: web.Request) -> web.Response:
        """Return a portable JSON backup of dashboard state and pipelines."""
        data = export_backup(self.settings, self.preferences, entries=self.catalog)
        response = _json(data)
        response.headers["Content-Disposition"] = 'attachment; filename="nadzoring-backup.json"'
        return response

    async def import_backup_view(self, request: web.Request) -> web.Response:
        """Validate and import a full dashboard backup."""
        payload = await _body(request)
        backup = payload.get("backup")
        mode = payload.get("mode", "merge")
        if not isinstance(mode, str):
            raise TypeError("'mode' must be a string")
        updated, counts = import_backup(
            self.settings,
            backup,
            current_preferences=self.preferences,
            mode=mode,
            entries=self.catalog,
        )
        self.preferences = updated
        self.widgets = load_widgets(self.widgets_path, entries=self.catalog)
        self.events.append("backup_import", "Dashboard backup imported", mode=mode, **counts)
        return _json({"ok": True, "counts": counts, "preferences": updated.to_dict()})

    async def get_thirdparty_view(self, _request: web.Request) -> web.Response:
        """Return the editable thirdparty configuration."""
        return _json(load_editor_payload(self.config_file))

    async def update_thirdparty_view(self, request: web.Request) -> web.Response:
        """Validate and save thirdparty tools into nadzoring.toml."""
        payload = await _body(request)
        saved = save_editor_payload(self.config_file, payload)
        self.events.append(
            "thirdparty",
            "Thirdparty configuration updated",
            tools=len(saved["tools"]),
        )
        return _json(saved)

    async def run_retention_view(self, _request: web.Request) -> web.Response:
        """Apply retention policies immediately."""
        stats = self._apply_retention()
        self.events.append("retention", "Retention cleanup completed", **stats)
        return _json(stats)

    async def get_settings(self, _request: web.Request) -> web.Response:
        """Return stored dashboard preferences and built-in defaults."""
        defaults = default_preferences(run_timeout=self.settings.run_timeout)
        return _json({
            "preferences": self.preferences.to_dict(),
            "defaults": defaults.to_dict(),
            "integrations": self._integrations_info(),
        })

    async def update_settings(self, request: web.Request) -> web.Response:
        """Validate, persist and apply dashboard preferences."""
        payload = await _body(request)
        updated = update_preferences(self.preferences, payload)
        save_preferences(updated, self.preferences_path)
        self.preferences = updated
        self.events.append(
            "settings",
            "Dashboard settings updated",
            theme=updated.theme,
            accent=updated.accent,
            language=updated.language,
            default_view=updated.default_view,
            compact=updated.compact,
            show_charts=updated.show_charts,
            auto_refresh_seconds=updated.auto_refresh_seconds,
            table_rows=updated.table_rows,
            default_export_format=updated.default_export_format,
            monitoring_history_hours=updated.monitoring_history_hours,
            monitoring_refresh_seconds=updated.monitoring_refresh_seconds,
            history_default_hours=updated.history_default_hours,
            logs_default_limit=updated.logs_default_limit,
            default_report_format=updated.default_report_format,
            confirm_destructive=updated.confirm_destructive,
            chart_points=updated.chart_points,
            reduce_motion=updated.reduce_motion,
            retention_runs=updated.retention_runs,
            retention_artifact_days=updated.retention_artifact_days,
            retention_report_days=updated.retention_report_days,
            telegram_enabled=updated.telegram_enabled,
        )
        self._apply_retention()
        defaults = default_preferences(run_timeout=self.settings.run_timeout)
        return _json({
            "preferences": updated.to_dict(),
            "defaults": defaults.to_dict(),
            "integrations": self._integrations_info(),
        })

    async def export_view(self, request: web.Request) -> web.Response:
        """Convert a command result to Prometheus, Grafana or other formats."""
        payload = await _body(request)
        fmt = payload.get("format")
        result = payload.get("result")
        if not isinstance(fmt, str) or not fmt:
            raise TypeError("'format' is required")
        if not isinstance(result, dict):
            raise TypeError("'result' must be an object")
        exported = export_result(fmt, result)
        command = str(result.get("command") or "")
        self.events.append(
            "export",
            f"Exported {command} as {fmt}",
            command=command,
            format=fmt,
            size=len(exported["content"]),
        )
        return _json(exported)

    def build(self) -> web.Application:
        """Create and route the aiohttp application."""
        @web.middleware
        async def security(request: web.Request, handler: Any) -> web.StreamResponse:
            """Apply security headers around every response."""
            return await self.security_middleware(request, handler)

        @web.middleware
        async def auth(request: web.Request, handler: Any) -> web.StreamResponse:
            """Apply authentication and CSRF checks."""
            return await self.auth_middleware(request, handler)

        app = web.Application(
            client_max_size=_MAX_BODY,
            middlewares=[security, error_middleware, auth],
        )
        app.on_startup.append(self._on_startup)
        app.on_cleanup.append(self._on_cleanup)
        app.router.add_get("/", self.index)
        app.router.add_get("/api/health", self.health)
        app.router.add_get("/metrics", self.metrics_view)
        app.router.add_get("/api/auth/status", self.auth_status)
        app.router.add_post("/api/auth/login", self.login)
        app.router.add_post("/api/auth/logout", self.logout)
        app.router.add_get("/api/commands", self.commands)
        app.router.add_get("/api/overview", self.overview)
        app.router.add_get("/api/history", self.history_view)
        app.router.add_get("/api/logs", self.logs_view)
        app.router.add_post("/api/run", self.run_view)
        app.router.add_get("/api/settings", self.get_settings)
        app.router.add_put("/api/settings", self.update_settings)
        app.router.add_put("/api/ui-state", self.update_ui_state_view)
        app.router.add_get("/api/alerts", self.list_alerts_view)
        app.router.add_post("/api/alerts", self.create_alert_view)
        app.router.add_post("/api/alerts/check", self.check_alerts_view)
        app.router.add_put("/api/alerts/{rule_id}", self.update_alert_view)
        app.router.add_delete("/api/alerts/{rule_id}", self.delete_alert_view)
        app.router.add_get("/api/tokens", self.list_tokens_view)
        app.router.add_post("/api/tokens", self.create_token_view)
        app.router.add_delete("/api/tokens/{token_id}", self.revoke_token_view)
        app.router.add_get("/api/backup/export", self.export_backup_view)
        app.router.add_post("/api/backup/import", self.import_backup_view)
        app.router.add_get("/api/thirdparty", self.get_thirdparty_view)
        app.router.add_put("/api/thirdparty", self.update_thirdparty_view)
        app.router.add_post("/api/retention/run", self.run_retention_view)
        app.router.add_post("/api/export", self.export_view)
        app.router.add_get("/api/monitoring/widgets", self.list_widgets_view)
        app.router.add_post("/api/monitoring/widgets", self.create_widget_view)
        app.router.add_put("/api/monitoring/widgets/{widget_id}", self.update_widget_view)
        app.router.add_delete("/api/monitoring/widgets/{widget_id}", self.delete_widget_view)
        app.router.add_post("/api/monitoring/widgets/{widget_id}/run", self.run_widget_view)
        app.router.add_post("/api/monitoring/layout", self.save_layout_view)
        app.router.add_post("/api/monitoring/reset", self.reset_layout_view)
        app.router.add_get("/api/pipelines", self.list_pipelines)
        app.router.add_post("/api/pipelines", self.create_pipeline_view)
        app.router.add_post("/api/pipelines/import", self.import_pipeline_view)
        app.router.add_get("/api/pipelines/templates", self.pipeline_templates_view)
        app.router.add_get("/api/pipelines/runs/{run_id}", self.get_pipeline_run_view)
        app.router.add_get(
            "/api/pipelines/runs/{run_id}/artifacts/{artifact_name}",
            self.download_pipeline_artifact_view,
        )
        app.router.add_get("/api/pipelines/{pipeline_id}/export", self.export_pipeline_view)
        app.router.add_get("/api/pipelines/{pipeline_id}/runs", self.list_pipeline_runs_view)
        app.router.add_get("/api/pipelines/{pipeline_id}/versions", self.list_pipeline_versions_view)
        app.router.add_get("/api/pipelines/{pipeline_id}/versions/{version}", self.get_pipeline_version_view)
        app.router.add_get("/api/pipelines/{pipeline_id}/diff", self.diff_pipeline_versions_view)
        app.router.add_post("/api/pipelines/{pipeline_id}/versions/{version}/restore", self.restore_pipeline_version_view)
        app.router.add_put("/api/pipelines/{pipeline_id}", self.update_pipeline_view)
        app.router.add_delete("/api/pipelines/{pipeline_id}", self.delete_pipeline_view)
        app.router.add_post("/api/pipelines/{pipeline_id}/run", self.run_pipeline_view)
        app.router.add_post("/api/pipelines/{pipeline_id}/run/stream", self.run_pipeline_stream_view)
        app.router.add_get("/api/reports", self.list_reports_view)
        app.router.add_post("/api/reports", self.create_report_view)
        app.router.add_delete("/api/reports/{report_id}", self.delete_report_view)
        app.router.add_get("/api/reports/{report_id}/download", self.download_report_view)
        app.router.add_static("/static/", self.settings.static_dir)
        return app


def create_app(settings: WebSettings | None = None) -> web.Application:
    """Create the dashboard application.

    Args:
        settings: Optional runtime settings; defaults are used when omitted.

    Returns:
        Configured :class:`aiohttp.web.Application`.
    """
    return Dashboard(settings or default_settings()).build()


def run_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    *,
    open_browser: bool = False,
    settings: WebSettings | None = None,
) -> None:
    """Start the dashboard server.

    Args:
        host: Bind address.
        port: Bind port.
        open_browser: Open the dashboard URL in the default browser.
        settings: Optional dashboard settings.
    """
    app = create_app(settings)
    url = f"http://{host}:{port}"
    if open_browser:
        threading.Timer(0.8, webbrowser.open, args=(url,)).start()
    web.run_app(app, host=host, port=port, print=None)
