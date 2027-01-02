"""Local aiohttp application serving the Nadzoring dashboard."""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
import math
import secrets
import threading
import time
import uuid
import webbrowser
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from types import MappingProxyType
from typing import Any, cast
from urllib.parse import urlsplit

from aiohttp import web

from nadzoring import __version__
from nadzoring._native import NATIVE_FUNCTIONS, RUNTIMES, native_available
from nadzoring.config import (
    SUPPORTED_EC_CURVES,
    SUPPORTED_HASHES,
    SUPPORTED_KEY_ALGORITHMS,
    SUPPORTED_SSH_ALGORITHMS,
    SUPPORTED_SYMMETRIC_CIPHERS,
    NadzoringConfig,
    default_history_path,
    load_config,
    resolve_config_path,
)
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
from nadzoring.mcp.sdk import mcp_sdk_installed
from nadzoring.mcp.snippets import client_config_snippets
from nadzoring.pipeline.converters import convert_pipeline
from nadzoring.pipeline.files import parse_pipeline_text
from nadzoring.pipeline.library import get_template as get_pipeline_template
from nadzoring.pipeline.library import list_templates as list_pipeline_templates
from nadzoring.pipeline.store import (
    append_run,
    artifact_path,
    export_pipeline_text,
    load_runs,
    read_artifact_bytes,
    save_run_artifacts,
)
from nadzoring.pipeline.versions import (
    diff_documents,
    get_version,
    list_versions,
)
from nadzoring.security.at_rest import StorageEncryptionError, load_storage_key, storage_key_path
from nadzoring.security.crypto import CryptoPolicy
from nadzoring.security.crypto_tools import (
    asymmetric_decrypt,
    asymmetric_encrypt,
    create_self_signed_certificate,
    describe_plaintext,
    generate_keypair,
    generate_ssh_keypair,
    inspect_certificate,
    secure_random,
    sign_data,
    ssh_public_key_fingerprint,
    symmetric_decrypt,
    symmetric_encrypt,
    verify_signature,
)
from nadzoring.security.crypto_workflow import run_crypto_workflow
from nadzoring.security.owasp import OwaspRuntimeContext, audit_owasp_2026, owasp_markdown
from nadzoring.web.alerts import (
    alerts_path,
    create_alert,
    evaluate_history_alerts,
    evaluate_monitoring_alerts,
    evaluate_pipeline_alerts,
    load_alerts,
    save_alerts,
    update_alert,
)
from nadzoring.web.analytics import history_series, run_series, status_counts
from nadzoring.web.auth import AuthConfig, AuthError, default_auth_path, load_auth
from nadzoring.web.backup import BACKUP_FORMAT, BACKUP_VERSION, collect_backup, persist_backup, validate_backup
from nadzoring.web.catalog import build_catalog, catalog_groups
from nadzoring.web.export import EXPORT_FORMATS, export_result
from nadzoring.web.logs import EventLog, default_log_path
from nadzoring.web.mcp_control import McpServerManager
from nadzoring.web.metrics import render_metrics
from nadzoring.web.notifications import (
    NOTIFICATION_EVENTS,
    NotificationConfig,
    load_notification_config,
    notifications_path,
    notify_event,
    save_notification_config,
    send_telegram_message,
    update_notification_config,
)
from nadzoring.web.pipelines import (
    create_pipeline,
    delete_pipeline,
    execute_pipeline,
    load_pipelines,
    pipelines_path,
    update_pipeline,
)
from nadzoring.web.preferences import (
    RSA_BITS_CHOICES,
    DashboardPreferences,
    default_preferences,
    legacy_telegram_payload,
    load_preferences,
    preferences_path,
    save_preferences,
    update_preferences,
)
from nadzoring.web.reports import (
    ReportError,
    default_reports_dir,
    delete_report,
    find_report,
    generate_report,
    load_reports,
    report_file,
)
from nadzoring.web.results import (
    MAX_SAVED_RESULTS,
    delete_result,
    get_result,
    load_result_commands,
    load_results,
    result_metadata,
    save_result,
)
from nadzoring.web.retention import apply_retention
from nadzoring.web.runner import CommandResult, run_command
from nadzoring.web.thirdparty_editor import editor_payload, save_editor_payload
from nadzoring.web.tokens import (
    TOKEN_ROLES,
    authenticate_token,
    create_token,
    delete_token,
    load_tokens,
    public_token,
    role_allows,
    save_tokens,
    tokens_path,
    update_token,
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
_MAX_JSON_DEPTH: int = 32
_MAX_JSON_NODES: int = 50_000
_RECENT_RUNS: int = 50
_HISTORY_ROWS: int = 200
_SESSION_COOKIE: str = "nadzoring_session"
_PUBLIC_PATHS: frozenset[str] = frozenset(("/", "/api/health", "/api/auth/status", "/api/auth/login"))
_UNSAFE_METHODS: frozenset[str] = frozenset(("POST", "PUT", "PATCH", "DELETE"))
_LOGIN_WINDOW_SECONDS: float = 60.0
_LOGIN_MAX_FAILURES: int = 5
_MAX_HISTORY_HOURS: float = 8760.0
_MAX_QUERY_TEXT: int = 512
_MAX_LOGS_LIMIT: int = 1000
_MAX_SESSIONS: int = 100
_MONITOR_TICK_SECONDS: float = 1.0
_FILENAME_SLUG_LENGTH: int = 48
_FILENAME_ALLOWED_CHARACTERS: frozenset[str] = frozenset(("_", "-"))
_UUID_SUFFIX_LENGTH: int = 12
_SECONDS_PER_HOUR: int = 3600
_MAX_USERNAME_LENGTH: int = 64
_MAX_PASSWORD_LENGTH: int = 1024
_MAX_TOTP_LENGTH: int = 16
_MAX_FILTER_LENGTH: int = 64
_MAX_LIST_LIMIT: int = 200
_MAX_ERROR_TEXT: int = 200
_MAX_DETAIL_TEXT: int = 300
_HISTORY_SUMMARY_LIMIT: int = 10
_HISTORY_SERIES_LIMIT: int = 20
_TOKEN_BYTES: int = 32
_CSRF_BYTES: int = 24
_MIN_RSA_BITS: int = 2048
_MAX_RSA_BITS: int = 8192
_MAX_CERT_DAYS: int = 3650
_DEFAULT_RANDOM_BYTES: int = 32
_BROWSER_OPEN_DELAY: float = 0.8
_ZERO_FLOAT: float = float(0)
_JSON_DUMPS = partial(json.dumps, ensure_ascii=False, default=str)
_HTTP_OK: int = 200
_HTTP_CREATED: int = 201
_HTTP_BAD_REQUEST: int = 400
_HTTP_UNAUTHORIZED: int = 401
_HTTP_FORBIDDEN: int = 403
_HTTP_NOT_FOUND: int = 404
_HTTP_CONFLICT: int = 409
_HTTP_PAYLOAD_TOO_LARGE: int = 413
_HTTP_UNPROCESSABLE_ENTITY: int = 422
_HTTP_TOO_MANY_REQUESTS: int = 429
_HTTP_INTERNAL_SERVER_ERROR: int = 500
_HTTP_BAD_GATEWAY: int = 502
_HTTP_SERVICE_UNAVAILABLE: int = 503
_FIELD_ERROR: str = "error"
_FIELD_ID: str = "id"
_FIELD_OK: str = "ok"
_FIELD_NAME: str = "name"
_FIELD_PIPELINE_ID: str = "pipeline_id"
_MISSING: object = object()
_CSP: str = (
    "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; "
    "form-action 'self'; frame-src 'self'; img-src 'self' data:; font-src 'self'; "
    "style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; "
    "worker-src 'none'; manifest-src 'self'; media-src 'none'"
)
_REPORT_CONTENT_TYPES: Mapping[str, str] = MappingProxyType({
    "html": "text/html; charset=utf-8",
    "html_table": "text/html; charset=utf-8",
    "json": "application/json; charset=utf-8",
    "csv": "text/csv; charset=utf-8",
    "markdown": "text/markdown; charset=utf-8",
})
_ARTIFACT_CONTENT_TYPES: frozenset[str] = frozenset((
    "text/plain; charset=utf-8",
    "application/json",
))


def _safe_filename_part(value: Any, fallback: str = "pipeline") -> str:
    """Sanitise a pipeline identifier for use in a download filename."""
    text = str(value or "")
    cleaned = "".join(
        character for character in text if character.isalnum() or character in _FILENAME_ALLOWED_CHARACTERS
    )
    return cleaned[:_FILENAME_SLUG_LENGTH] or fallback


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
        disable_auth: Run without authentication even if a credential store exists.
        metrics_enabled: Expose Prometheus metrics on ``/metrics``.
        metrics_token: Optional bearer token protecting ``/metrics``.
        mcp_host: Loopback host advertised for the MCP HTTP transport.
        mcp_port: Loopback port advertised for the MCP HTTP transport.
        mcp_allow_mutating: Whether mutating MCP tools are enabled.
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
    disable_auth: bool = False
    metrics_enabled: bool = True
    metrics_token: str | None = None
    config_file: Path | None = None
    mcp_host: str = "127.0.0.1"
    mcp_port: int = 8766
    mcp_allow_mutating: bool = False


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
    disable_auth: bool = False,
) -> WebSettings:
    """Build dashboard settings from CLI overrides and ``nadzoring.toml``.

    Args:
        config: Active Nadzoring configuration.
        auth_file: Optional auth-store path override.
        reports_dir: Optional report-directory override.
        log_file: Optional event-log path override.
        session_hours: Optional session lifetime override.
        cookie_secure: Optional Secure cookie override.
        disable_auth: Disable authentication even when a credential store exists.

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
        session_ttl_hours=config.web_session_hours if session_hours is None else session_hours,
        cookie_secure=config.web_cookie_secure if cookie_secure is None else cookie_secure,
        disable_auth=disable_auth,
        metrics_enabled=config.web_metrics_enabled,
        metrics_token=config.web_metrics_token,
        config_file=config.source or resolve_config_path(),
        mcp_host=config.mcp_host,
        mcp_port=config.mcp_port,
        mcp_allow_mutating=config.mcp_allow_mutating,
    )


def default_settings() -> WebSettings:
    """Return settings rooted at the package static directory and XDG state.

    Returns:
        Default web settings.
    """
    return settings_from_config(load_config())


def _json(value: Any, *, status: int = _HTTP_OK) -> web.Response:
    """Build a JSON response."""
    return web.json_response(value, status=status, dumps=_JSON_DUMPS)


def _error(message: str, *, status: int = _HTTP_BAD_REQUEST, headers: dict[str, str] | None = None) -> web.Response:
    """Build a JSON error response with optional headers."""
    response = _json({_FIELD_ERROR: message}, status=status)
    if headers:
        response.headers.update(headers)
    return response


@web.middleware
async def error_middleware(request: web.Request, handler: Any) -> web.StreamResponse:
    """Convert expected exceptions into JSON API errors."""
    try:
        return cast(web.StreamResponse, await handler(request))
    except web.HTTPException as exc:
        if exc.status == _HTTP_PAYLOAD_TOO_LARGE:
            return _error("Request body is too large", status=_HTTP_PAYLOAD_TOO_LARGE)
        raise
    except StorageEncryptionError:
        logger.warning("Storage decryption failed for %s %s", request.method, request.path)
        return _error("Storage decryption failed", status=_HTTP_INTERNAL_SERVER_ERROR)
    except Exception as exc:
        if isinstance(exc, (TypeError, ValueError)):
            return _error(str(exc), status=_HTTP_BAD_REQUEST)
        logger.exception("Unhandled web error for %s %s", request.method, request.path)
        return _error("Internal server error", status=_HTTP_INTERNAL_SERVER_ERROR)


def _validate_json_limits(payload: Any) -> None:
    """Reject deeply nested or excessively large JSON payloads."""
    stack: list[tuple[Any, int]] = [(payload, 0)]
    nodes = 0
    while stack:
        value, depth = stack.pop()
        if depth > _MAX_JSON_DEPTH:
            raise ValueError("Request body JSON is nested too deeply")
        nodes += 1
        if nodes > _MAX_JSON_NODES:
            raise ValueError("Request body JSON is too large")
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError("Request body must contain finite numbers")
        if isinstance(value, dict):
            nodes += len(value)
            if nodes > _MAX_JSON_NODES:
                raise ValueError("Request body JSON is too large")
            stack.extend((item, depth + 1) for item in value.values())
        elif isinstance(value, list):
            stack.extend((item, depth + 1) for item in value)


async def _body(request: web.Request) -> dict[str, Any]:
    """Read and validate a JSON object body with size and depth limits."""
    if request.content_type != "application/json":
        raise ValueError("Request Content-Type must be application/json")
    if request.content_length is not None and request.content_length > _MAX_BODY:
        raise web.HTTPRequestEntityTooLarge(max_size=_MAX_BODY, actual_size=request.content_length)
    try:
        payload = await request.json()
    except web.HTTPException:
        raise
    except ValueError as exc:
        raise ValueError("Request body must be valid JSON") from exc
    if not isinstance(payload, dict):
        raise TypeError("Request body must be a JSON object")
    _validate_json_limits(payload)
    return payload


async def _optional_body(request: web.Request) -> dict[str, Any]:
    """Read a JSON object body, returning an empty mapping when absent."""
    if request.content_length in {None, 0}:
        return {}
    return await _body(request)


_json_body = _body
_load_body = _body
_parse_body = _body
_read_body = _body
_request_body = _body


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
    if not math.isfinite(hours) or hours <= 0 or hours > _MAX_HISTORY_HOURS:
        raise ValueError(f"hours must be between 0 and {_MAX_HISTORY_HOURS:.0f}, or 'all'")
    return hours


def _requested_timeout(payload: dict[str, Any], default: float) -> float:
    """Validate a request timeout override."""
    value = payload.get("timeout")
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise TypeError("'timeout' must be a positive number")
    if value <= 0:
        raise ValueError("'timeout' must be a positive number")
    if math.isfinite(float(value)):
        return float(value)
    raise ValueError("'timeout' must be a positive number")


def _owasp_framework(request: web.Request) -> str:
    """Validate the optional OWASP framework query parameter."""
    framework = request.query.get("framework", "all")
    if framework not in {"all", "web", "genai", "llm", "agentic"}:
        raise ValueError("framework must be one of: all, web, genai, llm, agentic")
    return framework


def _owasp_format(request: web.Request) -> str:
    """Validate the OWASP report export format query parameter."""
    fmt = request.query.get("format", "json")
    if fmt not in {"json", "markdown"}:
        raise ValueError("format must be one of: json, markdown")
    return fmt


def _payload_choice(payload: dict[str, Any], key: str, default: str, allowed: tuple[str, ...]) -> str:
    """Read an optional string constrained to allowed choices."""
    value = payload.get(key)
    if value is None:
        return default
    if not isinstance(value, str) or value not in allowed:
        options = ", ".join(allowed)
        raise ValueError(f"'{key}' must be one of: {options}")
    return value


def _payload_runtime(payload: dict[str, Any]) -> str | None:
    """Read an optional run-wide runtime override, keeping stored defaults when omitted."""
    if payload.get("runtime") is None:
        return None
    return _payload_choice(payload, "runtime", "auto", RUNTIMES)


def _run_summary(result: CommandResult) -> dict[str, Any]:
    """Build the compact run record used by the dashboard."""
    return {
        _FIELD_ID: uuid.uuid4().hex[:_UUID_SUFFIX_LENGTH],
        "timestamp": utc_now(),
        "command": result.command,
        _FIELD_OK: result.ok,
        "exit_code": result.exit_code,
        "duration_ms": result.duration_ms,
        _FIELD_ERROR: result.error,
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
        self.auth_required = not settings.disable_auth and settings.auth_file.exists()
        self.catalog = build_catalog()
        self.command_ids = {entry[_FIELD_ID] for entry in self.catalog}
        self.groups = catalog_groups(self.catalog)
        self._monitorable_cache: list[str] = [
            command for command in MONITORABLE_COMMANDS if command in self.command_ids
        ]
        self._commands_body: bytes | None = None
        self.events = EventLog(settings.log_file)
        self.preferences_path = preferences_path(settings.log_file)
        self.preferences: DashboardPreferences = load_preferences(
            self.preferences_path,
            default_run_timeout=settings.run_timeout,
        )
        self.alerts_file = alerts_path(settings.log_file)
        self.alerts: list[dict[str, Any]] = load_alerts(self.alerts_file)
        self.notifications_file = notifications_path(settings.log_file)
        self.notifications: NotificationConfig = load_notification_config(self.notifications_file)
        if not self.notifications_file.exists():
            legacy_notifications = legacy_telegram_payload(self.preferences_path)
            if legacy_notifications is not None:
                try:
                    self.notifications = update_notification_config(NotificationConfig(), legacy_notifications)
                    save_notification_config(self.notifications, self.notifications_file)
                except (TypeError, ValueError):
                    self.notifications = NotificationConfig()
        self.tokens_file = tokens_path(settings.log_file)
        self.mcp_manager = McpServerManager(
            host=settings.mcp_host,
            port=settings.mcp_port,
            allow_mutating=settings.mcp_allow_mutating,
            tokens_file=self.tokens_file,
            config_file=settings.config_file,
        )
        self.active_pipeline_runs: dict[str, dict[str, Any]] = {}
        self.startup_retention = apply_retention(settings, self.preferences)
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

    @web.middleware
    async def security_middleware(self, request: web.Request, handler: Any) -> web.StreamResponse:
        """Attach security headers and cache policy to every response."""
        response = cast(web.StreamResponse, await handler(request))
        self._apply_security_headers(response)
        response.headers.setdefault("Content-Security-Policy", _CSP)
        if self.preferences.crypto_mode:
            response.headers.setdefault("Cross-Origin-Embedder-Policy", "require-corp")
            response.headers.setdefault("Cache-Control", "no-store")
        response.headers["Server"] = "Nadzoring"
        if request.path.startswith("/api/") or request.path == "/":
            response.headers.setdefault("Cache-Control", "no-store")
        if self.settings.cookie_secure:
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return response

    @web.middleware
    async def auth_middleware(self, request: web.Request, handler: Any) -> web.StreamResponse:
        """Authenticate sessions or scoped API tokens and enforce CSRF/roles."""
        if request.method in _UNSAFE_METHODS and not _same_origin(request):
            return _error("Cross-origin request rejected", status=_HTTP_FORBIDDEN)
        if request.path in _PUBLIC_PATHS or request.path.startswith("/static/"):
            return cast(web.StreamResponse, await handler(request))
        try:
            config = self._auth_config()
        except AuthError as exc:
            logger.warning("Invalid authentication store: %s", exc)
            return _error("Authentication configuration is invalid", status=_HTTP_SERVICE_UNAVAILABLE)
        if request.path == "/metrics" and self.settings.metrics_enabled and self.settings.metrics_token:
            return cast(web.StreamResponse, await handler(request))
        token_response = await self._api_token_response(request, handler)
        if token_response is not None:
            return token_response
        if config is None:
            return cast(web.StreamResponse, await handler(request))
        session = self._session_from_request(request)
        if session is None:
            return _error("Authentication required", status=_HTTP_UNAUTHORIZED)
        return await self._authorize_session(request, session, handler)

    async def index(self, _request: web.Request) -> web.StreamResponse:
        """Serve the SPA shell."""
        return web.FileResponse(self.settings.static_dir / "index.html")

    async def health(self, _request: web.Request) -> web.Response:
        """Expose a lightweight health probe."""
        return _json({"status": _FIELD_OK, "version": __version__})

    async def auth_status(self, request: web.Request) -> web.Response:
        """Return public auth requirements and the current session state."""
        try:
            config = self._auth_config()
        except AuthError as exc:
            logger.warning("Invalid authentication store: %s", exc)
            return _error("Authentication configuration is invalid", status=_HTTP_SERVICE_UNAVAILABLE)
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
            return _error("Authentication configuration is invalid", status=_HTTP_SERVICE_UNAVAILABLE)
        if config is None:
            return _error("Authentication is not configured", status=_HTTP_BAD_REQUEST)
        payload = await _json_body(request)
        username = payload.get("username")
        password = payload.get("password")
        totp = payload.get("totp")
        if not isinstance(username, str) or not isinstance(password, str):
            raise TypeError("'username' and 'password' must be strings")
        if totp is not None and not isinstance(totp, str):
            raise TypeError("'totp' must be a string")
        username_too_long = len(username) > _MAX_USERNAME_LENGTH
        password_too_long = len(password) > _MAX_PASSWORD_LENGTH
        totp_too_long = totp is not None and len(totp) > _MAX_TOTP_LENGTH
        if username_too_long or password_too_long or totp_too_long:
            raise ValueError("Credentials are too long")
        remote = request.remote or "unknown"
        if self._too_many_failures(remote):
            self.events.append(
                "login_failed",
                "Login rate limit exceeded",
                level="warning",
                username=username[:_MAX_USERNAME_LENGTH],
                ip=remote,
            )
            return _error(
                "Too many failed login attempts. Try again later.",
                status=_HTTP_TOO_MANY_REQUESTS,
                headers={"Retry-After": str(int(_LOGIN_WINDOW_SECONDS))},
            )
        if not config.verify(username, password, totp):
            self._record_failure(remote)
            self.events.append(
                "login_failed",
                "Invalid credentials",
                level="warning",
                username=username[:_MAX_USERNAME_LENGTH],
                ip=remote,
            )
            return _error("Invalid username, password or TOTP code", status=_HTTP_UNAUTHORIZED)
        self.login_failures.pop(remote, None)
        self.sessions = {key: item for key, item in self.sessions.items() if item.expires_at > time.time()}
        if len(self.sessions) >= _MAX_SESSIONS:
            oldest = min(self.sessions, key=lambda key: self.sessions[key].expires_at)
            self.sessions.pop(oldest, None)
        token = secrets.token_urlsafe(_TOKEN_BYTES)
        csrf_token = secrets.token_urlsafe(_CSRF_BYTES)
        self.sessions[token] = Session(
            username=config.username,
            csrf_token=csrf_token,
            expires_at=time.time() + self._cookie_max_age(),
        )
        self.events.append("login", f"User {config.username} signed in", username=config.username, ip=remote)
        response = _json({_FIELD_OK: True, "username": config.username, "csrf_token": csrf_token})
        self._set_session_cookie(response, token)
        return response

    async def logout(self, request: web.Request) -> web.Response:
        """Destroy the current session and clear its cookie."""
        token = request.cookies.get(_SESSION_COOKIE)
        if token:
            self.sessions.pop(token, None)
        username = request.get("username")
        display_name = username or "local"
        self.events.append("logout", f"User {display_name} signed out", username=username)
        response = _json({_FIELD_OK: True})
        response.del_cookie(_SESSION_COOKIE, path="/")
        response.headers["Clear-Site-Data"] = '"cache", "cookies", "storage"'
        return response

    async def commands(self, _request: web.Request) -> web.Response:
        """Return the complete command catalog and available export formats."""
        if self._commands_body is None:
            payload = {
                "version": __version__,
                "commands": self.catalog,
                "groups": self.groups,
                "export_formats": list(EXPORT_FORMATS),
                "monitorable_commands": self._monitorable_commands(),
                "runtimes": list(RUNTIMES),
                "native": {
                    "available": native_available(),
                    "functions": list(NATIVE_FUNCTIONS),
                },
            }
            self._commands_body = _JSON_DUMPS(payload).encode("utf-8")
        return web.Response(body=self._commands_body, content_type="application/json", charset="utf-8")

    async def overview(self, _request: web.Request) -> web.Response:
        """Aggregate dashboard counters, recent runs, reports and history."""
        runs = list(self.runs)
        success = sum(1 for run in runs if run[_FIELD_OK])
        success_pct = round(success / len(runs) * 100, 1) if runs else _ZERO_FLOAT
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
            "pipelines": len(self._load_pipelines()),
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
                "summary": history_payload["summary"][:_HISTORY_SUMMARY_LIMIT],
                "trend": history_payload["trend"][:_HISTORY_SUMMARY_LIMIT],
                "status_counts": history_payload["status_counts"],
                "series": history_payload["series"][:_HISTORY_SERIES_LIMIT],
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
            _query_text(request, "kind", max_length=_MAX_FILTER_LENGTH),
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
        if level is not None and level not in {"debug", "info", "warning", _FIELD_ERROR}:
            raise ValueError("level must be one of: debug, info, warning, error")
        events = self.events.read(
            limit=limit,
            level=level,
            event=_query_text(request, "event", max_length=_MAX_FILTER_LENGTH),
        )
        return _json({"events": events, "total": len(events)})

    async def run_view(self, request: web.Request) -> web.Response:
        """Execute one command in a subprocess."""
        payload = await _load_body(request)
        command = payload.get("command")
        values = payload.get("values")
        if values is None:
            values = {}
        if not isinstance(command, str) or not command:
            raise TypeError("'command' is required")
        if command not in self.command_ids:
            return _error(f"Unknown command: {command}", status=_HTTP_NOT_FOUND)
        if not isinstance(values, dict):
            raise TypeError("'values' must be an object")
        timeout = _requested_timeout(payload, self.preferences.run_timeout)
        runtime = _payload_choice(payload, "runtime", "auto", RUNTIMES)
        encrypt_override = payload.get("encrypt")
        if encrypt_override is not None and not isinstance(encrypt_override, bool):
            raise TypeError("'encrypt' must be a boolean")
        save_encrypted = self.preferences.encrypt_results if encrypt_override is None else encrypt_override
        async with self.semaphore:
            result = await run_command(
                command,
                values,
                timeout=timeout,
                entries=self.catalog,
                runtime=runtime,
            )
        self._record_run(result)
        response_payload = result.as_dict()
        if save_encrypted:
            try:
                key = self._storage_key(create=True)
                record = save_result(result.as_dict(), self.settings.log_file, key=key)
                response_payload["encrypted_result_id"] = record[_FIELD_ID]
                self.events.append(
                    "result",
                    "Command result encrypted and stored",
                    result_id=record[_FIELD_ID],
                    command=result.command,
                )
            except (OSError, ValueError) as exc:
                self.events.append(
                    "result",
                    "Command result encryption failed",
                    level=_FIELD_ERROR,
                    command=result.command,
                    error=str(exc)[:_MAX_ERROR_TEXT],
                )
        if not result.ok:
            failure_reason = result.error or result.exit_code
            await self._notify_telegram(
                "command_failure",
                f"Command {command} failed: {failure_reason}",
            )
        return _json(response_payload)

    async def list_results_view(self, request: web.Request) -> web.Response:
        """List metadata for saved encrypted command results, optionally per command."""
        raw_limit = request.query.get("limit", "50")
        try:
            limit = int(raw_limit)
        except ValueError as exc:
            raise ValueError("limit must be an integer") from exc
        if not 1 <= limit <= _MAX_LIST_LIMIT:
            raise ValueError("limit must be between 1 and 200")
        command = request.query.get("command") or None
        key = self._storage_key(create=False)
        records = load_results(self.settings.log_file, key=key, limit=limit, command=command)
        return _json({
            "results": [result_metadata(record) for record in records],
            "commands": load_result_commands(self.settings.log_file, key=key, limit=MAX_SAVED_RESULTS),
            "command_filter": command,
            "encrypted": True,
            "encryption_enabled": self.preferences.encrypt_results,
            "key_present": key is not None,
        })

    async def save_result_view(self, request: web.Request) -> web.Response:
        """Manually save one command result encrypted at rest."""
        payload = await _parse_body(request)
        raw = payload.get("result", payload) if isinstance(payload, dict) else payload
        key = self._storage_key(create=True)
        record = save_result(raw, self.settings.log_file, key=key)
        self.events.append(
            "result",
            "Command result stored encrypted",
            result_id=record[_FIELD_ID],
            command=record["command"],
        )
        return _json({**result_metadata(record), "encrypted": True}, status=_HTTP_CREATED)

    async def get_result_view(self, request: web.Request) -> web.Response:
        """Return one decrypted saved command result."""
        key = self._storage_key(create=False)
        record = get_result(request.match_info["result_id"], self.settings.log_file, key=key)
        if record is None:
            return _error("Saved result not found", status=_HTTP_NOT_FOUND)
        return _json({**record, "encrypted": True})

    async def delete_result_view(self, request: web.Request) -> web.Response:
        """Delete one saved command result."""
        result_id = request.match_info["result_id"]
        key = self._storage_key(create=False)
        if not delete_result(result_id, self.settings.log_file, key=key):
            return _error("Saved result not found", status=_HTTP_NOT_FOUND)
        self.events.append("result", "Saved command result deleted", result_id=result_id)
        return _json({"deleted": True})

    async def list_pipelines(self, _request: web.Request) -> web.Response:
        """Return stored pipelines."""
        return _json({"pipelines": self._load_pipelines()})

    async def create_pipeline_view(self, request: web.Request) -> web.Response:
        """Create a pipeline."""
        payload = await _read_body(request)
        key, encrypt = self._pipeline_crypto()
        pipeline = create_pipeline(
            payload,
            entries=self.catalog,
            path=self.settings.pipelines_file,
            key=key,
            encrypt=encrypt,
        )
        self.events.append("pipeline", "Pipeline created", pipeline_id=pipeline[_FIELD_ID], name=pipeline[_FIELD_NAME])
        return _json(pipeline, status=_HTTP_CREATED)

    async def update_pipeline_view(self, request: web.Request) -> web.Response:
        """Update a pipeline by id."""
        payload = await _request_body(request)
        key, encrypt = self._pipeline_crypto()
        pipeline = update_pipeline(
            request.match_info[_FIELD_PIPELINE_ID],
            payload,
            entries=self.catalog,
            path=self.settings.pipelines_file,
            key=key,
            encrypt=encrypt,
        )
        if pipeline is None:
            return _error("Pipeline not found", status=_HTTP_NOT_FOUND)
        self.events.append("pipeline", "Pipeline updated", pipeline_id=pipeline[_FIELD_ID], name=pipeline[_FIELD_NAME])
        return _json(pipeline)

    async def delete_pipeline_view(self, request: web.Request) -> web.Response:
        """Delete a pipeline by id."""
        pipeline_id = request.match_info[_FIELD_PIPELINE_ID]
        key, encrypt = self._pipeline_crypto()
        removed = delete_pipeline(pipeline_id, path=self.settings.pipelines_file, key=key, encrypt=encrypt)
        if not removed:
            return _error("Pipeline not found", status=_HTTP_NOT_FOUND)
        self.events.append("pipeline", "Pipeline deleted", pipeline_id=pipeline_id)
        return _json({"deleted": True})

    async def import_pipeline_view(self, request: web.Request) -> web.Response:
        """Import a portable YAML/JSON pipeline into the dashboard store."""
        payload = await _body(request)
        document: Any = payload
        content = payload.get("content", _MISSING)
        pipeline_value = payload.get("pipeline", _MISSING)
        if content is not _MISSING:
            if not isinstance(content, str):
                raise TypeError("'content' must be a string")
            document = parse_pipeline_text(content)
        elif pipeline_value is not _MISSING:
            if not isinstance(pipeline_value, dict):
                raise TypeError("'pipeline' must be an object")
            document = pipeline_value
        key, encrypt = self._pipeline_crypto()
        pipeline = create_pipeline(
            document,
            entries=self.catalog,
            path=self.settings.pipelines_file,
            key=key,
            encrypt=encrypt,
        )
        self.events.append(
            "pipeline_import",
            "Pipeline imported",
            pipeline_id=pipeline[_FIELD_ID],
            name=pipeline[_FIELD_NAME],
            steps=len(pipeline.get("steps", [])),
        )
        return _json(pipeline, status=_HTTP_CREATED)

    async def export_pipeline_view(self, request: web.Request) -> web.StreamResponse:
        """Export a stored pipeline as a YAML or JSON configuration file."""
        pipeline_id = request.match_info[_FIELD_PIPELINE_ID]
        pipeline = self._find_pipeline_record(pipeline_id)
        if pipeline is None:
            return _error("Pipeline not found", status=_HTTP_NOT_FOUND)
        fmt = (request.query.get("format") or "yaml").lower()
        if fmt not in {"yaml", "json"}:
            raise ValueError("format must be yaml or json")
        text = export_pipeline_text(pipeline, fmt=fmt)
        filename = f"nadzoring-{_safe_filename_part(pipeline_id)}.{fmt}"
        self.events.append(
            "pipeline_export",
            "Pipeline exported",
            pipeline_id=pipeline_id,
            name=pipeline.get(_FIELD_NAME),
            format=fmt,
        )
        return web.Response(
            text=text,
            content_type="application/json" if fmt == "json" else "application/x-yaml",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    async def convert_pipeline_view(self, request: web.Request) -> web.Response:
        """Convert a stored pipeline to GitHub Actions or GitLab CI/CD YAML."""
        pipeline_id = request.match_info[_FIELD_PIPELINE_ID]
        pipeline = self._find_pipeline_record(pipeline_id)
        if pipeline is None:
            return _error("Pipeline not found", status=_HTTP_NOT_FOUND)
        target = request.match_info["target"].strip().lower()
        converted = convert_pipeline(pipeline, target)
        self.events.append(
            "pipeline_convert",
            "Pipeline converted to CI configuration",
            pipeline_id=pipeline_id,
            name=pipeline.get(_FIELD_NAME),
            target=converted["target"],
            warnings=len(converted["warnings"]),
        )
        return _json(converted)

    async def run_pipeline_view(self, request: web.Request) -> web.Response:
        """Execute a stored pipeline and persist its run, logs and artifacts."""
        pipeline_id = request.match_info[_FIELD_PIPELINE_ID]
        pipeline = self._find_pipeline_record(pipeline_id)
        if pipeline is None:
            return _error("Pipeline not found", status=_HTTP_NOT_FOUND)
        payload = await _optional_body(request)
        timeout = _requested_timeout(payload, self.preferences.run_timeout)
        inputs = payload.get("inputs")
        if inputs is not None and not isinstance(inputs, dict):
            raise TypeError("'inputs' must be an object")
        runtime = _payload_runtime(payload)
        result = await execute_pipeline(
            pipeline,
            entries=self.catalog,
            timeout=timeout,
            inputs=inputs,
            runtime=runtime,
        )
        stored = await self._complete_pipeline_run(pipeline_id, pipeline, result)
        return _json(stored)

    async def list_pipeline_runs_view(self, request: web.Request) -> web.Response:
        """List stored runs for one pipeline."""
        pipeline_id = request.match_info[_FIELD_PIPELINE_ID]
        exists = self._find_pipeline_record(pipeline_id) is not None
        if not exists:
            return self._pipeline_not_found()
        runs = self._pipeline_runs(pipeline_id)
        return _json({"runs": [self._run_summary(run) for run in runs]})

    async def get_pipeline_run_view(self, request: web.Request) -> web.Response:
        """Return one stored pipeline run with logs, stages and artifacts."""
        run_id = request.match_info["run_id"]
        run = self._find_run(run_id)
        if run is None:
            return _error("Pipeline run not found", status=_HTTP_NOT_FOUND)
        return _json(run)

    async def download_pipeline_artifact_view(self, request: web.Request) -> web.StreamResponse:
        """Download or preview an artifact produced by a pipeline run."""
        run_id = request.match_info["run_id"]
        name = request.match_info["artifact_name"]
        run = self._find_run(run_id)
        if run is None:
            return _error("Pipeline run not found", status=_HTTP_NOT_FOUND)
        metadata = next(
            (item for item in run.get("artifacts", []) if isinstance(item, dict) and item.get(_FIELD_NAME) == name),
            None,
        )
        if metadata is None:
            return _error("Artifact not found", status=_HTTP_NOT_FOUND)
        path = artifact_path(self.settings.pipelines_file, run_id, name)
        if not path.is_file():
            return _error("Artifact file is missing", status=_HTTP_NOT_FOUND)
        content_type = str(metadata.get("content_type") or "")
        if content_type not in _ARTIFACT_CONTENT_TYPES:
            content_type = "text/plain; charset=utf-8"
        disposition = "inline" if request.query.get("inline") in {"1", "true"} else "attachment"
        key, _ = self._pipeline_crypto()
        try:
            data = read_artifact_bytes(self.settings.pipelines_file, run_id, name, key=key)
        except OSError as exc:
            raise OSError("Artifact file is missing") from exc
        return web.Response(
            body=data,
            headers={
                "Content-Type": content_type,
                "Content-Disposition": f'{disposition}; filename="{name}"',
                "Content-Security-Policy": "sandbox; default-src 'none'",
            },
        )

    async def list_reports_view(self, _request: web.Request) -> web.Response:
        """Return generated report metadata."""
        return _json({"reports": load_reports(self.settings.reports_dir)})

    async def create_report_view(self, request: web.Request) -> web.Response:
        """Generate a report from any catalogued command."""
        payload = await _json_body(request)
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
            return _json({_FIELD_ERROR: str(exc), "result": exc.result}, status=_HTTP_UNPROCESSABLE_ENTITY)
        self.events.append(
            "report",
            f"Report generated: {record['title']}",
            report_id=record[_FIELD_ID],
            command=record["command"],
            format=record["format"],
            size=record["size"],
        )
        return _json(record, status=_HTTP_CREATED)

    async def delete_report_view(self, request: web.Request) -> web.Response:
        """Delete a generated report."""
        report_id = request.match_info["report_id"]
        if not delete_report(report_id, self.settings.reports_dir):
            return _error("Report not found", status=_HTTP_NOT_FOUND)
        self.events.append("report", "Report deleted", report_id=report_id)
        return _json({"deleted": True})

    async def download_report_view(self, request: web.Request) -> web.StreamResponse:
        """Download or inline-preview a report artifact."""
        report_id = request.match_info["report_id"]
        record = find_report(report_id, self.settings.reports_dir)
        if record is None:
            return _error("Report not found", status=_HTTP_NOT_FOUND)
        path = report_file(record, self.settings.reports_dir)
        if not path.is_file():
            return _error("Report file is missing", status=_HTTP_NOT_FOUND)
        response = web.FileResponse(path)
        response.headers["Content-Type"] = _REPORT_CONTENT_TYPES[str(record["format"])]
        disposition = "inline" if request.query.get("inline") in {"1", "true"} else "attachment"
        response.headers["Content-Disposition"] = f'{disposition}; filename="{record["filename"]}"'
        if record["format"] in {"html", "html_table"}:
            response.headers["Content-Security-Policy"] = "sandbox; default-src 'none'; style-src 'unsafe-inline'"
        return response

    async def list_widgets_view(self, request: web.Request) -> web.Response:
        """Return monitoring charts with series, runtime and layout groups."""
        hours = _parse_hours(
            request.query.get("hours"),
            float(self.preferences.monitoring_history_hours),
        )
        return _json(self._monitoring_payload(hours=hours))

    async def create_widget_view(self, request: web.Request) -> web.Response:
        """Create and persist a chart widget."""
        payload = await _load_body(request)
        if len(self.widgets) >= MAX_WIDGETS:
            return _error(f"At most {MAX_WIDGETS} monitoring charts are supported", status=_HTTP_BAD_REQUEST)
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
        return self._widget_response(widget, status=_HTTP_CREATED)

    async def update_widget_view(self, request: web.Request) -> web.Response:
        """Update a chart widget."""
        found = self._find_widget(request.match_info["widget_id"])
        if found is None:
            return _error("Monitoring widget not found", status=_HTTP_NOT_FOUND)
        index, widget = found
        updated = update_widget(widget, await _parse_body(request), self.catalog)
        self.widgets[index] = updated
        self._save_widgets()
        self.widget_next_run[updated.id] = _ZERO_FLOAT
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
            return _error("Monitoring widget not found", status=_HTTP_NOT_FOUND)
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
        ordered = reorder_widgets(self.widgets, await _read_body(request))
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
            return _error("Monitoring widget not found", status=_HTTP_NOT_FOUND)
        _index, widget = found
        if self._ensure_widget_runtime(widget.id)["running"]:
            return _error("Monitoring chart is already running", status=_HTTP_CONFLICT)
        result = await self._run_widget(widget)
        return self._widget_response(widget, result=result)

    async def metrics_view(self, request: web.Request) -> web.Response:
        """Serve Prometheus metrics with optional bearer-token protection."""
        if not self.settings.metrics_enabled:
            return _error("Metrics endpoint is disabled", status=_HTTP_NOT_FOUND)
        token = self.settings.metrics_token
        if token:
            provided = request.headers.get("Authorization", "")
            if not hmac.compare_digest(provided.encode(), f"Bearer {token}".encode()):
                return _error(
                    "Invalid metrics token",
                    status=_HTTP_UNAUTHORIZED,
                    headers={"WWW-Authenticate": "Bearer"},
                )
        response = web.Response(text=render_metrics(self._metrics_snapshot()))
        response.headers["Content-Type"] = "text/plain; version=0.0.4; charset=utf-8"
        response.headers["Cache-Control"] = "no-store"
        return response

    async def settings_view(self, _request: web.Request) -> web.Response:
        """Return stored dashboard preferences and built-in defaults."""
        defaults = default_preferences(run_timeout=self.settings.run_timeout)
        return _json({
            "preferences": self.preferences.to_dict(),
            "defaults": defaults.to_dict(),
            "integrations": self._integrations_info(),
        })

    async def update_settings(self, request: web.Request) -> web.Response:
        """Validate, persist and apply dashboard preferences."""
        payload = await _request_body(request)
        updated = update_preferences(self.preferences, payload)
        save_preferences(updated, self.preferences_path)
        self.preferences = updated
        apply_retention(self.settings, updated)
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
            retention_days=updated.retention_days,
            max_pipeline_runs=updated.max_pipeline_runs,
            max_artifact_mb=updated.max_artifact_mb,
            crypto_mode=updated.crypto_mode,
            ui_scale=updated.ui_scale,
            corner_style=updated.corner_style,
            sidebar_collapsed=updated.sidebar_collapsed,
            ui_animations=updated.ui_animations,
            show_header_tabs=updated.show_header_tabs,
            encrypt_pipelines=updated.encrypt_pipelines,
            encrypt_results=updated.encrypt_results,
        )
        defaults = default_preferences(run_timeout=self.settings.run_timeout)
        return _json({
            "preferences": updated.to_dict(),
            "defaults": defaults.to_dict(),
            "integrations": self._integrations_info(),
        })

    async def owasp_audit_view(self, request: web.Request) -> web.Response:
        """Return an OWASP 2026 (Web 2025 + GenAI/Agentic 2026) compliance report."""
        framework = _owasp_framework(request)
        try:
            config = self._auth_config()
        except AuthError as exc:
            logger.warning("Invalid authentication store: %s", exc)
            return _error("Authentication configuration is invalid", status=_HTTP_SERVICE_UNAVAILABLE)
        report = audit_owasp_2026(runtime=self._owasp_context(config), framework=framework)
        self.events.append(
            "security",
            "OWASP 2026 audit",
            framework=framework,
            status=report["status"],
            score=report["score"],
        )
        return _json(report)

    async def export_owasp_view(self, request: web.Request) -> web.Response:
        """Export the OWASP 2026 audit report as downloadable JSON or Markdown."""
        fmt = _owasp_format(request)
        framework = _owasp_framework(request)
        try:
            config = self._auth_config()
        except AuthError as exc:
            logger.warning("Invalid authentication store: %s", exc)
            return _error("Authentication configuration is invalid", status=_HTTP_SERVICE_UNAVAILABLE)
        report = audit_owasp_2026(runtime=self._owasp_context(config), framework=framework)
        if fmt == "markdown":
            content = owasp_markdown(report)
            filename = f"nadzoring-owasp-{framework}.md"
            content_type = "text/markdown; charset=utf-8"
        else:
            content = json.dumps(report, ensure_ascii=False, indent=2, default=str)
            filename = f"nadzoring-owasp-{framework}.json"
            content_type = "application/json"
        self.events.append(
            "security",
            "OWASP report exported",
            format=fmt,
            framework=framework,
            status=report["status"],
            score=report["score"],
        )
        return _json({
            "format": fmt,
            "framework": framework,
            "filename": filename,
            "content_type": content_type,
            "content": content,
            "status": report["status"],
            "score": report["score"],
        })

    async def crypto_status_view(self, _request: web.Request) -> web.Response:
        """Return the effective cryptographic policy and supported algorithms."""
        return _json({
            "policy": self._crypto_policy().to_dict(),
            "algorithms": {
                "symmetric_ciphers": list(SUPPORTED_SYMMETRIC_CIPHERS),
                "key_algorithms": list(SUPPORTED_KEY_ALGORITHMS),
                "ec_curves": list(SUPPORTED_EC_CURVES),
                "hashes": list(SUPPORTED_HASHES),
                "ssh_algorithms": list(SUPPORTED_SSH_ALGORITHMS),
                "rsa_bits": list(RSA_BITS_CHOICES),
            },
        })

    async def crypto_workflow_view(self, request: web.Request) -> web.Response:
        """Run a visual Alice-to-Bob cryptography workflow with random names."""
        payload = await _optional_body(request)
        participants = payload.get("participants")
        if participants is not None and (
            not isinstance(participants, list) or any(not isinstance(item, str) for item in participants)
        ):
            raise TypeError("'participants' must be a list of strings")
        message = payload.get("message", "Nadzoring secure handshake")
        if not isinstance(message, str):
            raise TypeError("'message' must be a string")
        hash_algorithm = _payload_choice(
            payload,
            "hash_algorithm",
            self.preferences.crypto_hash_algorithm,
            SUPPORTED_HASHES,
        )
        result = run_crypto_workflow(participants, message=message, hash_algorithm=hash_algorithm)
        self.events.append(
            "crypto",
            "Crypto workflow completed",
            operation="workflow",
            participants=[item[_FIELD_NAME] for item in result["participants"]],
            hash_algorithm=hash_algorithm,
            steps=len(result["nodes"]),
            total_duration_ms=result["total_duration_ms"],
        )
        return _json(result)

    async def crypto_encrypt_view(self, request: web.Request) -> web.Response:
        """Encrypt text with the symmetric cipher selected in preferences."""
        payload = await _body(request)
        text = self._payload_text(payload, "text")
        passphrase = self._payload_text(payload, "passphrase")
        algorithm = _payload_choice(
            payload,
            "algorithm",
            self.preferences.crypto_symmetric_cipher,
            SUPPORTED_SYMMETRIC_CIPHERS,
        )
        data = text.encode("utf-8")
        token = symmetric_encrypt(data, passphrase, algorithm=algorithm)
        self.events.append(
            "crypto",
            "Symmetric encryption completed",
            operation="encrypt",
            algorithm=algorithm,
            bytes=len(data),
        )
        return _json({"algorithm": algorithm, "bytes": len(data), "token": token})

    async def crypto_decrypt_view(self, request: web.Request) -> web.Response:
        """Decrypt a symmetric token produced by the dashboard."""
        payload = await _json_body(request)
        token = self._payload_text(payload, "token")
        passphrase = self._payload_text(payload, "passphrase")
        result = describe_plaintext(symmetric_decrypt(token, passphrase))
        self.events.append(
            "crypto",
            "Symmetric decryption completed",
            operation="decrypt",
            bytes=result["bytes"],
        )
        return _json(result)

    async def crypto_asym_encrypt_view(self, request: web.Request) -> web.Response:
        """Encrypt text with hybrid RSA-OAEP and AES-256-GCM."""
        payload = await _load_body(request)
        text = self._payload_text(payload, "text")
        public_key = self._payload_text(payload, "public_key")
        hash_algorithm = _payload_choice(
            payload,
            "hash_algorithm",
            self.preferences.crypto_hash_algorithm,
            SUPPORTED_HASHES,
        )
        data = text.encode("utf-8")
        token = asymmetric_encrypt(data, public_key, hash_algorithm=hash_algorithm)
        self.events.append(
            "crypto",
            "Asymmetric encryption completed",
            operation="encrypt-asymmetric",
            hash_algorithm=hash_algorithm,
            bytes=len(data),
        )
        return _json({
            "algorithm": "RSA-OAEP+AES-256-GCM",
            "hash_algorithm": hash_algorithm,
            "bytes": len(data),
            "token": token,
        })

    async def crypto_asym_decrypt_view(self, request: web.Request) -> web.Response:
        """Decrypt a hybrid asymmetric token with an RSA private key."""
        payload = await _parse_body(request)
        token = self._payload_text(payload, "token")
        private_key = self._payload_text(payload, "private_key")
        result = describe_plaintext(asymmetric_decrypt(token, private_key))
        self.events.append(
            "crypto",
            "Asymmetric decryption completed",
            operation="decrypt-asymmetric",
            bytes=result["bytes"],
        )
        return _json(result)

    async def crypto_keypair_view(self, request: web.Request) -> web.Response:
        """Generate an asymmetric key pair using dashboard defaults."""
        payload = await _read_body(request)
        algorithm = _payload_choice(
            payload,
            "algorithm",
            self.preferences.crypto_key_algorithm,
            SUPPORTED_KEY_ALGORITHMS,
        )
        key_size = self._payload_int(
            payload,
            "key_size",
            self.preferences.crypto_rsa_bits,
            minimum=_MIN_RSA_BITS,
            maximum=_MAX_RSA_BITS,
        )
        curve = _payload_choice(payload, "curve", self.preferences.crypto_ec_curve, SUPPORTED_EC_CURVES)
        keypair = generate_keypair(algorithm, key_size=key_size, curve=curve)
        self.events.append(
            "crypto",
            "Key pair generated",
            operation="keygen",
            algorithm=algorithm,
            key_algorithm=keypair["key_algorithm"],
            bits=keypair["bits"],
        )
        return _json({"keypair": keypair})

    async def crypto_certificate_view(self, request: web.Request) -> web.Response:
        """Create a self-signed certificate using dashboard defaults."""
        payload = await _request_body(request)
        common_name = self._payload_text(payload, "common_name")
        san = self._payload_str_list(payload, "san")
        days = self._payload_int(payload, "days", self.preferences.crypto_cert_days, minimum=1, maximum=_MAX_CERT_DAYS)
        algorithm = _payload_choice(
            payload,
            "algorithm",
            self.preferences.crypto_key_algorithm,
            SUPPORTED_KEY_ALGORITHMS,
        )
        key_size = self._payload_int(
            payload,
            "key_size",
            self.preferences.crypto_rsa_bits,
            minimum=_MIN_RSA_BITS,
            maximum=_MAX_RSA_BITS,
        )
        curve = _payload_choice(payload, "curve", self.preferences.crypto_ec_curve, SUPPORTED_EC_CURVES)
        hash_algorithm = _payload_choice(
            payload,
            "hash_algorithm",
            self.preferences.crypto_hash_algorithm,
            SUPPORTED_HASHES,
        )
        certificate = create_self_signed_certificate(
            common_name,
            san=tuple(san),
            days=days,
            algorithm=algorithm,
            key_size=key_size,
            curve=curve,
            hash_algorithm=hash_algorithm,
        )
        self.events.append(
            "crypto",
            "Self-signed certificate created",
            operation="cert-create",
            common_name=common_name,
            algorithm=algorithm,
            days=days,
        )
        return _json({"certificate": certificate})

    async def crypto_certificate_inspect_view(self, request: web.Request) -> web.Response:
        """Inspect a PEM or DER certificate against dashboard policy."""
        payload = await _body(request)
        certificate = self._payload_text(payload, "certificate")
        hostname = self._payload_optional_text(payload, "hostname") or None
        result = inspect_certificate(certificate, hostname=hostname, policy=self._crypto_policy())
        self.events.append(
            "crypto",
            "Certificate inspected",
            operation="cert-inspect",
            valid=result["valid"],
        )
        return _json({"certificate": result})

    async def crypto_sign_view(self, request: web.Request) -> web.Response:
        """Sign text with an asymmetric private key."""
        payload = await _json_body(request)
        text = self._payload_text(payload, "text")
        private_key = self._payload_text(payload, "private_key")
        hash_algorithm = _payload_choice(
            payload,
            "hash_algorithm",
            self.preferences.crypto_hash_algorithm,
            SUPPORTED_HASHES,
        )
        signature = sign_data(text.encode("utf-8"), private_key, hash_algorithm=hash_algorithm)
        self.events.append(
            "crypto",
            "Data signed",
            operation="sign",
            hash_algorithm=hash_algorithm,
        )
        return _json({"hash_algorithm": hash_algorithm, "signature": signature})

    async def crypto_verify_view(self, request: web.Request) -> web.Response:
        """Verify a signature against text and a public key."""
        payload = await _load_body(request)
        text = self._payload_text(payload, "text")
        signature = self._payload_text(payload, "signature")
        public_key = self._payload_text(payload, "public_key")
        hash_algorithm = _payload_choice(
            payload,
            "hash_algorithm",
            self.preferences.crypto_hash_algorithm,
            SUPPORTED_HASHES,
        )
        valid = verify_signature(
            text.encode("utf-8"),
            signature,
            public_key,
            hash_algorithm=hash_algorithm,
        )
        self.events.append(
            "crypto",
            "Signature verified",
            operation="verify",
            hash_algorithm=hash_algorithm,
            valid=valid,
        )
        return _json({"valid": valid, "hash_algorithm": hash_algorithm})

    async def crypto_ssh_keypair_view(self, request: web.Request) -> web.Response:
        """Generate an OpenSSH key pair using dashboard defaults."""
        payload = await _parse_body(request)
        algorithm = _payload_choice(
            payload,
            "algorithm",
            self.preferences.crypto_ssh_algorithm,
            SUPPORTED_SSH_ALGORITHMS,
        )
        key_size = self._payload_int(
            payload,
            "key_size",
            self.preferences.crypto_rsa_bits,
            minimum=_MIN_RSA_BITS,
            maximum=_MAX_RSA_BITS,
        )
        comment = self._payload_optional_text(payload, "comment")
        keypair = generate_ssh_keypair(algorithm=algorithm, key_size=key_size, comment=comment)
        self.events.append(
            "crypto",
            "SSH key pair generated",
            operation="ssh-keygen",
            algorithm=algorithm,
        )
        return _json({"keypair": keypair})

    async def crypto_ssh_fingerprint_view(self, request: web.Request) -> web.Response:
        """Compute the SHA256 fingerprint of an OpenSSH public key."""
        payload = await _read_body(request)
        public_key = self._payload_text(payload, "public_key")
        fingerprint = ssh_public_key_fingerprint(public_key)
        self.events.append(
            "crypto",
            "SSH public key fingerprint computed",
            operation="ssh-fingerprint",
        )
        return _json({"fingerprint": fingerprint})

    async def crypto_random_view(self, request: web.Request) -> web.Response:
        """Generate cryptographically secure random bytes."""
        payload = await _request_body(request)
        length = self._payload_int(payload, "bytes", _DEFAULT_RANDOM_BYTES, minimum=1, maximum=1024)
        encoding = _payload_choice(payload, "encoding", "hex", ("hex", "base64"))
        value = secure_random(length, encoding=encoding)
        self.events.append(
            "crypto",
            "Secure random value generated",
            operation="random",
            bytes=length,
            encoding=encoding,
        )
        return _json({"bytes": length, "encoding": encoding, "value": value})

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

    async def get_thirdparty_view(self, _request: web.Request) -> web.Response:
        """Return effective third-party tools for the dashboard editor."""
        return _json(self._thirdparty_payload())

    async def update_thirdparty_view(self, request: web.Request) -> web.Response:
        """Validate and persist third-party tool configuration."""
        payload = await _json_body(request)
        saved = save_editor_payload(payload, config_path=self.settings.config_file)
        self.events.append(
            "thirdparty",
            "Third-party tools updated",
            tools=len(saved["tools"]),
            default_timeout=saved["default_timeout"],
        )
        return _json(self._thirdparty_payload())

    async def get_notifications_view(self, _request: web.Request) -> web.Response:
        """Return public Telegram notification configuration."""
        return _json({
            "notifications": self.notifications.public_dict(),
            "events": list(NOTIFICATION_EVENTS),
        })

    async def update_notifications_view(self, request: web.Request) -> web.Response:
        """Validate and persist notification integration settings."""
        payload = await _load_body(request)
        updated = update_notification_config(self.notifications, payload)
        save_notification_config(updated, self.notifications_file)
        self.notifications = updated
        self.events.append(
            "notifications",
            "Notification settings updated",
            telegram_enabled=updated.telegram_enabled,
            events=list(updated.events),
        )
        return _json({
            "notifications": updated.public_dict(),
            "events": list(NOTIFICATION_EVENTS),
        })

    async def test_notification_view(self, request: web.Request) -> web.Response:
        """Send a test Telegram message using current settings."""
        payload = await _optional_body(request)
        message = payload.get("message", "Nadzoring test notification")
        if not isinstance(message, str) or not message.strip():
            raise TypeError("message must be a non-empty string")
        if not self.notifications.telegram_bot_token or not self.notifications.telegram_chat_id:
            return _error("Telegram bot token and chat id are required", status=_HTTP_BAD_REQUEST)
        ok, detail = await send_telegram_message(
            self.notifications.telegram_bot_token,
            self.notifications.telegram_chat_id,
            message.strip(),
        )
        self.events.append(
            "notification",
            "Telegram test message sent" if ok else "Telegram test message failed",
            level="info" if ok else "warning",
            ok=ok,
            detail=detail[:_MAX_DETAIL_TEXT],
        )
        if not ok:
            return _error(f"Telegram delivery failed: {detail}", status=_HTTP_BAD_GATEWAY)
        return _json({"sent": True, "detail": detail})

    async def list_alerts_view(self, _request: web.Request) -> web.Response:
        """Return configured alert rules."""
        return _json({"alerts": self.alerts})

    async def create_alert_view(self, request: web.Request) -> web.Response:
        """Create and persist an alert rule."""
        payload = await _parse_body(request)
        alert = create_alert(payload, self.alerts)
        self.alerts.append(alert)
        save_alerts(self.alerts, self.alerts_file)
        self.events.append(
            "alert_rule",
            "Alert rule created",
            alert_id=alert[_FIELD_ID],
            name=alert[_FIELD_NAME],
            kind=alert["kind"],
        )
        return _json(alert, status=_HTTP_CREATED)

    async def update_alert_view(self, request: web.Request) -> web.Response:
        """Update an existing alert rule."""
        alert_id = request.match_info["alert_id"]
        target = self._find_alert(alert_id)
        if target is None:
            return _error("Alert not found", status=_HTTP_NOT_FOUND)
        payload = await _read_body(request)
        updated = update_alert(target, payload)
        self.alerts = [updated if item.get(_FIELD_ID) == alert_id else item for item in self.alerts]
        save_alerts(self.alerts, self.alerts_file)
        self.events.append(
            "alert_rule",
            "Alert rule updated",
            alert_id=alert_id,
            name=updated[_FIELD_NAME],
            kind=updated["kind"],
        )
        return _json(updated)

    async def delete_alert_view(self, request: web.Request) -> web.Response:
        """Delete an alert rule."""
        alert_id = request.match_info["alert_id"]
        remaining = [item for item in self.alerts if item.get(_FIELD_ID) != alert_id]
        if len(remaining) == len(self.alerts):
            return _error("Alert not found", status=_HTTP_NOT_FOUND)
        self.alerts = remaining
        save_alerts(self.alerts, self.alerts_file)
        self.events.append("alert_rule", "Alert rule deleted", alert_id=alert_id)
        return _json({"deleted": True})

    async def alert_history_view(self, request: web.Request) -> web.Response:
        """Return recent alert trigger events from the activity log."""
        raw_limit = request.query.get("limit", "50")
        try:
            limit = int(raw_limit)
        except ValueError as exc:
            raise ValueError("limit must be an integer") from exc
        if not 1 <= limit <= _MAX_LIST_LIMIT:
            raise ValueError("limit must be between 1 and 200")
        return _json({"events": self.events.read(limit=limit, event="alert")})

    async def test_alert_view(self, request: web.Request) -> web.Response:
        """Dispatch a synthetic test alert through logging and notifications."""
        alert_id = request.match_info["alert_id"]
        alert = self._find_alert(alert_id)
        if alert is None:
            return _error("Alert not found", status=_HTTP_NOT_FOUND)
        triggered = {
            _FIELD_ID: alert[_FIELD_ID],
            _FIELD_NAME: alert[_FIELD_NAME],
            "kind": alert["kind"],
            "message": f"[TEST] {alert['name']} triggered",
            "notify_telegram": bool(alert.get("notify_telegram")),
            "severity": str(alert.get("severity") or "warning"),
        }
        self.events.append(
            "alert",
            triggered["message"],
            level="warning",
            alert_id=alert[_FIELD_ID],
            name=alert[_FIELD_NAME],
            kind=alert["kind"],
            test=True,
        )
        if triggered["notify_telegram"]:
            await self._notify_telegram("alert", triggered["message"])
        return _json({"tested": True, "alert": triggered})

    async def check_alerts_view(self, _request: web.Request) -> web.Response:
        """Evaluate history latency alerts against stored observations."""
        triggered = evaluate_history_alerts(self.alerts, load_history(self.settings.history_file))
        await self._dispatch_alerts(triggered)
        return _json({"triggered": triggered})

    async def list_tokens_view(self, _request: web.Request) -> web.Response:
        """Return API token metadata and supported roles."""
        tokens = [public_token(item) for item in load_tokens(self.tokens_file)]
        return _json({"tokens": tokens, "roles": list(TOKEN_ROLES)})

    async def create_token_view(self, request: web.Request) -> web.Response:
        """Create an API token and return its plaintext once."""
        payload = await _request_body(request)
        existing = load_tokens(self.tokens_file)
        record, plaintext = create_token(payload, existing)
        existing.append(record)
        save_tokens(existing, self.tokens_file)
        self.events.append(
            "api_token",
            "API token created",
            token_id=record[_FIELD_ID],
            name=record[_FIELD_NAME],
            role=record["role"],
        )
        return _json({**public_token(record), "token": plaintext}, status=_HTTP_CREATED)

    async def update_token_view(self, request: web.Request) -> web.Response:
        """Update a token's name, role or enabled flag."""
        token_id = request.match_info["token_id"]
        tokens = load_tokens(self.tokens_file)
        target = next((item for item in tokens if item.get(_FIELD_ID) == token_id), None)
        if target is None:
            return _error("API token not found", status=_HTTP_NOT_FOUND)
        payload = await _body(request)
        updated = update_token(target, payload)
        tokens = [updated if item.get(_FIELD_ID) == token_id else item for item in tokens]
        save_tokens(tokens, self.tokens_file)
        self.events.append(
            "api_token",
            "API token updated",
            token_id=token_id,
            role=updated["role"],
            enabled=updated["enabled"],
        )
        return _json(public_token(updated))

    async def delete_token_view(self, request: web.Request) -> web.Response:
        """Revoke an API token."""
        token_id = request.match_info["token_id"]
        tokens = load_tokens(self.tokens_file)
        if not delete_token(tokens, token_id):
            return _error("API token not found", status=_HTTP_NOT_FOUND)
        save_tokens(tokens, self.tokens_file)
        self.events.append("api_token", "API token revoked", token_id=token_id)
        return _json({"deleted": True})

    async def mcp_status_view(self, _request: web.Request) -> web.Response:
        """Return MCP availability, loopback endpoint settings and client snippets."""
        sdk_installed = mcp_sdk_installed()
        return _json({
            "sdk_installed": sdk_installed,
            "transport": "stdio",
            "host": self.settings.mcp_host,
            "port": self.settings.mcp_port,
            "endpoint": "/mcp",
            "loopback_only": True,
            "allow_mutating": self.settings.mcp_allow_mutating,
            "server": self.mcp_manager.snapshot(),
            "snippets": client_config_snippets(
                host=self.settings.mcp_host,
                port=self.settings.mcp_port,
            ),
        })

    async def mcp_preflight_view(self, _request: web.Request) -> web.Response:
        """Check whether the MCP HTTP server can be started."""
        return _json(self.mcp_manager.preflight())

    async def mcp_server_start_view(self, _request: web.Request) -> web.Response:
        """Start the MCP HTTP server in the background."""
        if self.mcp_manager.snapshot()["state"] in {"starting", "running", "stopping"}:
            return _error("MCP server is already running", status=_HTTP_CONFLICT)
        preflight = self.mcp_manager.preflight()
        if not preflight["ok"]:
            return _json(
                {"error": "MCP server preflight failed", "preflight": preflight},
                status=_HTTP_BAD_REQUEST,
            )
        snapshot = await asyncio.to_thread(self.mcp_manager.start)
        if snapshot["state"] != "running":
            return _json(
                {"error": snapshot.get("last_error") or "MCP server failed to start", "server": snapshot},
                status=_HTTP_INTERNAL_SERVER_ERROR,
            )
        self.events.append(
            "mcp_server",
            "MCP server started",
            host=snapshot["host"],
            port=snapshot["port"],
        )
        return _json({"server": snapshot})

    async def mcp_server_stop_view(self, _request: web.Request) -> web.Response:
        """Stop the dashboard-managed MCP HTTP server."""
        was_active = self.mcp_manager.snapshot()["state"] in {"starting", "running"}
        snapshot = await asyncio.to_thread(self.mcp_manager.stop)
        if snapshot["state"] != "stopped":
            return _json(
                {"error": snapshot.get("last_error") or "MCP server did not stop", "server": snapshot},
                status=_HTTP_INTERNAL_SERVER_ERROR,
            )
        if was_active:
            self.events.append("mcp_server", "MCP server stopped")
        return _json({"server": snapshot})

    async def mcp_logs_view(self, request: web.Request) -> web.Response:
        """Return recent MCP server log entries."""
        raw_limit = request.query.get("limit", "200")
        try:
            limit = int(raw_limit)
        except ValueError as exc:
            raise ValueError("limit must be an integer") from exc
        if not 1 <= limit <= _MAX_LOGS_LIMIT:
            raise ValueError(f"limit must be between 1 and {_MAX_LOGS_LIMIT}")
        lines = self.mcp_manager.logs(limit)
        return _json({"lines": lines, "total": len(lines)})

    async def mcp_catalog_view(self, _request: web.Request) -> web.Response:
        """Return the read-only MCP tool, prompt and resource catalogue."""
        try:
            from nadzoring.mcp.resources import build_catalog_payload
        except ImportError:
            return _json({
                "available": False,
                "allow_mutating": self.settings.mcp_allow_mutating,
                "tools": [],
                "prompts": [],
                "resources": [],
            })
        payload = build_catalog_payload(allow_mutating=self.settings.mcp_allow_mutating)
        return _json({**payload, "available": True})

    async def prune_retention_view(self, _request: web.Request) -> web.Response:
        """Run configured retention pruning immediately."""
        report = apply_retention(self.settings, self.preferences)
        self.events.append("retention", "Retention policy applied", removed=report)
        return _json({"removed": report})

    async def export_backup_view(self, _request: web.Request) -> web.Response:
        """Download a complete JSON backup bundle of dashboard state."""
        bundle = collect_backup(
            self.settings,
            preferences=self.preferences,
            widgets=self.widgets,
            alerts=self.alerts,
            notifications=self.notifications,
            thirdparty=self._thirdparty_payload(),
        )
        backup_date = utc_now()[:10]
        filename = f"nadzoring-backup-{backup_date}.json"
        self.events.append(
            "backup",
            "Backup exported",
            pipelines=len(bundle.get("pipelines", [])),
            widgets=len(bundle.get("widgets", [])),
        )
        return web.Response(
            text=json.dumps(bundle, indent=2, ensure_ascii=False),
            content_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    async def import_backup_view(self, request: web.Request) -> web.Response:
        """Validate and restore a complete backup bundle."""
        payload = await _json_body(request)
        bundle = payload.get("backup", payload)
        validated = validate_backup(
            bundle,
            settings=self.settings,
            entries=self.catalog,
            current_notifications=self.notifications,
        )
        persist_backup(validated, settings=self.settings, config_file=self.settings.config_file)
        self.preferences = validated["preferences"]
        self.widgets = validated["widgets"]
        self.alerts = validated["alerts"]
        self.notifications = validated["notifications"]
        self.widget_runtime = {}
        self.widget_next_run = {}
        counts = {
            "pipelines": len(validated["pipelines"]),
            "versions": sum(len(items) for items in validated["pipeline_versions"].values()),
            "widgets": len(validated["widgets"]),
            "alerts": len(validated["alerts"]),
            "tokens": len(validated["tokens"]),
            "runs": len(validated["pipeline_runs"]),
        }
        self.events.append("backup", "Backup restored", counts=counts)
        return _json({
            "restored": True,
            "format": BACKUP_FORMAT,
            "version": BACKUP_VERSION,
            "counts": counts,
            "preferences": self.preferences.to_dict(),
        })

    async def list_pipeline_templates_view(self, _request: web.Request) -> web.Response:
        """List built-in pipeline templates."""
        return _json({"templates": list_pipeline_templates()})

    async def get_pipeline_template_view(self, request: web.Request) -> web.Response:
        """Return one built-in pipeline template document."""
        template_id = request.match_info["template_id"]
        name = _query_text(request, _FIELD_NAME)
        return _json({_FIELD_ID: template_id, "pipeline": get_pipeline_template(template_id, name=name)})

    async def list_pipeline_versions_view(self, request: web.Request) -> web.Response:
        """List version snapshots for a stored pipeline."""
        pipeline_id = request.match_info.get(_FIELD_PIPELINE_ID, "")
        if self._find_pipeline_record(pipeline_id) is None:
            return self._pipeline_not_found()
        key, _ = self._pipeline_crypto()
        return _json({"versions": list_versions(pipeline_id, self.settings.pipelines_file, key=key)})

    async def get_pipeline_version_view(self, request: web.Request) -> web.Response:
        """Return one pipeline version document."""
        pipeline_id = request.match_info.get(_FIELD_PIPELINE_ID, "")
        try:
            version = int(request.match_info["version"])
        except ValueError as exc:
            raise ValueError("version must be an integer") from exc
        record = get_version(pipeline_id, version, self.settings.pipelines_file, key=self._pipeline_crypto()[0])
        if record is None:
            return _error("Pipeline version not found", status=_HTTP_NOT_FOUND)
        return _json(record)

    async def diff_pipeline_version_view(self, request: web.Request) -> web.Response:
        """Compare two versions of a pipeline."""
        pipeline_id = request.match_info.get(_FIELD_PIPELINE_ID, "")
        try:
            left_version = int(request.query.get("from", "0"))
            right_version = int(request.query.get("to", "0"))
        except ValueError as exc:
            raise ValueError("from and to must be integers") from exc
        left = get_version(pipeline_id, left_version, self.settings.pipelines_file, key=self._pipeline_crypto()[0])
        right = get_version(pipeline_id, right_version, self.settings.pipelines_file, key=self._pipeline_crypto()[0])
        if left is None or right is None:
            return _error("Pipeline version not found", status=_HTTP_NOT_FOUND)
        diff = diff_documents(left["document"], right["document"])
        return _json({"from": left_version, "to": right_version, **diff})

    async def restore_pipeline_version_view(self, request: web.Request) -> web.Response:
        """Restore a pipeline from a stored version snapshot."""
        pipeline_id = request.match_info.get(_FIELD_PIPELINE_ID, "")
        try:
            version = int(request.match_info["version"])
        except ValueError as exc:
            raise ValueError("version must be an integer") from exc
        record = get_version(pipeline_id, version, self.settings.pipelines_file, key=self._pipeline_crypto()[0])
        if record is None:
            return _error("Pipeline version not found", status=_HTTP_NOT_FOUND)
        key, encrypt = self._pipeline_crypto()
        updated = update_pipeline(
            pipeline_id,
            record["document"],
            entries=self.catalog,
            path=self.settings.pipelines_file,
            key=key,
            encrypt=encrypt,
        )
        if updated is None:
            return self._pipeline_not_found()
        self.events.append(
            "pipeline_restore",
            "Pipeline version restored",
            pipeline_id=pipeline_id,
            version=version,
            name=updated[_FIELD_NAME],
        )
        return _json(updated)

    async def stream_pipeline_view(self, request: web.Request) -> web.StreamResponse:
        """Execute a pipeline while streaming progress as Server-Sent Events."""
        pipeline_id = request.match_info.get(_FIELD_PIPELINE_ID, "")
        pipeline = self._find_pipeline_record(pipeline_id)
        if pipeline is None:
            return self._pipeline_not_found()
        payload = await _optional_body(request)
        timeout = _requested_timeout(payload, self.preferences.run_timeout)
        inputs = payload.get("inputs")
        if inputs is not None and not isinstance(inputs, dict):
            raise TypeError("'inputs' must be an object")
        runtime = _payload_runtime(payload)
        run_id = uuid.uuid4().hex[:_UUID_SUFFIX_LENGTH]
        cancel_event = asyncio.Event()
        self.active_pipeline_runs[run_id] = {"cancel": cancel_event, _FIELD_PIPELINE_ID: pipeline_id}
        queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        task = asyncio.create_task(
            self._run_stream_task(
                queue,
                pipeline_id,
                pipeline,
                timeout=timeout,
                inputs=inputs,
                runtime=runtime,
                run_id=run_id,
                cancel_event=cancel_event,
            )
        )
        response = web.StreamResponse(
            status=_HTTP_OK,
            headers={
                "Content-Type": "text/event-stream",
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )
        await response.prepare(request)
        try:
            await self._stream_sse(response, queue)
        except (ConnectionResetError, asyncio.CancelledError):
            cancel_event.set()
            task.cancel()
            raise
        return response

    async def cancel_pipeline_run_view(self, request: web.Request) -> web.Response:
        """Request cancellation of an active streaming pipeline run."""
        run_id = request.match_info["run_id"]
        active = self.active_pipeline_runs.get(run_id)
        if active is None:
            return _error("Active pipeline run not found", status=_HTTP_NOT_FOUND)
        active["cancel"].set()
        self.events.append("pipeline_cancel", "Pipeline cancellation requested", run_id=run_id)
        return _json({"cancelling": True, "run_id": run_id})

    def build(self) -> web.Application:
        """Create and route the aiohttp application."""
        app = web.Application(
            client_max_size=_MAX_BODY,
            middlewares=[self.security_middleware, error_middleware, self.auth_middleware],
        )
        app.on_startup.append(self._on_startup)
        app.on_cleanup.append(self._on_cleanup)
        self._register_core_routes(app)
        self._register_result_routes(app)
        self._register_crypto_routes(app)
        self._register_monitoring_routes(app)
        self._register_pipeline_run_routes(app)
        self._register_pipeline_lifecycle_routes(app)
        self._register_alert_token_routes(app)
        self._register_platform_routes(app)
        return app

    def _storage_key(self, *, create: bool = False) -> bytes | None:
        """Load or create the dashboard storage key next to the pipeline store."""
        path = storage_key_path(self.settings.pipelines_file)
        if not create and not path.exists():
            return None
        return load_storage_key(path, create=create)

    def _pipeline_crypto(self) -> tuple[bytes | None, bool]:
        """Return the pipeline storage key and encryption preference."""
        encrypt = bool(self.preferences.encrypt_pipelines)
        return self._storage_key(create=encrypt), encrypt

    def _load_pipelines(self) -> list[dict[str, Any]]:
        """Load pipelines from the store, transparently decrypting when needed."""
        key, _ = self._pipeline_crypto()
        return load_pipelines(self.settings.pipelines_file, key=key)

    def _load_runs(self) -> list[dict[str, Any]]:
        """Load pipeline runs from the store, transparently decrypting when needed."""
        key, _ = self._pipeline_crypto()
        return load_runs(self.settings.pipelines_file, key=key)

    def _event_to_run(self, record: dict[str, Any]) -> dict[str, Any]:
        """Rebuild a recent-run summary from a persisted event record."""
        data = record.get("data")
        payload = data if isinstance(data, dict) else {}
        return {
            _FIELD_ID: str(payload.get("run_id") or ""),
            "timestamp": str(record.get("timestamp") or ""),
            "command": str(payload.get("command") or ""),
            _FIELD_OK: bool(payload.get(_FIELD_OK)),
            "exit_code": payload.get("exit_code"),
            "duration_ms": payload.get("duration_ms") or _ZERO_FLOAT,
            _FIELD_ERROR: payload.get(_FIELD_ERROR),
        }

    def _record_run(self, result: CommandResult) -> dict[str, Any]:
        """Store one command run in memory and in the event log."""
        summary = _run_summary(result)
        self.runs.appendleft(summary)
        self.total_runs += 1
        status = _FIELD_OK if result.ok else "failed"
        self.events.append(
            "run",
            f"{result.command}: {status}",
            level="info" if result.ok else _FIELD_ERROR,
            run_id=summary[_FIELD_ID],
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
        return max(1, int(self.settings.session_ttl_hours * _SECONDS_PER_HOUR))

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

    def _payload_text(self, payload: dict[str, Any], key: str) -> str:
        """Read a required non-empty string field."""
        value = payload.get(key)
        if not isinstance(value, str):
            raise TypeError(f"'{key}' must be a string")
        if not value:
            raise ValueError(f"'{key}' must not be empty")
        return value

    def _payload_optional_text(self, payload: dict[str, Any], key: str, default: str = "") -> str:
        """Read an optional string field."""
        value = payload.get(key)
        if value is None:
            return default
        if not isinstance(value, str):
            raise TypeError(f"'{key}' must be a string")
        return value

    def _payload_int(self, payload: dict[str, Any], key: str, default: int, *, minimum: int, maximum: int) -> int:
        """Read an optional bounded integer."""
        value = payload.get(key)
        if value is None:
            return default
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError(f"'{key}' must be an integer from {minimum} to {maximum}")
        if not minimum <= value <= maximum:
            raise ValueError(f"'{key}' must be an integer from {minimum} to {maximum}")
        return value

    def _payload_str_list(self, payload: dict[str, Any], key: str) -> list[str]:
        """Read an optional list of strings."""
        value = payload.get(key)
        if value is None:
            return []
        if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
            raise TypeError(f"'{key}' must be a list of strings")
        return list(value)

    def _apply_security_headers(self, response: web.StreamResponse) -> None:
        """Apply baseline security response headers."""
        headers = response.headers
        headers.setdefault("X-Content-Type-Options", "nosniff")
        headers.setdefault("X-Frame-Options", "DENY")
        headers.setdefault("Referrer-Policy", "no-referrer")
        headers.setdefault("X-Robots-Tag", "noindex, nofollow")
        headers.setdefault("X-XSS-Protection", "0")
        headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
        headers.setdefault(
            "Permissions-Policy",
            "geolocation=(), microphone=(), camera=(), payment=(), usb=()",
        )
        headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        headers.setdefault("X-DNS-Prefetch-Control", "off")
        headers.setdefault("Origin-Agent-Cluster", "?1")

    async def _api_token_response(
        self,
        request: web.Request,
        handler: Any,
    ) -> web.StreamResponse | None:
        """Authenticate a Bearer API token and enforce its role."""
        authorization = request.headers.get("Authorization", "")
        if not authorization.startswith("Bearer "):
            return None
        raw_token = authorization[7:].strip()
        token_record = authenticate_token(self.tokens_file, raw_token, purpose="web")
        if token_record is None:
            return _error("Invalid or expired API token", status=_HTTP_UNAUTHORIZED)
        if not role_allows(token_record["role"], request.method, request.path):
            return _error("Insufficient API token role", status=_HTTP_FORBIDDEN)
        request["username"] = f"token:{token_record['name']}"
        request["role"] = token_record["role"]
        request["api_token_id"] = token_record[_FIELD_ID]
        request["csrf_token"] = ""
        return cast(web.StreamResponse, await handler(request))

    async def _authorize_session(
        self,
        request: web.Request,
        session: Session,
        handler: Any,
    ) -> web.StreamResponse:
        """Attach session identity and validate CSRF for unsafe methods."""
        request["username"] = session.username
        request["role"] = "admin"
        request["csrf_token"] = session.csrf_token
        if request.method in _UNSAFE_METHODS:
            provided = request.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(provided, session.csrf_token):
                return _error("Invalid CSRF token", status=_HTTP_FORBIDDEN)
        return cast(web.StreamResponse, await handler(request))

    def _store_pipeline_run(
        self,
        pipeline_id: str,
        pipeline: dict[str, Any],
        result: dict[str, Any],
    ) -> dict[str, Any]:
        """Persist a pipeline run and its artifacts, returning the stored record."""
        run_id = result.get("run_id")
        if not isinstance(run_id, str) or not run_id:
            run_id = uuid.uuid4().hex[:_UUID_SUFFIX_LENGTH]
        raw_artifacts = result.get("artifacts")
        artifacts = raw_artifacts if isinstance(raw_artifacts, list) else []
        key, encrypt = self._pipeline_crypto()
        metadata = (
            save_run_artifacts(self.settings.pipelines_file, run_id, artifacts, key=key, encrypt=encrypt)
            if artifacts
            else []
        )
        metadata_by_name = {item[_FIELD_NAME]: item for item in metadata}
        now = utc_now()
        raw_pipeline = result.get("pipeline")
        pipeline_info = raw_pipeline if isinstance(raw_pipeline, dict) else {}
        pipeline_info = {**pipeline_info, _FIELD_ID: pipeline_id, _FIELD_NAME: pipeline.get(_FIELD_NAME)}
        raw_steps_value = result.get("steps")
        raw_steps: list[Any] = raw_steps_value if isinstance(raw_steps_value, list) else []
        stored_steps = self._stored_pipeline_steps(raw_steps, metadata_by_name)
        stored = {
            **result,
            _FIELD_ID: run_id,
            "run_id": run_id,
            _FIELD_PIPELINE_ID: pipeline_id,
            "pipeline": pipeline_info,
            "status": self._pipeline_status(result),
            _FIELD_OK: bool(result.get(_FIELD_OK)),
            "steps": stored_steps,
            "stages": result.get("stages") if isinstance(result.get("stages"), list) else [],
            "logs": result.get("logs") if isinstance(result.get("logs"), list) else [],
            "artifacts": metadata,
            "started_at": result.get("started_at") or now,
            "finished_at": result.get("finished_at") or now,
        }
        append_run(self.settings.pipelines_file, stored, key=key, encrypt=encrypt)
        return stored

    def _stored_pipeline_steps(
        self,
        raw_steps: list[Any],
        metadata_by_name: dict[str, Any],
    ) -> list[dict[str, Any]]:
        """Replace inline artifact payloads with stored metadata references."""
        stored_steps: list[dict[str, Any]] = []
        for step in raw_steps:
            if not isinstance(step, dict):
                continue
            cleaned = dict(step)
            if isinstance(step.get("artifacts"), list):
                cleaned["artifacts"] = [
                    metadata_by_name.get(
                        str(item.get(_FIELD_NAME) or ""),
                        {key: value for key, value in item.items() if key != "content"},
                    )
                    for item in step["artifacts"]
                    if isinstance(item, dict)
                ]
            stored_steps.append(cleaned)
        return stored_steps

    def _pipeline_not_found(self) -> web.Response:
        """Build a pipeline-not-found API error response."""
        return _error("Pipeline not found", status=_HTTP_NOT_FOUND)

    def _pipeline_status(self, source: dict[str, Any]) -> str:
        """Return the stored status with a passed/failed fallback."""
        fallback = "passed" if source.get(_FIELD_OK) else "failed"
        return source.get("status") or fallback

    def _pipeline_runs(self, pipeline_id: str | None = None) -> list[dict[str, Any]]:
        """Return persisted pipeline runs, optionally filtered by pipeline."""
        runs = self._load_runs()
        if pipeline_id is None:
            return runs
        filtered: list[dict[str, Any]] = []
        for run in runs:
            pipeline_info = run.get("pipeline")
            nested_id = pipeline_info.get(_FIELD_ID) if isinstance(pipeline_info, dict) else None
            if run.get(_FIELD_PIPELINE_ID) == pipeline_id or nested_id == pipeline_id:
                filtered.append(run)
        return filtered

    def _run_summary(self, run: dict[str, Any]) -> dict[str, Any]:
        """Build a compact run summary for history listings."""
        raw_pipeline = run.get("pipeline")
        pipeline_info = raw_pipeline if isinstance(raw_pipeline, dict) else {}
        return {
            _FIELD_ID: run.get("run_id") or run.get(_FIELD_ID, ""),
            "run_id": run.get("run_id") or run.get(_FIELD_ID, ""),
            _FIELD_PIPELINE_ID: run.get(_FIELD_PIPELINE_ID, ""),
            "pipeline": pipeline_info,
            "status": self._pipeline_status(run),
            _FIELD_OK: bool(run.get(_FIELD_OK)),
            "duration_ms": run.get("duration_ms", _ZERO_FLOAT),
            "started_at": run.get("started_at", ""),
            "finished_at": run.get("finished_at", ""),
            "steps": len(run.get("steps") or []),
            "artifacts": len(run.get("artifacts") or []),
        }

    def _find_run(self, run_id: str) -> dict[str, Any] | None:
        """Find a persisted pipeline run by id."""
        return next(
            (item for item in self._load_runs() if (item.get("run_id") or item.get(_FIELD_ID)) == run_id),
            None,
        )

    def _monitorable_commands(self) -> list[str]:
        """Return monitorable command ids that exist in the active catalog."""
        return list(self._monitorable_cache)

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
        ok_count = sum(1 for selected_item in selected if selected_item.get("status") == _FIELD_OK)
        success_pct = round(ok_count / samples * 100, 1) if samples else _ZERO_FLOAT
        last = selected[-1] if selected else None
        payload: dict[str, Any] = widget.to_dict()
        payload.update({
            "runtime": dict(self._ensure_widget_runtime(widget.id)),
            "series": history_series(selected, max_points=self.preferences.chart_points),
            "samples": samples,
            "success_pct": success_pct,
            "last_observation": None
            if last is None
            else {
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
        status: int = _HTTP_OK,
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
                _FIELD_OK: result.ok,
                "exit_code": result.exit_code,
                "duration_ms": result.duration_ms,
                _FIELD_ERROR: result.error,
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
        entry = next((item for item in self.catalog if item[_FIELD_ID] == widget.command), None)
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
            level="info" if result.ok else _FIELD_ERROR,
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
            "last_status": _FIELD_ERROR,
            "last_error": str(exc),
            "last_duration_ms": None,
            "last_samples": 0,
        })
        self.events.append(
            "monitoring_widget_run",
            f"Monitoring chart {widget.title}: error",
            level=_FIELD_ERROR,
            widget_id=widget.id,
            command=widget.command,
            ok=False,
            status=_FIELD_ERROR,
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
            await self._process_widget_alerts(widget, status=_FIELD_ERROR, ok=False)
            return None
        else:
            observations = extract_observations(result, widget)
            for observation in observations:
                append_observation(observation, self.settings.history_file)
            self._record_widget_success(widget, runtime, result, observations)
            fallback_status = _FIELD_OK if result.ok else _FIELD_ERROR
            status = observations[-1].status if observations else fallback_status
            await self._process_widget_alerts(widget, status=status, ok=result.ok)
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
            and now >= self.widget_next_run.get(widget.id, _ZERO_FLOAT)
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
        """Stop the background monitoring scheduler and MCP server cleanly."""
        task = self._monitor_task
        self._monitor_task = None
        if task is not None:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        await asyncio.to_thread(self.mcp_manager.stop)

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
            "uptime_seconds": max(_ZERO_FLOAT, time.time() - self.started_ts),
            "commands": len(self.catalog),
            "groups": len(self.groups),
            "pipelines": len(self._load_pipelines()),
            "reports": len(load_reports(self.settings.reports_dir)),
            "events": self.events.count(),
            "runs_total": self.total_runs,
            "runs": list(self.runs),
            "history": load_history(self.settings.history_file),
            "widgets": [
                {
                    _FIELD_ID: widget.id,
                    "title": widget.title,
                    "command": widget.command,
                    "group": widget.group,
                    "enabled": widget.enabled,
                    "running": bool(self._ensure_widget_runtime(widget.id)["running"]),
                }
                for widget in self.widgets
            ],
        }

    def _crypto_policy(self) -> CryptoPolicy:
        """Build the cryptographic policy from current dashboard preferences."""
        return CryptoPolicy(
            enabled=self.preferences.crypto_mode,
            min_tls_version=self.preferences.crypto_tls_min_version,
            require_forward_secrecy=self.preferences.crypto_require_pfs,
            min_key_bits=self.preferences.crypto_min_key_bits,
            allowed_hashes=self.preferences.crypto_allowed_hashes,
        )

    def _owasp_context(self, config: AuthConfig | None) -> OwaspRuntimeContext:
        """Build runtime OWASP context from the current dashboard state."""
        return OwaspRuntimeContext(
            auth_required=self.auth_required,
            totp_enabled=bool(config and config.totp_enabled),
            cookie_secure=self.settings.cookie_secure,
            crypto_mode=self.preferences.crypto_mode,
            encrypt_pipelines=self.preferences.encrypt_pipelines,
            encrypt_results=self.preferences.encrypt_results,
        )

    def _find_pipeline_record(self, pipeline_id: str) -> dict[str, Any] | None:
        """Return one stored pipeline by id."""
        return next(
            (item for item in self._load_pipelines() if item.get(_FIELD_ID) == pipeline_id),
            None,
        )

    def _thirdparty_payload(self) -> dict[str, Any]:
        """Return effective third-party tool configuration for the editor."""
        config = load_config(self.settings.config_file) if self.settings.config_file else load_config()
        return editor_payload(config.thirdparty_tools, config.thirdparty_default_timeout)

    async def _notify_telegram(self, event: str, text: str) -> None:
        """Send a subscribed Telegram notification and log the outcome."""
        if not self.notifications.telegram_enabled or event not in self.notifications.events:
            return
        ok, detail = await notify_event(self.notifications, event, text)
        self.events.append(
            "notification",
            "Telegram notification sent" if ok else "Telegram notification failed",
            level="info" if ok else "warning",
            notification=event,
            ok=ok,
            detail=detail[:_MAX_DETAIL_TEXT],
        )

    async def _dispatch_alerts(self, triggered: list[dict[str, Any]]) -> None:
        """Persist alert cooldowns, audit triggers and send Telegram alerts."""
        if not triggered:
            return
        save_alerts(self.alerts, self.alerts_file)
        for triggered_entry in triggered:
            self.events.append(
                "alert",
                triggered_entry["message"],
                level="warning",
                alert_id=triggered_entry[_FIELD_ID],
                name=triggered_entry[_FIELD_NAME],
                kind=triggered_entry["kind"],
            )
        pending = [entry for entry in triggered if entry.get("notify_telegram")]
        while pending:
            alert_entry = pending.pop(0)
            alert_name = alert_entry[_FIELD_NAME]
            alert_message = alert_entry["message"]
            await self._notify_telegram("alert", f"[{alert_name}] {alert_message}")

    async def _process_widget_alerts(self, widget: MonitoringWidget, *, status: str, ok: bool) -> None:
        """Evaluate monitoring alerts for a completed widget sample."""
        triggered = evaluate_monitoring_alerts(
            self.alerts,
            widget_id=widget.id,
            title=widget.title,
            status=status,
            ok=ok,
        )
        await self._dispatch_alerts(triggered)
        if not ok:
            await self._notify_telegram(
                "monitoring_failure",
                f"Monitoring {widget.title} ({widget.command}) failed: {status}",
            )

    async def _complete_pipeline_run(
        self,
        pipeline_id: str,
        pipeline: dict[str, Any],
        result: dict[str, Any],
    ) -> dict[str, Any]:
        """Persist a pipeline run and dispatch alerts and notifications."""
        stored = self._store_pipeline_run(pipeline_id, pipeline, result)
        pipeline_label = pipeline.get(_FIELD_NAME)
        pipeline_name = str(pipeline_label or pipeline_id)
        run_status = _FIELD_OK if stored.get(_FIELD_OK) else "failed"
        stored_ok = stored.get(_FIELD_OK)
        run_id = stored.get("run_id")
        self.events.append(
            "pipeline_run",
            f"Pipeline {pipeline_label}: {run_status}",
            level="info" if stored_ok else _FIELD_ERROR,
            pipeline_id=pipeline_id,
            name=pipeline_label,
            ok=stored_ok,
            duration_ms=stored.get("duration_ms"),
            steps=len(stored.get("steps", [])),
            run_id=run_id,
            artifacts=len(stored.get("artifacts", [])),
        )
        triggered = evaluate_pipeline_alerts(
            self.alerts,
            pipeline_id=pipeline_id,
            pipeline_name=pipeline_name,
            ok=bool(stored_ok),
        )
        await self._dispatch_alerts(triggered)
        if not stored_ok:
            display_pipeline = pipeline_label or pipeline_id
            await self._notify_telegram(
                "pipeline_failure",
                f"Pipeline {display_pipeline} failed (run {run_id})",
            )
        return stored

    def _find_alert(self, alert_id: str) -> dict[str, Any] | None:
        """Find an alert rule by id."""
        return next((item for item in self.alerts if item.get(_FIELD_ID) == alert_id), None)

    async def _queue_stream_event(
        self,
        queue: asyncio.Queue[dict[str, Any] | None],
        event: dict[str, Any],
    ) -> None:
        """Queue one streaming pipeline event."""
        await queue.put(event)

    async def _run_stream_task(
        self,
        queue: asyncio.Queue[dict[str, Any] | None],
        pipeline_id: str,
        pipeline: dict[str, Any],
        *,
        timeout: float,
        inputs: dict[str, Any] | None,
        runtime: str | None,
        run_id: str,
        cancel_event: asyncio.Event,
    ) -> None:
        """Execute a streaming pipeline and enqueue its terminal event."""
        on_event = partial(self._queue_stream_event, queue)
        try:
            result = await execute_pipeline(
                pipeline,
                entries=self.catalog,
                timeout=timeout,
                inputs=inputs,
                on_event=on_event,
                cancel_event=cancel_event,
                run_id=run_id,
                runtime=runtime,
            )
            stored = await self._complete_pipeline_run(pipeline_id, pipeline, result)
            await queue.put({"type": "saved", "run_id": run_id, "run": stored})
        except Exception as exc:  # pragma: no cover - defensive stream boundary
            logger.exception("Streaming pipeline %s failed", pipeline_id)
            await queue.put({"type": _FIELD_ERROR, "run_id": run_id, _FIELD_ERROR: str(exc)})
        finally:
            self.active_pipeline_runs.pop(run_id, None)
            await queue.put(None)

    async def _stream_sse(
        self,
        response: web.StreamResponse,
        queue: asyncio.Queue[dict[str, Any] | None],
    ) -> None:
        """Forward queued SSE events to a streaming response."""
        while True:
            event = await queue.get()
            if event is None:
                break
            data = json.dumps(event, ensure_ascii=False, default=str)
            await response.write(f"data: {data}\n\n".encode())
        await response.write_eof()

    def _register_core_routes(self, app: web.Application) -> None:
        """Register dashboard API routes."""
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

    def _register_result_routes(self, app: web.Application) -> None:
        """Register dashboard API routes."""
        app.router.add_get("/api/results", self.list_results_view)
        app.router.add_post("/api/results", self.save_result_view)
        app.router.add_get("/api/results/{result_id}", self.get_result_view)
        app.router.add_delete("/api/results/{result_id}", self.delete_result_view)
        app.router.add_get("/api/settings", self.settings_view)
        app.router.add_put("/api/settings", self.update_settings)
        app.router.add_get("/api/security/owasp", self.owasp_audit_view)
        app.router.add_get("/api/security/owasp/export", self.export_owasp_view)
        app.router.add_get("/api/crypto/status", self.crypto_status_view)
        app.router.add_post("/api/crypto/workflow", self.crypto_workflow_view)
        app.router.add_post("/api/crypto/encrypt", self.crypto_encrypt_view)

    def _register_crypto_routes(self, app: web.Application) -> None:
        """Register dashboard API routes."""
        app.router.add_post("/api/crypto/decrypt", self.crypto_decrypt_view)
        app.router.add_post("/api/crypto/encrypt-asymmetric", self.crypto_asym_encrypt_view)
        app.router.add_post("/api/crypto/decrypt-asymmetric", self.crypto_asym_decrypt_view)
        app.router.add_post("/api/crypto/keypair", self.crypto_keypair_view)
        app.router.add_post("/api/crypto/certificate", self.crypto_certificate_view)
        app.router.add_post("/api/crypto/certificate/inspect", self.crypto_certificate_inspect_view)
        app.router.add_post("/api/crypto/sign", self.crypto_sign_view)
        app.router.add_post("/api/crypto/verify", self.crypto_verify_view)
        app.router.add_post("/api/crypto/ssh-keypair", self.crypto_ssh_keypair_view)
        app.router.add_post("/api/crypto/ssh-fingerprint", self.crypto_ssh_fingerprint_view)
        app.router.add_post("/api/crypto/random", self.crypto_random_view)

    def _register_monitoring_routes(self, app: web.Application) -> None:
        """Register dashboard API routes."""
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

    def _register_pipeline_run_routes(self, app: web.Application) -> None:
        """Register dashboard API routes."""
        app.router.add_get("/api/pipelines/templates", self.list_pipeline_templates_view)
        app.router.add_get("/api/pipelines/templates/{template_id}", self.get_pipeline_template_view)
        app.router.add_get("/api/pipelines/runs/{run_id}", self.get_pipeline_run_view)
        app.router.add_get(
            "/api/pipelines/runs/{run_id}/artifacts/{artifact_name}",
            self.download_pipeline_artifact_view,
        )
        app.router.add_post("/api/pipelines/runs/{run_id}/cancel", self.cancel_pipeline_run_view)
        app.router.add_get("/api/pipelines/{pipeline_id}/export", self.export_pipeline_view)
        app.router.add_get("/api/pipelines/{pipeline_id}/convert/{target}", self.convert_pipeline_view)
        app.router.add_get("/api/pipelines/{pipeline_id}/runs", self.list_pipeline_runs_view)
        app.router.add_get("/api/pipelines/{pipeline_id}/versions", self.list_pipeline_versions_view)
        app.router.add_get("/api/pipelines/{pipeline_id}/versions/{version}", self.get_pipeline_version_view)
        app.router.add_get("/api/pipelines/{pipeline_id}/diff", self.diff_pipeline_version_view)

    def _register_pipeline_lifecycle_routes(self, app: web.Application) -> None:
        """Register dashboard API routes."""
        app.router.add_post(
            "/api/pipelines/{pipeline_id}/versions/{version}/restore",
            self.restore_pipeline_version_view,
        )
        app.router.add_put("/api/pipelines/{pipeline_id}", self.update_pipeline_view)
        app.router.add_delete("/api/pipelines/{pipeline_id}", self.delete_pipeline_view)
        app.router.add_post("/api/pipelines/{pipeline_id}/run", self.run_pipeline_view)
        app.router.add_post("/api/pipelines/{pipeline_id}/stream", self.stream_pipeline_view)
        app.router.add_get("/api/thirdparty/tools", self.get_thirdparty_view)
        app.router.add_put("/api/thirdparty/tools", self.update_thirdparty_view)
        app.router.add_get("/api/notifications", self.get_notifications_view)
        app.router.add_put("/api/notifications", self.update_notifications_view)
        app.router.add_post("/api/notifications/test", self.test_notification_view)
        app.router.add_get("/api/alerts", self.list_alerts_view)

    def _register_alert_token_routes(self, app: web.Application) -> None:
        """Register dashboard API routes."""
        app.router.add_post("/api/alerts", self.create_alert_view)
        app.router.add_put("/api/alerts/{alert_id}", self.update_alert_view)
        app.router.add_delete("/api/alerts/{alert_id}", self.delete_alert_view)
        app.router.add_get("/api/alerts/history", self.alert_history_view)
        app.router.add_post("/api/alerts/check", self.check_alerts_view)
        app.router.add_post("/api/alerts/{alert_id}/test", self.test_alert_view)
        app.router.add_get("/api/tokens", self.list_tokens_view)
        app.router.add_post("/api/tokens", self.create_token_view)
        app.router.add_put("/api/tokens/{token_id}", self.update_token_view)
        app.router.add_delete("/api/tokens/{token_id}", self.delete_token_view)
        app.router.add_post("/api/retention/prune", self.prune_retention_view)
        app.router.add_get("/api/mcp/status", self.mcp_status_view)
        app.router.add_get("/api/mcp/catalog", self.mcp_catalog_view)
        app.router.add_post("/api/mcp/preflight", self.mcp_preflight_view)
        app.router.add_post("/api/mcp/server/start", self.mcp_server_start_view)
        app.router.add_post("/api/mcp/server/stop", self.mcp_server_stop_view)
        app.router.add_get("/api/mcp/logs", self.mcp_logs_view)

    def _register_platform_routes(self, app: web.Application) -> None:
        """Register dashboard API routes."""
        app.router.add_get("/api/backup/export", self.export_backup_view)
        app.router.add_post("/api/backup/import", self.import_backup_view)
        app.router.add_get("/api/reports", self.list_reports_view)
        app.router.add_post("/api/reports", self.create_report_view)
        app.router.add_delete("/api/reports/{report_id}", self.delete_report_view)
        app.router.add_get("/api/reports/{report_id}/download", self.download_report_view)
        app.router.add_static("/static/", self.settings.static_dir)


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
        threading.Timer(_BROWSER_OPEN_DELAY, webbrowser.open, args=(url,)).start()
    web.run_app(app, host=host, port=port, print=None)
