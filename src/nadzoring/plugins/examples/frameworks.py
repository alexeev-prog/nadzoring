"""Framework-specific connectors for Flask, Django, and FastAPI.

Each connector goes beyond a simple health check and exposes probes for the
most common operational concerns:

Flask
-----
- ``/health``         — liveness / readiness
- ``/metrics``        — Prometheus-compatible metrics endpoint (flask-prometheus-metrics)
- Any custom endpoint  via ``extra_checks``

Django
------
- ``/health/``        — django-health-check per-plugin status
- ``/admin/``         — Django admin login page reachability
- Any custom endpoint  via ``extra_checks``

FastAPI
-------
- ``/health``         — liveness (fastapi-health or custom)
- ``/openapi.json``   — schema availability (app fully started)
- ``/metrics``        — Prometheus metrics (prometheus-fastapi-instrumentator)
- Any custom endpoint  via ``extra_checks``

All connectors share the same probe contract:
- ``status="ok"``          — all checks passed
- ``status="degraded"``    — app responds but reports a problem
- ``status="unreachable"`` — network-level failure
- ``status="error"``       — unexpected HTTP status or exception
- Never raise for expected failures — errors go in ``ProbeResult.error``.

Usage::

    from nadzoring.plugins.examples import FlaskConnector, DjangoConnector, FastAPIConnector
    from nadzoring.plugins import PluginRegistry

    registry = PluginRegistry()
    registry.register(FlaskConnector)
    registry.register(DjangoConnector)
    registry.register(FastAPIConnector)

    result = registry.build("fastapi", base_url="http://localhost:8000").probe()
    print(result.status, result.details)
"""

from __future__ import annotations

import json
import time
import urllib
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib import error as urllib_error
from urllib import request as urllib_request

from nadzoring.plugins.base import ConnectorBase, ConnectorCategory, ConnectorMeta
from nadzoring.plugins.result import ProbeResult
from nadzoring.utils.timeout import TimeoutConfig

_OK: Literal["ok"] = "ok"
_HTTP_STATUS = "http_status"
_HTTP_OK: int = 200
_HTTP_ERROR_MIN: int = 400

# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
    timeout: float = 10.0,
) -> tuple[int, str]:
    """Execute an HTTP request and return ``(status_code, body_text)``.

    Raises:
        urllib.error.HTTPError: On 4xx/5xx.
        urllib.error.URLError: On network-level failures.
        OSError: On socket errors.
    """
    req = urllib_request.Request(url, headers=headers or {}, data=data, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.read().decode(errors="replace")


def _json(body: str) -> dict[str, Any]:
    try:
        return json.loads(body)  # type: ignore[no-any-return]
    except json.JSONDecodeError:
        return {}


def _join_url(base_url: str, path: str) -> str:
    """Join an application base URL with an endpoint path."""
    return base_url.rstrip("/") + path


def _health_details(
    details: dict[str, Any],
    http_status: int,
    latency_ms: float | None = None,
) -> dict[str, Any]:
    """Store and return the common health check result fields."""
    health: dict[str, Any] = {_HTTP_STATUS: http_status}
    if latency_ms is not None:
        health["latency_ms"] = round(latency_ms, 2)
    details["health"] = health
    return health


def _unreachable_result(exc: BaseException, details: dict[str, Any]) -> ProbeResult:
    """Build an unreachable probe result from a transport exception."""
    return ProbeResult(status="unreachable", error=str(exc), details=details)


def _check_metrics(
    base_url: str,
    metrics_path: str,
    timeout: float,
    details: dict[str, Any],
) -> None:
    """Probe the Prometheus metrics endpoint and store its result."""
    metrics_url = _join_url(base_url, metrics_path)
    try:
        metrics_status, metrics_body = _request(metrics_url, timeout=timeout)
    except (urllib_error.HTTPError, urllib_error.URLError, OSError) as exc:
        code = exc.code if isinstance(exc, urllib_error.HTTPError) else None
        details["metrics"] = {_HTTP_STATUS: code, "error": str(exc)}
        return
    details["metrics"] = {
        _HTTP_STATUS: metrics_status,
        "non_empty": bool(metrics_body.strip()),
    }


def _check_extra(
    checks: list[str],
    base_url: str,
    timeout: float,
) -> list[dict[str, Any]]:
    """Probe each path in *checks* and return a list of result dicts."""
    results = []
    for path in checks:
        url = _join_url(base_url, path)
        try:
            status, _ = _request(url, timeout=timeout)
            results.append({"path": path, _HTTP_STATUS: status, _OK: status < _HTTP_ERROR_MIN})
        except urllib_error.HTTPError as exc:
            results.append({"path": path, _HTTP_STATUS: exc.code, _OK: False})
        except (urllib_error.URLError, OSError) as exc:
            results.append({"path": path, _HTTP_STATUS: None, _OK: False, "error": str(exc)})
    return results


def _extra_checks_result(
    checks: list[str],
    base_url: str,
    timeout: float,
    latency_ms: float,
    details: dict[str, Any],
) -> ProbeResult | None:
    """Run extra checks and return a degraded result when any fail."""
    extra = _check_extra(checks, base_url, timeout)
    details["extra_checks"] = extra
    failed_extra = [item for item in extra if not item[_OK]]
    if failed_extra:
        paths = ", ".join(item["path"] for item in failed_extra)
        return ProbeResult(
            status="degraded",
            latency_ms=latency_ms,
            error=f"Extra checks failed: {paths}",
            details=details,
        )
    return None


def _check_admin(
    base_url: str,
    admin_path: str,
    timeout: float,
    details: dict[str, Any],
) -> None:
    """Probe the Django admin endpoint and store its result."""
    admin_url = _join_url(base_url, admin_path)
    try:
        admin_status, _ = _request(admin_url, timeout=timeout)
    except urllib_error.HTTPError as exc:
        details["admin"] = {_HTTP_STATUS: exc.code, _OK: False}
        return
    except (urllib_error.URLError, OSError) as exc:
        details["admin"] = {_OK: False, "error": str(exc)}
        return
    details["admin"] = {_HTTP_STATUS: admin_status, _OK: admin_status in {_HTTP_OK, 302}}


def _check_static(
    base_url: str,
    static_check_path: str,
    timeout: float,
    details: dict[str, Any],
) -> None:
    """Probe a static file endpoint and store its result."""
    static_url = _join_url(base_url, static_check_path)
    try:
        static_status, _ = _request(static_url, timeout=timeout)
    except urllib_error.HTTPError as exc:
        details["static"] = {_HTTP_STATUS: exc.code, _OK: False}
        return
    except (urllib_error.URLError, OSError) as exc:
        details["static"] = {_OK: False, "error": str(exc)}
        return
    details["static"] = {_HTTP_STATUS: static_status, _OK: static_status == _HTTP_OK}


def _check_openapi(
    base_url: str,
    openapi_path: str,
    timeout: float,
    details: dict[str, Any],
) -> None:
    """Probe the OpenAPI schema endpoint and store its result."""
    schema_url = _join_url(base_url, openapi_path)
    try:
        schema_status, schema_body = _request(schema_url, timeout=timeout)
    except urllib_error.HTTPError as exc:
        details["openapi"] = {_HTTP_STATUS: exc.code, _OK: False}
        return
    except (urllib_error.URLError, OSError) as exc:
        details["openapi"] = {_OK: False, "error": str(exc)}
        return
    schema_data = _json(schema_body)
    info = schema_data.get("info", {})
    details["openapi"] = {
        _HTTP_STATUS: schema_status,
        _OK: schema_status == _HTTP_OK,
        "title": info.get("title"),
        "version": info.get("version"),
        "routes": len(schema_data.get("paths", {})),
    }


def _health_checks_result(
    body: str,
    health: dict[str, Any],
    details: dict[str, Any],
    *,
    status: Literal["degraded", "error"],
    latency_ms: float,
) -> ProbeResult | None:
    """Parse Django health checks and build a failure result when needed."""
    data = _json(body)
    failed = {key: value for key, value in data.items() if value != "working"}
    health["checks"] = data
    if failed:
        failed_text = ", ".join(failed)
        return ProbeResult(
            status=status,
            latency_ms=latency_ms,
            error=f"Failing health checks: {failed_text}",
            details=details,
        )
    return None


def _fastapi_health_result(
    body: str,
    latency_ms: float,
    health: dict[str, Any],
    details: dict[str, Any],
) -> ProbeResult | None:
    """Parse FastAPI health JSON and build a failure result when needed."""
    data = _json(body)
    body_status = str(data.get("status", "")).lower()
    health["body_status"] = body_status
    if body_status and body_status not in {_OK, "healthy"}:
        return ProbeResult(
            status="degraded",
            latency_ms=latency_ms,
            error=f"FastAPI reported status '{body_status}'",
            details=details,
        )
    return None


# ---------------------------------------------------------------------------
# Flask
# ---------------------------------------------------------------------------


@dataclass
class FlaskConnector(ConnectorBase):
    """Comprehensive connector for a Flask application.

    Checks performed (in order):

    1. **Liveness** — ``GET <health_path>`` must return HTTP 200 and
       ``{"status": "ok"}`` (configurable).
    2. **Metrics endpoint** — ``GET <metrics_path>`` when ``check_metrics=True``.
       Accepts HTTP 200 with a non-empty body.
    3. **Extra checks** — any additional paths listed in ``extra_checks``.

    Attributes:
        base_url: Application root URL (e.g. ``"http://localhost:5000"``).
        health_path: Health endpoint path. Defaults to ``"/health"``.
        check_json: Verify ``{"status": "ok"}`` in the health response body.
        check_metrics: Also probe ``metrics_path``. Defaults to ``False``.
        metrics_path: Prometheus metrics path. Defaults to ``"/metrics"``.
        extra_checks: Additional paths to GET and assert HTTP < 400.
        timeout_config: Timeout settings.
    """

    meta = ConnectorMeta(
        name="flask",
        category=ConnectorCategory.WEB,
        description="Health, metrics, and custom endpoint checks for Flask.",
        tags=("flask", "python", "web"),
    )

    base_url: str
    health_path: str = "/health"
    check_json: bool = True
    check_metrics: bool = False
    metrics_path: str = "/metrics"
    extra_checks: list[str] = field(default_factory=list)
    timeout_config: TimeoutConfig = field(default_factory=TimeoutConfig)

    def probe(self) -> ProbeResult:
        timeout = self.timeout_config.read
        details: dict[str, Any] = {}
        start = time.perf_counter()

        # --- 1. Liveness ---
        health_url = _join_url(self.base_url, self.health_path)

        try:
            http_status, body = _request(health_url, timeout=timeout)
        except urllib_error.HTTPError as exc:
            latency_ms = (time.perf_counter() - start) * 1000
            _health_details(details, exc.code)
            return ProbeResult(
                status="error",
                latency_ms=latency_ms,
                error=f"Flask health returned HTTP {exc.code}",
                details=details,
            )
        except TimeoutError:
            return ProbeResult(status="unreachable", error="Flask health check timed out", details=details)
        except (urllib_error.URLError, OSError) as exc:
            return _unreachable_result(exc, details)

        latency_ms = (time.perf_counter() - start) * 1000
        health = _health_details(details, http_status, latency_ms)
        health_result = self._health_status(body, latency_ms, health, details)
        if health_result is not None:
            return health_result

        # --- 2. Metrics (optional) ---
        if self.check_metrics:
            _check_metrics(self.base_url, self.metrics_path, timeout, details)

        # --- 3. Extra checks ---
        if self.extra_checks:
            extra_result = _extra_checks_result(self.extra_checks, self.base_url, timeout, latency_ms, details)
            if extra_result is not None:
                return extra_result

        return ProbeResult(status=_OK, latency_ms=latency_ms, details=details)

    def _health_status(
        self,
        body: str,
        latency_ms: float,
        health: dict[str, Any],
        details: dict[str, Any],
    ) -> ProbeResult | None:
        """Validate the optional Flask JSON health status."""
        if self.check_json:
            data = _json(body)
            body_status = str(data.get("status", "")).lower()
            health["body_status"] = body_status
            if body_status not in {_OK, "healthy", ""}:
                return ProbeResult(
                    status="degraded",
                    latency_ms=latency_ms,
                    error=f"Flask reported status '{body_status}'",
                    details=details,
                )
        return None


# ---------------------------------------------------------------------------
# Django
# ---------------------------------------------------------------------------


@dataclass
class DjangoConnector(ConnectorBase):
    """Comprehensive connector for a Django application.

    Checks performed (in order):

    1. **Health** — ``GET <health_path>`` (django-health-check compatible).
       Parses ``{"DatabaseBackend": "working", ...}`` and reports failing plugins.
    2. **Admin reachability** — ``GET <admin_path>`` when ``check_admin=True``.
       Accepts HTTP 200 or 302 (redirect to login).
    3. **Static files** — ``GET <static_check_path>`` when set.
    4. **Extra checks** — any additional paths listed in ``extra_checks``.

    Attributes:
        base_url: Application root URL (e.g. ``"http://localhost:8000"``).
        health_path: Health endpoint path. Defaults to ``"/health/"``.
        check_json: Parse health response as JSON. Defaults to ``True``.
        check_admin: Probe the Django admin URL. Defaults to ``False``.
        admin_path: Admin URL. Defaults to ``"/admin/"``.
        static_check_path: Optional path to a static file to verify
            ``collectstatic`` was run. E.g. ``"/static/admin/css/base.css"``.
        extra_checks: Additional paths to GET and assert HTTP < 400.
        timeout_config: Timeout settings.
    """

    meta = ConnectorMeta(
        name="django",
        category=ConnectorCategory.WEB,
        description="Health, admin, static, and custom endpoint checks for Django.",
        tags=("django", "python", "web"),
    )

    base_url: str
    health_path: str = "/health/"
    check_json: bool = True
    check_admin: bool = False
    admin_path: str = "/admin/"
    static_check_path: str | None = None
    extra_checks: list[str] = field(default_factory=list)
    timeout_config: TimeoutConfig = field(default_factory=TimeoutConfig)

    def probe(self) -> ProbeResult:  # ruff: ignore[complex-structure] - linear sequence of independent checks
        timeout = self.timeout_config.read
        details: dict[str, Any] = {}
        start = time.perf_counter()

        # --- 1. Health ---
        health_url = _join_url(self.base_url, self.health_path)

        try:
            http_status, body = _request(
                health_url,
                headers={"Accept": "application/json"},
                timeout=timeout,
            )
        except urllib_error.HTTPError as exc:
            latency_ms = (time.perf_counter() - start) * 1000
            health = _health_details(details, exc.code)
            body_text = exc.read().decode(errors="replace") if exc.fp else ""
            if self.check_json:
                health_result = _health_checks_result(
                    body_text, health, details, status="error", latency_ms=latency_ms
                )
                if health_result is not None:
                    return health_result
            return ProbeResult(
                status="error",
                latency_ms=latency_ms,
                error=f"Django health returned HTTP {exc.code}",
                details=details,
            )
        except TimeoutError:
            return ProbeResult(status="unreachable", error="Django health check timed out", details=details)
        except (urllib_error.URLError, OSError) as exc:
            return _unreachable_result(exc, details)

        latency_ms = (time.perf_counter() - start) * 1000
        health = _health_details(details, http_status, latency_ms)
        if self.check_json:
            health_result = _health_checks_result(body, health, details, status="degraded", latency_ms=latency_ms)
            if health_result is not None:
                return health_result

        # --- 2. Admin (optional) ---
        if self.check_admin:
            _check_admin(self.base_url, self.admin_path, timeout, details)

        # --- 3. Static file (optional) ---
        if self.static_check_path:
            _check_static(self.base_url, self.static_check_path, timeout, details)

        # --- 4. Extra checks ---
        if self.extra_checks:
            extra_result = _extra_checks_result(self.extra_checks, self.base_url, timeout, latency_ms, details)
            if extra_result is not None:
                return extra_result

        return ProbeResult(status=_OK, latency_ms=latency_ms, details=details)


# ---------------------------------------------------------------------------
# FastAPI
# ---------------------------------------------------------------------------


@dataclass
class FastAPIConnector(ConnectorBase):
    """Comprehensive connector for a FastAPI application.

    Checks performed (in order):

    1. **Liveness** — ``GET <health_path>`` must return 200 and
       ``{"status": "ok"|"healthy"}`` (fastapi-health compatible).
    2. **Schema availability** — ``GET <openapi_path>`` when not ``None``.
       Verifies the app is fully initialised (all routes registered).
    3. **Metrics endpoint** — ``GET <metrics_path>`` when ``check_metrics=True``
       (prometheus-fastapi-instrumentator).
    4. **Extra checks** — any additional paths listed in ``extra_checks``.

    Attributes:
        base_url: Application root URL (e.g. ``"http://localhost:8000"``).
        health_path: Health endpoint path. Defaults to ``"/health"``.
        openapi_path: OpenAPI schema path. ``None`` skips this check.
            Defaults to ``"/openapi.json"``.
        check_metrics: Also probe ``metrics_path``. Defaults to ``False``.
        metrics_path: Prometheus metrics path. Defaults to ``"/metrics"``.
        extra_checks: Additional paths to GET and assert HTTP < 400.
        timeout_config: Timeout settings.
    """

    meta = ConnectorMeta(
        name="fastapi",
        category=ConnectorCategory.WEB,
        description="Health, OpenAPI schema, metrics, and custom checks for FastAPI.",
        tags=("fastapi", "python", "web", "openapi"),
    )

    base_url: str
    health_path: str = "/health"
    openapi_path: str | None = "/openapi.json"
    check_metrics: bool = False
    metrics_path: str = "/metrics"
    extra_checks: list[str] = field(default_factory=list)
    timeout_config: TimeoutConfig = field(default_factory=TimeoutConfig)

    def probe(self) -> ProbeResult:
        timeout = self.timeout_config.read
        details: dict[str, Any] = {}
        start = time.perf_counter()

        # --- 1. Liveness ---
        health_url = _join_url(self.base_url, self.health_path)

        try:
            http_status, body = _request(health_url, timeout=timeout)
        except urllib_error.HTTPError as exc:
            latency_ms = (time.perf_counter() - start) * 1000
            body_text = exc.read().decode(errors="replace") if exc.fp else ""
            data = _json(body_text)
            body_status = str(data.get("status", "")).lower()
            health = _health_details(details, exc.code)
            health["body_status"] = body_status
            return ProbeResult(
                status="error",
                latency_ms=latency_ms,
                error=f"FastAPI health returned HTTP {exc.code} (status='{body_status}')",
                details=details,
            )
        except TimeoutError:
            return ProbeResult(status="unreachable", error="FastAPI health check timed out", details=details)
        except (urllib_error.URLError, OSError) as exc:
            return _unreachable_result(exc, details)

        latency_ms = (time.perf_counter() - start) * 1000
        health = _health_details(details, http_status, latency_ms)
        health_result = _fastapi_health_result(body, latency_ms, health, details)
        if health_result is not None:
            return health_result

        # --- 2. OpenAPI schema ---
        if self.openapi_path:
            _check_openapi(self.base_url, self.openapi_path, timeout, details)

        # --- 3. Metrics (optional) ---
        if self.check_metrics:
            _check_metrics(self.base_url, self.metrics_path, timeout, details)

        # --- 4. Extra checks ---
        if self.extra_checks:
            extra_result = _extra_checks_result(self.extra_checks, self.base_url, timeout, latency_ms, details)
            if extra_result is not None:
                return extra_result

        return ProbeResult(status=_OK, latency_ms=latency_ms, details=details)
