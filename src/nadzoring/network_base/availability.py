"""Current availability check for a website or host."""

from __future__ import annotations

import socket
from typing import Any
from urllib.parse import urlparse

from nadzoring.history import filter_history, utc_now
from nadzoring.network_base.http_ping import http_ping
from nadzoring.utils.timeout import TimeoutConfig

_HTTP_SERVER_ERROR_THRESHOLD = 500


def _resolve(target: str) -> str | None:
    """Resolve a hostname to IPv4, returning ``None`` on failure."""
    host = urlparse(target).hostname or target.split("/", 1)[0]
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        return None


def _probe_url(url: str, config: TimeoutConfig) -> dict[str, Any]:
    """Probe one URL and map the result to an availability status."""
    result = http_ping(url, config, include_headers=False)
    if result.error:
        return {
            "scheme": urlparse(url).scheme,
            "status": "down",
            "status_code": None,
            "latency_ms": None,
            "error": result.error,
        }
    code = result.status_code or 0
    status = "up" if code < _HTTP_SERVER_ERROR_THRESHOLD else "degraded"
    return {
        "scheme": urlparse(url).scheme,
        "status": status,
        "status_code": code,
        "latency_ms": result.total_ms,
        "error": None,
    }


def check_availability(
    target: str,
    *,
    timeout_config: TimeoutConfig | None = None,
) -> dict[str, Any]:
    """Check whether a website is currently reachable over HTTPS or HTTP.

    Args:
        target: Hostname, URL or IP address.
        timeout_config: Unified timeout configuration.

    Returns:
        Report with ``target``, ``resolved_ip``, ``scheme``, ``status_code``,
        ``latency_ms``, ``status`` (``up``, ``degraded``, ``down`` or
        ``dns_error``), ``error`` and ``checked_at``.
    """
    config = timeout_config or TimeoutConfig()
    value = target.strip()
    host = urlparse(value).hostname or value.split("/", 1)[0]
    resolved_ip = _resolve(host)
    if resolved_ip is None:
        return {
            "target": value,
            "resolved_ip": None,
            "scheme": None,
            "status_code": None,
            "latency_ms": None,
            "status": "dns_error",
            "error": "Hostname does not resolve",
            "checked_at": utc_now(),
        }

    candidates = [value] if value.startswith(("http://", "https://")) else [f"https://{value}", f"http://{value}"]

    last: dict[str, Any] = {
        "scheme": None,
        "status": "down",
        "status_code": None,
        "latency_ms": None,
        "error": "Unreachable",
    }
    for url in candidates:
        probe = _probe_url(url, config)
        last = probe
        if probe["status"] != "down":
            break

    return {
        "target": value,
        "resolved_ip": resolved_ip,
        "scheme": last["scheme"],
        "status_code": last["status_code"],
        "latency_ms": last["latency_ms"],
        "status": last["status"],
        "error": last["error"],
        "checked_at": utc_now(),
    }


def availability_history(
    target: str,
    records: list[dict[str, Any]],
    *,
    hours: float = 24.0,
) -> dict[str, Any]:
    """Summarise stored availability observations for a target.

    Args:
        target: Target string to filter by.
        records: History records loaded from disk.
        hours: Look-back window in hours.

    Returns:
        Dictionary with ``samples`` and ``uptime_pct``.
    """
    filtered = [
        record
        for record in filter_history(records, hours=hours, kind="availability", target=target)
        if record.get("status") in {"up", "degraded", "down", "dns_error"}
    ]
    successes = sum(1 for record in filtered if record.get("status") in {"up", "degraded"})
    return {
        "samples": len(filtered),
        "uptime_pct": round(successes / len(filtered) * 100, 1) if filtered else float(0),
    }
