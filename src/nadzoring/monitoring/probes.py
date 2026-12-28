"""Monitoring probes for HTTP, TCP and TLS certificates."""

from __future__ import annotations

import socket
from dataclasses import dataclass, field
from time import perf_counter
from typing import Any

from nadzoring.network_base.http_ping import http_ping
from nadzoring.security.check_website_ssl_cert import check_ssl_expiry_with_fallback
from nadzoring.utils.timeout import TimeoutConfig

_BANNER_READ_TIMEOUT: float = 2.0
_BANNER_BUFFER_SIZE: int = 256


@dataclass(frozen=True)
class ProbeOutcome:
    """Result of one monitoring probe.

    Attributes:
        kind: Probe kind (``http``, ``tcp``, ``cert``).
        target: Probed target.
        status: ``ok``, ``degraded``, ``down`` or ``error``.
        latency_ms: Measured latency in milliseconds.
        detail: Short human-readable explanation.
        data: Extra structured fields.
    """

    kind: str
    target: str
    status: str
    latency_ms: float | None = None
    detail: str | None = None
    data: dict[str, Any] = field(default_factory=dict)

    def as_row(self) -> dict[str, Any]:
        """Return a flat monitoring row.

        Returns:
            Dictionary with the outcome fields.
        """
        return {
            "kind": self.kind,
            "target": self.target,
            "status": self.status,
            "latency_ms": self.latency_ms,
            "detail": self.detail or "",
            "data": self.data,
        }


def parse_tcp_target(value: str, default_port: int = 443) -> tuple[str, int]:
    """Split ``host:port`` into a host and port pair.

    Args:
        value: Target string, with or without a port.
        default_port: Port used when none is given.

    Returns:
        Tuple of host and port.
    """
    host, separator, raw_port = value.rpartition(":")
    if separator and raw_port.isdigit():
        return host, int(raw_port)
    return value, default_port


def probe_http(
    url: str,
    *,
    expected_status: int = 200,
    timeout_config: TimeoutConfig | None = None,
) -> ProbeOutcome:
    """Probe an HTTP endpoint and compare its status code.

    Args:
        url: URL or hostname.
        expected_status: Status code treated as healthy.
        timeout_config: Unified timeout configuration.

    Returns:
        Probe outcome.
    """
    config = timeout_config or TimeoutConfig()
    result = http_ping(url, config, include_headers=False)
    if result.error:
        return ProbeOutcome(
            kind="http",
            target=url,
            status="down",
            latency_ms=None,
            detail=result.error,
            data={"status_code": None},
        )
    code = result.status_code or 0
    status = "ok" if code == expected_status else "degraded"
    return ProbeOutcome(
        kind="http",
        target=url,
        status=status,
        latency_ms=result.total_ms,
        detail=f"HTTP {code}",
        data={"status_code": code, "expected_status": expected_status, "final_url": result.final_url},
    )


def probe_tcp(
    target: str,
    *,
    port: int | None = None,
    timeout_config: TimeoutConfig | None = None,
    read_banner: bool = True,
) -> ProbeOutcome:
    """Probe a TCP port and optionally read the first banner line.

    Args:
        target: Host or ``host:port``.
        port: Explicit port override.
        timeout_config: Unified timeout configuration.
        read_banner: Read the first response line after connecting.

    Returns:
        Probe outcome.
    """
    config = timeout_config or TimeoutConfig()
    host, parsed_port = parse_tcp_target(target)
    selected_port = port or parsed_port
    try:
        latency, banner = _exchange(host, selected_port, config, read_banner=read_banner)
    except OSError as exc:
        return ProbeOutcome(
            kind="tcp",
            target=f"{host}:{selected_port}",
            status="down",
            detail=str(exc),
            data={"port": selected_port},
        )
    return ProbeOutcome(
        kind="tcp",
        target=f"{host}:{selected_port}",
        status="ok",
        latency_ms=latency,
        detail=banner or "connected",
        data={"port": selected_port, "banner": banner},
    )


def _exchange(host: str, port: int, config: TimeoutConfig, *, read_banner: bool) -> tuple[float, str]:
    """Connect once and optionally read the first banner line."""
    start = perf_counter()
    banner = ""
    with socket.create_connection((host, port), timeout=config.connect) as connection:
        latency = round((perf_counter() - start) * 1000, 2)
        if read_banner:
            connection.settimeout(min(config.read, _BANNER_READ_TIMEOUT))
            try:
                banner = connection.recv(_BANNER_BUFFER_SIZE).decode("utf-8", errors="replace").splitlines()[0]
            except (TimeoutError, OSError):
                banner = ""
    return latency, banner


def probe_cert(
    domain: str,
    *,
    days_before: int = 14,
    timeout_config: TimeoutConfig | None = None,
) -> ProbeOutcome:
    """Probe a TLS certificate and map its state to a monitoring status.

    Args:
        domain: Domain name.
        days_before: Warning threshold in days.
        timeout_config: Unified timeout configuration.

    Returns:
        Probe outcome.
    """
    config = timeout_config or TimeoutConfig()
    result = check_ssl_expiry_with_fallback(domain, days_before, timeout_config=config)
    state = str(result.get("status", "error"))
    if state == "valid":
        status = "ok"
    elif state == "warning":
        status = "degraded"
    else:
        status = "down"
    remaining = result.get("remaining_days")
    return ProbeOutcome(
        kind="cert",
        target=domain,
        status=status,
        latency_ms=None,
        detail=(str(result.get("error", state)) if remaining is None else f"{remaining} day(s) remaining"),
        data={
            "certificate_status": state,
            "remaining_days": remaining,
            "expiry_date": result.get("expiry_date"),
        },
    )
