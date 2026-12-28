"""Open port discovery that reuses the port scanner and service detector."""

from __future__ import annotations

from typing import Any

from nadzoring.network_base.port_scanner import (
    COMMON_PORTS,
    ScanConfig,
    ScanResult,
    scan_ports,
)
from nadzoring.network_base.service_detector import detect_service_on_host
from nadzoring.network_base.service_on_port import get_service_on_port
from nadzoring.utils.timeout import TimeoutConfig


def _resolve_service(
    host: str,
    port: int,
    config: TimeoutConfig,
    *,
    grab_banner: bool,
    service: str,
    banner: str,
) -> tuple[str, str, str]:
    """Resolve service name, banner and detection method for an open port."""
    method = "port"
    if grab_banner:
        detection = detect_service_on_host(host, port, timeout_config=config, send_probe=False)
        if detection.method == "banner":
            service = detection.detected_service or detection.guessed_service
            banner = detection.banner or ""
            method = "banner"
    return service, banner, method


def check_open_ports(
    host: str,
    *,
    ports: list[int] | None = None,
    timeout_config: TimeoutConfig | None = None,
    max_workers: int = 50,
    grab_banner: bool = True,
) -> list[dict[str, Any]]:
    """Scan a host for open ports and identify the running services.

    Args:
        host: Hostname or IP address.
        ports: Explicit port list; defaults to the built-in common ports.
        timeout_config: Unified timeout configuration.
        max_workers: Concurrent scan workers.
        grab_banner: Probe open ports with the service detector.

    Returns:
        One row per open port.  Closed and filtered ports are omitted.
    """
    config = timeout_config or TimeoutConfig()
    selected = list(dict.fromkeys(ports or COMMON_PORTS))
    scan_config = ScanConfig(
        targets=[host],
        mode="custom",
        protocol="tcp",
        custom_ports=selected,
        timeout_config=config,
        max_workers=max_workers,
        grab_banner=False,
    )
    results: list[ScanResult] = scan_ports(scan_config)

    rows: list[dict[str, Any]] = []
    for result in results:
        for port, port_result in sorted(result.results.items()):
            if port_result.state != "open":
                continue
            service = get_service_on_port(port)
            banner = port_result.banner or ""
            service, banner, method = _resolve_service(
                host,
                port,
                config,
                grab_banner=grab_banner,
                service=service,
                banner=banner,
            )
            response_time = "—" if port_result.response_time is None else port_result.response_time
            rows.append({
                "target": host,
                "ip": result.target_ip,
                "port": port,
                "service": service,
                "banner": banner,
                "response_time_ms": response_time,
                "method": method,
            })
    return rows
