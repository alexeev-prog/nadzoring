"""Parsing helpers for port-scan custom port lists and ranges."""

from __future__ import annotations

MAX_PORT: int = 65535
type PortSpec = tuple[list[int] | None, tuple[int, int] | None]


def _parse_int_port(value: str) -> int:
    """Parse and range-check one port."""
    port = int(value.strip())
    if not 1 <= port <= MAX_PORT:
        raise ValueError(f"Port out of range: {port}")
    return port


def parse_port_spec(mode: str, ports: str | None) -> PortSpec:
    """Parse custom port lists or ranges into scanner configuration.

    Args:
        mode: Scan mode; custom ports are parsed only for ``custom``.
        ports: Comma-separated ports or a ``start-end`` range.

    Returns:
        Pair of custom port list and inclusive port range.

    Raises:
        ValueError: When the port specification is malformed or out of range.
    """
    if mode != "custom" or not ports:
        return None, None
    if "-" in ports and "," not in ports:
        parts = ports.split("-")
        if len(parts) != 2:
            raise ValueError("Port range must be in format 'start-end'")
        start = _parse_int_port(parts[0])
        end = _parse_int_port(parts[1])
        if start > end:
            raise ValueError("Port range start must not exceed end")
        return None, (start, end)
    try:
        custom_ports = [_parse_int_port(part) for part in ports.split(",")]
    except ValueError as exc:
        if "Port out of range" in str(exc):
            raise
        raise ValueError("Ports must be comma-separated integers") from exc
    return list(dict.fromkeys(custom_ports)), None
