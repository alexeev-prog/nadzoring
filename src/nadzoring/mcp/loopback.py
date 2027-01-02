"""Loopback-only host validation shared by MCP transports and the dashboard."""

from __future__ import annotations

import ipaddress

DEFAULT_MCP_HOST: str = "127.0.0.1"
DEFAULT_MCP_PORT: int = 8766


def endpoint_url(host: str, port: int) -> str:
    """Format the loopback Streamable HTTP endpoint URL.

    Args:
        host: Loopback host or IP address.
        port: TCP port number.

    Returns:
        Absolute Streamable HTTP endpoint URL.
    """
    formatted = f"[{host}]" if ":" in host else host
    return f"http://{formatted}:{port}/mcp"


def normalize_loopback_host(host: str) -> str:
    """Validate that a host is loopback and return it canonicalised.

    Args:
        host: Bare host, IP address, ``localhost`` or empty string.

    Returns:
        Canonical loopback host string (``127.0.0.1`` for empty/localhost).

    Raises:
        ValueError: When the host is not a loopback address.
    """
    candidate = (host or DEFAULT_MCP_HOST).strip()
    if candidate.lower() == "localhost":
        return "127.0.0.1"
    try:
        parsed = ipaddress.ip_address(candidate)
    except ValueError as exc:
        raise ValueError(f"MCP HTTP transport is loopback-only; refusing host: {host}") from exc
    if not parsed.is_loopback:
        raise ValueError(f"MCP HTTP transport is loopback-only; refusing host: {host}")
    return candidate
