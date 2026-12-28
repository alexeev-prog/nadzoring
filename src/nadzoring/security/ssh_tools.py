"""Live SSH endpoint inspection helpers."""

from __future__ import annotations

import socket
from typing import Any

from nadzoring.utils.timeout import TimeoutConfig, timeout_context

_BANNER_BUFFER_SIZE: int = 512


def probe_ssh_banner(
    host: str,
    port: int = 22,
    *,
    timeout_config: TimeoutConfig | None = None,
) -> dict[str, Any]:
    """Connect to an SSH endpoint and parse its identification banner."""
    timeout = timeout_config or TimeoutConfig()
    result: dict[str, Any] = {
        "target": host,
        "port": port,
        "ok": False,
        "ssh": False,
        "protocol": None,
        "software": None,
        "banner": None,
        "error": None,
    }
    try:
        with timeout_context(timeout), socket.create_connection((host, port), timeout=timeout.connect) as sock:
            timeout.apply_to_socket(sock)
            raw = sock.recv(_BANNER_BUFFER_SIZE)
    except OSError as exc:
        result["error"] = str(exc)
        return result
    banner = raw.decode("utf-8", errors="replace").strip().splitlines()[0] if raw.strip() else ""
    if not banner:
        result["error"] = "Empty banner"
        return result
    is_ssh = banner.startswith("SSH-")
    protocol = None
    software = None
    if is_ssh:
        parts = banner.split("-", 2)
        protocol = "-".join(parts[:2])
        software = parts[2] if len(parts) > 2 else None
    result.update({
        "ok": True,
        "ssh": is_ssh,
        "protocol": protocol,
        "software": software or None,
        "banner": banner,
    })
    return result
