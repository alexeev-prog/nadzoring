"""Detailed network interface inventory.

Uses ``netifaces`` for addresses and optional platform tools for MTU, state
and link speed.  Missing platform details degrade to ``None`` rather than an
error.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import netifaces


def _link_metadata() -> dict[str, dict[str, Any]]:
    """Collect MTU and state from ``ip -o link show`` when available."""
    ip_path = shutil.which("ip")
    if not ip_path:
        return {}
    try:
        output = subprocess.check_output([ip_path, "-o", "link", "show"], text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return {}

    metadata: dict[str, dict[str, Any]] = {}
    for line in output.splitlines():
        match = re.match(r"^\d+:\s+([^:@]+)(?:@[^:]+)?:\s+(.*)$", line)
        if not match:
            continue
        name = match.group(1)
        rest = match.group(2)
        mtu_match = re.search(r"\bmtu\s+(\d+)", rest)
        state_match = re.search(r"\bstate\s+(\w+)", rest)
        metadata[name] = {
            "mtu": int(mtu_match.group(1)) if mtu_match else None,
            "operstate": state_match.group(1) if state_match else None,
        }
    return metadata


def _link_speed(interface: str) -> int | None:
    """Read the link speed in Mbps from sysfs when available."""
    speed_file = Path("/sys/class/net") / interface / "speed"
    try:
        value = int(speed_file.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None
    return value if value >= 0 else None


def list_interfaces() -> list[dict[str, Any]]:
    """Return a detailed inventory of local network interfaces.

    Returns:
        One row per interface with addresses, MAC, MTU, state and link speed.
    """
    metadata = _link_metadata()
    rows: list[dict[str, Any]] = []
    try:
        interface_names = netifaces.interfaces()
    except OSError:
        return []
    for interface in interface_names:
        try:
            addresses = netifaces.ifaddresses(interface)
        except (OSError, ValueError):
            continue
        meta = metadata.get(interface, {})
        mac = (addresses.get(netifaces.AF_LINK) or [{}])[0].get("addr", "")
        ipv4 = addresses.get(netifaces.AF_INET) or []
        ipv6 = addresses.get(netifaces.AF_INET6) or []
        row: dict[str, Any] = {
            "interface": interface,
            "mac": mac,
            "ipv4": ", ".join(item.get("addr", "") for item in ipv4 if item.get("addr")),
            "netmask": ", ".join(item.get("netmask", "") for item in ipv4 if item.get("netmask")),
            "ipv6": ", ".join(item.get("addr", "") for item in ipv6 if item.get("addr")),
            "mtu": meta.get("mtu"),
            "state": meta.get("operstate"),
            "speed_mbps": _link_speed(interface),
        }
        rows.append(row)
    return rows
