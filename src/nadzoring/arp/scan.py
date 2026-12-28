"""Layer-2 host discovery with ARP requests.

The scan needs raw-socket privileges.  When that is unavailable the function
returns a structured error row instead of raising, and can optionally merge
hosts already present in the local ARP cache.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from scapy.all import ARP, Ether, srp

from nadzoring.arp.cache import ARPCache

_MAX_HOSTS: int = 4096
_MIN_PREFIXLEN: int = 20


def _validate_subnet(subnet: str) -> ipaddress.IPv4Network | str:
    """Return a validated IPv4 network or an error message."""
    try:
        network = ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        return "Invalid IPv4 subnet"
    if network.version != 4:
        return "Only IPv4 subnets are supported"
    if network.prefixlen < _MIN_PREFIXLEN:
        return f"Subnet is too large ({network.num_addresses} addresses); use /20 or smaller"
    return network


def _cache_rows(network: ipaddress.IPv4Network) -> list[dict[str, Any]]:
    """Return ARP cache entries that belong to the scanned subnet."""
    try:
        entries = ARPCache().get_cache()
    except Exception:
        return []
    rows: list[dict[str, Any]] = []
    for entry in entries:
        try:
            address = ipaddress.ip_address(entry.ip_address)
        except ValueError:
            continue
        if address.version == 4 and address in network:
            rows.append({
                "subnet": str(network),
                "ip": entry.ip_address,
                "mac": entry.mac_address or "(incomplete)",
                "interface": entry.interface,
                "source": "arp_cache",
            })
    return rows


def arp_scan(
    subnet: str,
    *,
    interface: str | None = None,
    timeout: float = 2.0,
    include_cache: bool = False,
) -> list[dict[str, Any]]:
    """Discover live hosts in a local IPv4 subnet with ARP requests.

    Args:
        subnet: IPv4 subnet in CIDR notation.
        interface: Interface to send frames on; the system default when ``None``.
        timeout: Seconds to wait for replies.
        include_cache: Merge hosts already present in the ARP cache.

    Returns:
        One row per discovered host with ``subnet``, ``ip``, ``mac``,
        ``interface`` and ``source``.  Failures return a single ``error`` row.
    """
    validated = _validate_subnet(subnet)
    if isinstance(validated, str):
        return [{"subnet": subnet, "ip": "—", "mac": "—", "interface": "—", "source": validated}]
    network = validated

    try:
        answered, _ = srp(
            Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(network)),
            timeout=max(0.1, timeout),
            iface=interface,
            verbose=False,
        )
    except Exception as exc:
        error_name = type(exc).__name__
        return [
            {
                "subnet": str(network),
                "ip": "—",
                "mac": "—",
                "interface": interface or "default",
                "source": f"ARP scan failed: {error_name} (raw sockets require root)",
            },
        ]

    rows: list[dict[str, Any]] = [
        {
            "subnet": str(network),
            "ip": received.psrc,
            "mac": received.hwsrc,
            "interface": interface or "default",
            "source": "arp_scan",
        }
        for _, received in answered
    ]
    if include_cache:
        seen = {row["ip"] for row in rows}
        rows.extend(row for row in _cache_rows(network) if row["ip"] not in seen)
    rows.sort(key=_row_sort_key)
    return rows


def _row_sort_key(row: dict[str, Any]) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Return the IP address used to order a result row."""
    return ipaddress.ip_address(row["ip"]) if _is_ip(row["ip"]) else ipaddress.ip_address("0.0.0.0")


def _is_ip(value: str) -> bool:
    """Return whether *value* is a valid IP address."""
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True
