"""IPv4/IPv6 address and MAC address utilities."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from nadzoring._native import dispatch

_MAC_HEX_RE = re.compile(r"^[0-9a-fA-F]{12}$")
_IPV4_BROADCAST_PREFIX_LIMIT: int = 30
_IPV4_POINT_TO_POINT_PREFIX: int = 31
_MAC_DIGIT_COUNT: int = 12
_HEX_BASE: int = 16
_MAX_SPLIT_LIMIT: int = 10_000


def subnet_info(cidr: str) -> dict[str, Any]:
    """Return network, mask, host range and scope flags for a CIDR block."""
    if not isinstance(cidr, str) or not cidr.strip():
        raise ValueError(f"Invalid CIDR address: {cidr}")
    try:
        network = ipaddress.ip_network(cidr.strip(), strict=False)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid CIDR address: {cidr}") from exc
    if isinstance(network, ipaddress.IPv4Network):
        total = network.num_addresses
        if network.prefixlen <= _IPV4_BROADCAST_PREFIX_LIMIT:
            usable = max(0, total - 2)
            first_host = str(network.network_address + 1)
            last_host = str(network.broadcast_address - 1)
        elif network.prefixlen == _IPV4_POINT_TO_POINT_PREFIX:
            usable = 1
            first_host = str(network.network_address)
            last_host = str(network.broadcast_address)
        else:
            usable = 1
            first_host = str(network.network_address)
            last_host = str(network.network_address)
        broadcast = str(network.broadcast_address)
    else:
        total = network.num_addresses
        usable = total
        host_offset = 1 if total > 1 else 0
        first_host = str(network.network_address + host_offset)
        last_host = str(network.broadcast_address)
        broadcast = ""
    return {
        "cidr": str(network),
        "version": network.version,
        "prefix_length": network.prefixlen,
        "network_address": str(network.network_address),
        "broadcast": broadcast,
        "netmask": str(network.netmask),
        "total_addresses": total,
        "usable_hosts": usable,
        "first_host": first_host,
        "last_host": last_host,
        "is_private": network.is_private,
        "is_loopback": network.is_loopback,
        "is_multicast": network.is_multicast,
        "is_reserved": network.is_reserved,
    }


def _parse_mac_python(address: str) -> tuple[str, str, bool, bool] | None:
    """Parse and classify a MAC address with the pure-Python fallback."""
    raw = address.strip()
    if not raw:
        return None
    hex_digits = raw.replace(":", "").replace("-", "").replace(".", "")
    if not _MAC_HEX_RE.fullmatch(hex_digits):
        return None
    octets = [hex_digits[index:index + 2].lower() for index in range(0, _MAC_DIGIT_COUNT, 2)]
    first = int(octets[0], _HEX_BASE)
    return (
        ":".join(octets),
        ":".join(octets[:3]).upper(),
        bool(first & 0x1),
        bool(first & 0x2),
    )


def analyse_mac(address: str) -> dict[str, Any]:
    """Validate and classify a 48-bit MAC address in common formats."""
    if not isinstance(address, str) or not address.strip():
        raise ValueError(f"Invalid MAC address: {address}")
    parsed = dispatch("parse_mac", _parse_mac_python, address)
    if parsed is None:
        raise ValueError(f"Invalid MAC address: {address}")
    normalized, oui, multicast, locally_administered = parsed
    return {
        "address": normalized,
        "oui": oui,
        "is_multicast": multicast,
        "is_unicast": not multicast,
        "is_locally_administered": locally_administered,
        "is_globally_unique": not locally_administered,
    }


def ip_info(address: str) -> dict[str, Any]:
    """Classify an IPv4/IPv6 address and return derived forms."""
    if not isinstance(address, str) or not address.strip():
        raise ValueError(f"Invalid IP address: {address}")
    try:
        parsed = ipaddress.ip_address(address.strip())
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid IP address: {address}") from exc
    return {
        "address": str(parsed),
        "version": parsed.version,
        "compressed": parsed.compressed,
        "exploded": parsed.exploded,
        "is_private": parsed.is_private,
        "is_global": parsed.is_global,
        "is_loopback": parsed.is_loopback,
        "is_link_local": parsed.is_link_local,
        "is_multicast": parsed.is_multicast,
        "is_reserved": parsed.is_reserved,
        "is_unspecified": parsed.is_unspecified,
        "reverse_pointer": parsed.reverse_pointer,
        "integer": int(parsed),
        "max_prefix_length": parsed.max_prefixlen,
    }


def split_cidr(cidr: str, new_prefix: int, *, limit: int = 256) -> list[dict[str, Any]]:
    """Split a CIDR block into subnets of ``new_prefix`` length."""
    if isinstance(new_prefix, bool) or not isinstance(new_prefix, int):
        raise TypeError("new_prefix must be an integer")
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise TypeError("limit must be an integer")
    if not 1 <= limit <= _MAX_SPLIT_LIMIT:
        raise ValueError("limit must be an integer from 1 to 10000")
    if not isinstance(cidr, str) or not cidr.strip():
        raise ValueError(f"Invalid CIDR address: {cidr}")
    try:
        network = ipaddress.ip_network(cidr.strip(), strict=False)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid CIDR address: {cidr}") from exc
    max_prefix = network.max_prefixlen
    if not network.prefixlen <= new_prefix <= max_prefix:
        raise ValueError(f"new_prefix must be between {network.prefixlen} and {max_prefix}")
    rows: list[dict[str, Any]] = []
    for subnet in network.subnets(new_prefix=new_prefix):
        if len(rows) >= limit:
            break
        rows.append(subnet_info(str(subnet)))
    return rows


def cidr_contains(cidr: str, address: str) -> dict[str, Any]:
    """Check whether an IP address belongs to a CIDR network."""
    if not isinstance(cidr, str) or not isinstance(address, str):
        raise TypeError("CIDR and address must be strings")
    try:
        network = ipaddress.ip_network(cidr.strip(), strict=False)
        parsed = ipaddress.ip_address(address.strip())
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid CIDR or address: {cidr}, {address}") from exc
    version_match = network.version == parsed.version
    return {
        "network": str(network),
        "address": str(parsed),
        "version_match": version_match,
        "contained": parsed in network if version_match else False,
    }


def format_mac(address: str, style: str = "colon") -> dict[str, Any]:
    """Format a MAC address in colon, hyphen, plain or Cisco dotted notation."""
    info = analyse_mac(address)
    compact = info["address"].replace(":", "")
    cisco_parts = (
        compact[:4],
        compact[4:8],
        compact[8:_MAC_DIGIT_COUNT],
    )
    styles = {
        "colon": info["address"],
        "hyphen": info["address"].replace(":", "-").upper(),
        "plain": compact.upper(),
        "cisco": ".".join(cisco_parts).upper(),
    }
    if style not in styles:
        raise ValueError(f"Unsupported MAC style: {style}")
    return {**info, "style": style, "formatted": styles[style]}
