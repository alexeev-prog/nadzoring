"""ASN and prefix lookups through the Team Cymru DNS service.

The lookup uses ordinary DNS TXT queries, so it needs no API key and no extra
dependency.  The service maps an IP address to its origin ASN and announced
prefix; a second query returns the ASN description.
"""

from __future__ import annotations

import ipaddress
from itertools import repeat
from typing import Any

from dns import exception as dns_exception
from dns import resolver as dns_resolver

from nadzoring.dns_lookup.utils import create_resolver
from nadzoring.utils.timeout import TimeoutConfig

_ORIGIN_SUFFIX: str = "origin.asn.cymru.com"
_ORIGIN6_SUFFIX: str = "origin6.asn.cymru.com"
_ASN_SUFFIX: str = "asn.cymru.com"


def _origin_name(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """Build the Team Cymru origin query name for an address."""
    if address.version == 4:
        reversed_octets = ".".join(reversed(str(address).split(".")))
        return f"{reversed_octets}.{_ORIGIN_SUFFIX}"
    nibbles = address.exploded.replace(":", "")
    reversed_nibbles = ".".join(reversed(nibbles))
    return f"{reversed_nibbles}.{_ORIGIN6_SUFFIX}"


def _query_txt(name: str, resolver: dns_resolver.Resolver) -> str | None:
    """Return the first TXT value for a name, or ``None`` on failure."""
    try:
        answer = resolver.resolve(name, "TXT")
    except (dns_resolver.NoAnswer, dns_resolver.NXDOMAIN, dns_exception.Timeout, dns_exception.DNSException):
        return None
    for item in answer:
        value = b"".join(item.strings).decode("utf-8", errors="replace").strip()
        if value:
            return value.strip('"')
    return None


def _split_fields(value: str) -> list[str]:
    """Split pipe-delimited TXT fields and pad missing values."""
    parts = [part.strip() for part in value.split("|")]
    return [*parts, *repeat("", 5 - len(parts))]


def _parse_origin(value: str) -> dict[str, str]:
    """Parse an origin TXT record into named fields."""
    padded = _split_fields(value)
    return {
        "asn": padded[0],
        "prefix": padded[1],
        "country": padded[2],
        "registry": padded[3],
        "allocated": padded[4],
    }


def _parse_org(value: str) -> dict[str, str]:
    """Parse an ASN description TXT record into named fields."""
    padded = _split_fields(value)
    return {
        "asn": padded[0],
        "country": padded[1],
        "registry": padded[2],
        "allocated": padded[3],
        "organization": padded[4],
    }


def asn_lookup(
    ip: str,
    *,
    nameserver: str | None = None,
    timeout_config: TimeoutConfig | None = None,
) -> dict[str, Any]:
    """Look up the origin ASN, prefix and organization for an IP address.

    Args:
        ip: IPv4 or IPv6 address.
        nameserver: Optional resolver override.
        timeout_config: Unified timeout configuration.

    Returns:
        Report with ``ip``, ``asn``, ``prefix``, ``country``, ``registry``,
        ``allocated``, ``organization``, ``status`` and ``error``.
    """
    config = timeout_config or TimeoutConfig()
    report: dict[str, Any] = {
        "ip": ip,
        "asn": None,
        "prefix": None,
        "country": None,
        "registry": None,
        "allocated": None,
        "organization": None,
        "status": "error",
        "error": None,
    }
    try:
        address = ipaddress.ip_address(ip.strip())
    except ValueError:
        report["error"] = "Invalid IP address"
        return report
    if address.is_private or address.is_loopback or address.is_reserved:
        report["status"] = "private"
        report["error"] = "Private or reserved address"
        return report

    resolver = create_resolver(nameserver, config)
    origin = _query_txt(_origin_name(address), resolver)
    if origin is None:
        report["error"] = "No ASN information"
        return report
    parsed = _parse_origin(origin)
    report.update(parsed)
    report["status"] = "ok"

    asn_token = parsed["asn"].split()[0] if parsed["asn"] else ""
    if asn_token.isdigit():
        org = _query_txt(f"AS{asn_token}.{_ASN_SUFFIX}", resolver)
        if org is not None:
            report["organization"] = _parse_org(org)["organization"]
    return report


def route_announce(
    prefix: str,
    *,
    nameserver: str | None = None,
    timeout_config: TimeoutConfig | None = None,
) -> dict[str, Any]:
    """Resolve the origin ASN for a network prefix.

    Args:
        prefix: CIDR prefix such as ``8.8.8.0/24``.
        nameserver: Optional resolver override.
        timeout_config: Unified timeout configuration.

    Returns:
        ASN lookup report extended with an ``announced_prefix`` key.
    """
    try:
        network = ipaddress.ip_network(prefix.strip(), strict=False)
    except ValueError:
        return {
            "ip": prefix,
            "asn": None,
            "prefix": prefix,
            "country": None,
            "registry": None,
            "allocated": None,
            "organization": None,
            "announced_prefix": None,
            "status": "error",
            "error": "Invalid network prefix",
        }
    report = asn_lookup(str(network.network_address), nameserver=nameserver, timeout_config=timeout_config)
    report["announced_prefix"] = str(network)
    return report
