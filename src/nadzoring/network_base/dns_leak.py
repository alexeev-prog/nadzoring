"""DNS leak assessment based on resolver ownership and egress ASN.

The check is informational: it compares the autonomous systems of the system
resolvers with the ASN observed for the public egress address.  It does not
capture packets and does not claim to prove that the ISP inspects DNS.
"""

from __future__ import annotations

import ipaddress
from importlib import import_module
from typing import Any

import dns
import requests

from nadzoring.network_base.asn import asn_lookup
from nadzoring.utils.timeout import TimeoutConfig

import_module("dns.resolver")

_EGRESS_ENDPOINTS: tuple[str, ...] = (
    "https://ifconfig.co/json",
    "https://ipinfo.io/json",
)


def _egress_payload(endpoint: str, timeout_config: TimeoutConfig) -> dict[str, Any] | None:
    """Fetch and validate one JSON egress response."""
    try:
        response = requests.get(
            endpoint,
            timeout=(timeout_config.connect, timeout_config.read),
            headers={"Accept": "application/json"},
        )
        response.raise_for_status()
        payload = response.json()
    except (requests.RequestException, ValueError):
        return None
    if not isinstance(payload, dict) or not isinstance(payload.get("ip"), str):
        return None
    return payload


def _egress_record(endpoint: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Convert a validated egress payload into a report record."""
    asn = payload.get("asn") or payload.get("org") or ""
    return {
        "ip": payload["ip"],
        "country": payload.get("country_iso") or payload.get("country") or "",
        "asn": str(asn).split()[0] if asn else "",
        "organization": payload.get("asn_org") or payload.get("org") or "",
        "source": endpoint,
        "error": None,
    }


def _public_egress(timeout_config: TimeoutConfig) -> dict[str, Any]:
    """Fetch the public egress IP and its ASN from a JSON echo service."""
    for endpoint in _EGRESS_ENDPOINTS:
        payload = _egress_payload(endpoint, timeout_config)
        if payload is not None:
            return _egress_record(endpoint, payload)
    return {"ip": None, "country": "", "asn": "", "organization": "", "source": None, "error": "Egress lookup failed"}


def _resolver_row(resolver: str, normalized_egress: str, timeout_config: TimeoutConfig) -> dict[str, Any]:
    """Classify one resolver address against the egress ASN."""
    row: dict[str, Any] = {
        "resolver": resolver,
        "scope": "unknown",
        "asn": "",
        "organization": "",
        "relation": "unknown",
    }
    try:
        address = ipaddress.ip_address(resolver)
    except ValueError:
        row["scope"] = "invalid"
        return row
    if address.is_private or address.is_loopback:
        row["scope"] = "private"
        row["relation"] = "local_resolver"
        return row

    row["scope"] = "public"
    lookup = asn_lookup(resolver, timeout_config=timeout_config)
    if lookup.get("status") == "ok":
        asn = str(lookup.get("asn") or "").split()[0]
        row["asn"] = asn
        row["organization"] = lookup.get("organization") or ""
        row["relation"] = "same_as_egress" if asn and asn == normalized_egress else "third_party"
    else:
        row["relation"] = "unknown"
    return row


def _resolver_rows(resolvers: list[str], egress_asn: str, timeout_config: TimeoutConfig) -> list[dict[str, Any]]:
    """Classify each system resolver against the egress ASN."""
    normalized_egress = egress_asn.removeprefix("AS")
    return [
        _resolver_row(resolver, normalized_egress, timeout_config)
        for resolver in resolvers
    ]


def _system_resolvers() -> list[str]:
    """Return the configured system DNS resolver addresses."""
    try:
        return [str(server) for server in dns.resolver.Resolver().nameservers]
    except Exception:
        return []


def _asn_short(raw: Any) -> str:
    """Return the first token of an ASN value or an empty string."""
    return str(raw).split()[0] if raw else ""


def _resolve_egress_asn(egress: dict[str, Any], timeout_config: TimeoutConfig) -> str:
    """Determine the egress ASN, looking it up when the echo service omits it."""
    egress_asn = str(egress.get("asn") or "")
    if egress.get("ip") and not egress_asn:
        lookup = asn_lookup(str(egress["ip"]), timeout_config=timeout_config)
        if lookup.get("status") == "ok":
            egress_asn = _asn_short(lookup.get("asn"))
    return egress_asn


def _verdict(egress: dict[str, Any], relations: set[str]) -> tuple[str, str]:
    """Map resolver relations and egress status to verdict and status."""
    if egress.get("error"):
        return "unknown", "error"
    if "third_party" in relations or "same_as_egress" in relations:
        return "resolver_visible", "ok"
    if "local_resolver" in relations:
        return "local_forwarder", "warning"
    return "unknown", "inconclusive"


def dns_leak_test(*, timeout_config: TimeoutConfig | None = None) -> dict[str, Any]:
    """Compare system DNS resolvers with the public egress network.

    Args:
        timeout_config: Unified timeout configuration.

    Returns:
        Report with ``public_ip``, ``egress_asn``, ``country``, ``resolvers``,
        ``verdict``, ``status`` and ``error``.
    """
    config = timeout_config or TimeoutConfig()
    egress = _public_egress(config)
    egress_asn = _resolve_egress_asn(egress, config)
    rows = _resolver_rows(_system_resolvers(), egress_asn, config)
    relations = {row["relation"] for row in rows}
    verdict, status = _verdict(egress, relations)

    return {
        "public_ip": egress.get("ip"),
        "country": egress.get("country"),
        "egress_asn": egress_asn,
        "egress_organization": egress.get("organization"),
        "egress_source": egress.get("source"),
        "resolvers": rows,
        "verdict": verdict,
        "status": status,
        "error": egress.get("error"),
    }
