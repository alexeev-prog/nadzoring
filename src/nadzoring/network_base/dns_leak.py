"""DNS leak assessment based on resolver ownership and egress ASN.

The check is informational: it compares the autonomous systems of the system
resolvers with the ASN observed for the public egress address.  It does not
capture packets and does not claim to prove that the ISP inspects DNS.
"""

from __future__ import annotations

import ipaddress
from typing import Any

import dns.resolver
import requests

from nadzoring.network_base.asn import asn_lookup
from nadzoring.utils.timeout import TimeoutConfig

_EGRESS_ENDPOINTS: tuple[str, ...] = (
    "https://ifconfig.co/json",
    "https://ipinfo.io/json",
)


def _public_egress(timeout_config: TimeoutConfig) -> dict[str, Any]:
    """Fetch the public egress IP and its ASN from a JSON echo service."""
    for endpoint in _EGRESS_ENDPOINTS:
        try:
            response = requests.get(
                endpoint,
                timeout=(timeout_config.connect, timeout_config.read),
                headers={"Accept": "application/json"},
            )
            response.raise_for_status()
            payload = response.json()
        except (requests.RequestException, ValueError):
            continue
        if not isinstance(payload, dict) or not isinstance(payload.get("ip"), str):
            continue
        asn = payload.get("asn") or payload.get("org") or ""
        return {
            "ip": payload["ip"],
            "country": payload.get("country_iso") or payload.get("country") or "",
            "asn": str(asn).split()[0] if asn else "",
            "organization": payload.get("asn_org") or payload.get("org") or "",
            "source": endpoint,
            "error": None,
        }
    return {"ip": None, "country": "", "asn": "", "organization": "", "source": None, "error": "Egress lookup failed"}


def _resolver_rows(resolvers: list[str], egress_asn: str, timeout_config: TimeoutConfig) -> list[dict[str, Any]]:
    """Classify each system resolver against the egress ASN."""
    rows: list[dict[str, Any]] = []
    normalized_egress = egress_asn.removeprefix("AS")
    for resolver in resolvers:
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
            rows.append(row)
            continue
        if address.is_private or address.is_loopback:
            row["scope"] = "private"
            row["relation"] = "local_resolver"
            rows.append(row)
            continue

        row["scope"] = "public"
        lookup = asn_lookup(resolver, timeout_config=timeout_config)
        if lookup.get("status") == "ok":
            asn = str(lookup.get("asn") or "").split()[0]
            row["asn"] = asn
            row["organization"] = lookup.get("organization") or ""
            row["relation"] = "same_as_egress" if asn and asn == normalized_egress else "third_party"
        else:
            row["relation"] = "unknown"
        rows.append(row)
    return rows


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
    try:
        resolvers = [str(server) for server in dns.resolver.Resolver().nameservers]
    except Exception:
        resolvers = []

    egress_asn = str(egress.get("asn") or "")
    if egress.get("ip") and not egress_asn:
        lookup = asn_lookup(str(egress["ip"]), timeout_config=config)
        if lookup.get("status") == "ok":
            egress_asn = str(lookup.get("asn") or "").split()[0] if lookup.get("asn") else ""

    rows = _resolver_rows(resolvers, egress_asn, config)
    relations = {row["relation"] for row in rows}
    if egress.get("error"):
        verdict = "unknown"
        status = "error"
    elif "third_party" in relations or "same_as_egress" in relations:
        verdict = "resolver_visible"
        status = "ok"
    elif "local_resolver" in relations:
        verdict = "local_forwarder"
        status = "warning"
    else:
        verdict = "unknown"
        status = "inconclusive"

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
