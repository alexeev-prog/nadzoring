"""DANE/TLSA record checks for common mail and web services."""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any

from dns.exception import DNSException, Timeout
from dns.resolver import NXDOMAIN, NoAnswer

from nadzoring.dns_lookup.utils import create_resolver
from nadzoring.utils.timeout import TimeoutConfig

_DEFAULT_SERVICES: tuple[tuple[str, str, int], ...] = (
    ("smtp", "_25._tcp", 25),
    ("submission", "_587._tcp", 587),
    ("imaps", "_993._tcp", 993),
    ("pop3s", "_995._tcp", 995),
    ("https", "_443._tcp", 443),
)

_USAGE: Mapping[int, str] = MappingProxyType({
    0: "PKIX-TA",
    1: "PKIX-EE",
    2: "DANE-TA",
    3: "DANE-EE",
})

_SELECTOR: Mapping[int, str] = MappingProxyType({
    0: "Cert",
    1: "SPKI",
})

_MATCHING: Mapping[int, str] = MappingProxyType({
    0: "Full",
    1: "SHA-256",
    2: "SHA-512",
})


def _format_tlsa(item: Any) -> dict[str, Any]:
    """Format one TLSA rdata item."""
    usage = int(getattr(item, "usage", -1))
    selector = int(getattr(item, "selector", -1))
    matching = int(getattr(item, "mtype", -1))
    return {
        "usage": usage,
        "usage_name": _USAGE.get(usage, "UNKNOWN"),
        "selector": selector,
        "selector_name": _SELECTOR.get(selector, "UNKNOWN"),
        "matching": matching,
        "matching_name": _MATCHING.get(matching, "UNKNOWN"),
        "certificate": str(getattr(item, "cert", "")),
    }


def check_dane(
    domain: str,
    *,
    nameserver: str | None = None,
    timeout_config: TimeoutConfig | None = None,
) -> dict[str, Any]:
    """Query TLSA records for common service endpoints.

    Args:
        domain: Mail or web domain (for example ``example.com``).
        nameserver: Optional resolver override.
        timeout_config: Unified timeout configuration.

    Returns:
        Report with ``domain``, ``records`` (one entry per service/record),
        ``services_checked``, ``status`` and ``error``.
    """
    config = timeout_config or TimeoutConfig()
    normalized = domain.strip().rstrip(".").lower()
    report: dict[str, Any] = {
        "domain": normalized,
        "records": [],
        "services_checked": [service for service, _, _ in _DEFAULT_SERVICES],
        "status": "missing",
        "error": None,
    }
    if not normalized:
        report["status"] = "error"
        report["error"] = "Domain name is empty"
        return report

    resolver = create_resolver(nameserver, config)
    errors: list[str] = []
    for service, prefix, port in _DEFAULT_SERVICES:
        name = f"{prefix}.{normalized}"
        try:
            answer = resolver.resolve(name, "TLSA")
        except DNSException as exc:
            if isinstance(exc, NoAnswer):
                continue
            if isinstance(exc, NXDOMAIN):
                errors.append(f"{service}: name does not exist")
            elif isinstance(exc, Timeout):
                errors.append(f"{service}: query timeout")
            else:
                errors.append(f"{service}: resolver error")
            continue
        for item in answer:
            row = _format_tlsa(item)
            row.update({"service": service, "port": port, "name": name})
            report["records"].append(row)

    if report["records"]:
        report["status"] = "ok"
    elif errors:
        report["status"] = "error"
        report["error"] = "; ".join(errors)
    return report


def dane_rows(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten a DANE report into table rows.

    Args:
        report: Value returned by :func:`check_dane`.

    Returns:
        One row per TLSA record, or a single status row.
    """
    records: list[dict[str, Any]] = report.get("records", [])
    if not records:
        return [
            {
                "domain": report.get("domain", ""),
                "service": "—",
                "name": "—",
                "usage": "—",
                "selector": "—",
                "matching": "—",
                "status": report.get("error") or "no TLSA records",
            },
        ]
    return [
        {
            "domain": report.get("domain", ""),
            "service": f"{record['service']}/{record['port']}",
            "name": record["name"],
            "usage": record["usage_name"],
            "selector": record["selector_name"],
            "matching": record["matching_name"],
            "status": "ok",
        }
        for record in records
    ]
