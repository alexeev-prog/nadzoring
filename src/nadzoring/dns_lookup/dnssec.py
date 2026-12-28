"""DNSSEC presence checks for a domain.

The probe reports whether the zone publishes DNSKEY records and whether the
parent publishes a DS delegation.  It does not perform full cryptographic
validation because that requires a trust anchor chain, which is not shipped
with the package; the report states this limitation explicitly.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any

from dns import exception as dns_exception
from dns import resolver as dns_resolver

from nadzoring.dns_lookup.utils import create_resolver
from nadzoring.utils.timeout import TimeoutConfig

_ALGORITHMS: Mapping[int, str] = MappingProxyType({
    1: "RSAMD5",
    3: "DSA",
    5: "RSASHA1",
    7: "RSASHA1-NSEC3-SHA1",
    8: "RSASHA256",
    10: "RSASHA512",
    13: "ECDSAP256SHA256",
    14: "ECDSAP384SHA384",
    15: "ED25519",
    16: "ED448",
})

_DIGEST_TYPES: Mapping[int, str] = MappingProxyType({
    1: "SHA-1",
    2: "SHA-256",
    4: "SHA-384",
})


def _query_error(error: dns_exception.DNSException) -> str:
    """Map a resolver exception to a stable error token."""
    if isinstance(error, dns_resolver.NoAnswer):
        return "No records of requested type"
    if isinstance(error, dns_resolver.NXDOMAIN):
        return "Domain does not exist"
    if isinstance(error, dns_exception.Timeout):
        return "Query timeout"
    return "Resolver error"


def _query(domain: str, record_type: str, resolver: dns_resolver.Resolver) -> tuple[list[str], str | None]:
    """Query one DNSSEC record type and format its records.

    Args:
        domain: Name to query.
        record_type: ``DNSKEY`` or ``DS``.
        resolver: Configured resolver.

    Returns:
        Tuple of formatted record strings and an error token.
    """
    try:
        answer: dns_resolver.Answer = resolver.resolve(domain, record_type)
    except dns_exception.DNSException as error:
        return [], _query_error(error)

    records: list[str] = []
    for item in answer:
        if record_type == "DNSKEY":
            algorithm = _ALGORITHMS.get(int(getattr(item, "algorithm", 0)), "UNKNOWN")
            records.append(
                f"flags={getattr(item, 'flags', '?')} protocol={getattr(item, 'protocol', '?')} algorithm={algorithm}"
            )
        else:
            digest = _DIGEST_TYPES.get(int(getattr(item, "digest_type", 0)), "UNKNOWN")
            records.append(
                f"key_tag={getattr(item, 'key_tag', '?')} algorithm={getattr(item, 'algorithm', '?')} digest={digest}"
            )
    return records, None


def check_dnssec(
    domain: str,
    *,
    nameserver: str | None = None,
    timeout_config: TimeoutConfig | None = None,
) -> dict[str, Any]:
    """Check whether DNSKEY and DS records are published.

    Args:
        domain: Domain or zone name to inspect.
        nameserver: Optional resolver override.
        timeout_config: Unified timeout configuration.

    Returns:
        Report with ``domain``, ``dnskeys``, ``ds``, ``status`` and ``error``.
        ``status`` is ``signed`` when DNSKEY records exist, ``delegated`` when
        only DS records exist, and ``unsigned`` otherwise.
    """
    config = timeout_config or TimeoutConfig()
    normalized = domain.strip().rstrip(".").lower()
    if not normalized:
        return {
            "domain": normalized,
            "dnskeys": [],
            "ds": [],
            "status": "error",
            "error": "Domain name is empty",
        }

    resolver = create_resolver(nameserver, config)
    dnskeys, dnskey_error = _query(normalized, "DNSKEY", resolver)
    ds, ds_error = _query(normalized, "DS", resolver)

    if dnskeys:
        status = "signed"
        error = None
    elif ds:
        status = "delegated"
        error = None
    elif dnskey_error or ds_error:
        status = "unsigned"
        error = dnskey_error or ds_error
    else:
        status = "unsigned"
        error = None

    return {
        "domain": normalized,
        "dnskeys": dnskeys,
        "ds": ds,
        "status": status,
        "error": error,
    }


def dnssec_rows(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten a DNSSEC report into table rows.

    Args:
        report: Value returned by :func:`check_dnssec`.

    Returns:
        One row per record plus a summary row.
    """
    rows: list[dict[str, Any]] = [
        {"domain": report.get("domain", ""), "type": "DNSKEY", "status": "present", "value": record}
        for record in report.get("dnskeys", [])
    ]
    rows.extend(
        {"domain": report.get("domain", ""), "type": "DS", "status": "present", "value": record}
        for record in report.get("ds", [])
    )
    rows.append({
        "domain": report.get("domain", ""),
        "type": "SUMMARY",
        "status": report.get("status", "unknown"),
        "value": report.get("error") or "presence check only; cryptographic validation is not performed",
    })
    return rows
