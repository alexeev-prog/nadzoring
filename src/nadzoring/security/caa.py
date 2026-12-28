"""CAA (Certification Authority Authorization) record analysis."""

from __future__ import annotations

from typing import Any

from dns.exception import DNSException, Timeout
from dns.resolver import NXDOMAIN, NoAnswer

from nadzoring.dns_lookup.utils import create_resolver
from nadzoring.utils.timeout import TimeoutConfig


def _as_text(value: Any) -> str:
    """Decode bytes values and stringify everything else."""
    return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else str(value)


def _parse_caa(answer: Any) -> dict[str, str | int]:
    """Format one CAA rdata item."""
    return {
        "flags": int(getattr(answer, "flags", 0)),
        "tag": _as_text(getattr(answer, "tag", "")),
        "value": _as_text(getattr(answer, "value", "")),
    }


def _error_report(report: dict[str, Any], message: str) -> dict[str, Any]:
    """Attach an error message to a CAA report."""
    report["error"] = message
    return report


def _resolver_failure(report: dict[str, Any], error: DNSException) -> dict[str, Any]:
    """Map a resolver exception to a CAA error report."""
    if isinstance(error, NoAnswer):
        report["status"] = "missing"
        return _error_report(report, "No records of requested type")
    if isinstance(error, NXDOMAIN):
        return _error_report(report, "Domain does not exist")
    if isinstance(error, Timeout):
        return _error_report(report, "Query timeout")
    return _error_report(report, "Resolver error")


def check_caa(
    domain: str,
    *,
    nameserver: str | None = None,
    timeout_config: TimeoutConfig | None = None,
) -> dict[str, Any]:
    """Query CAA records for a domain.

    Args:
        domain: Domain name to inspect.
        nameserver: Optional resolver override.
        timeout_config: Unified timeout configuration.

    Returns:
        Report with ``domain``, ``records``, ``issuers``, ``issuewild``,
        ``iodef``, ``status`` and ``error``.
    """
    config = timeout_config or TimeoutConfig()
    normalized = domain.strip().rstrip(".").lower()
    report: dict[str, Any] = {
        "domain": normalized,
        "records": [],
        "issuers": [],
        "issuewild": [],
        "iodef": [],
        "status": "error",
        "error": None,
    }
    if not normalized:
        return _error_report(report, "Domain name is empty")

    resolver = create_resolver(nameserver, config)
    try:
        answer = resolver.resolve(normalized, "CAA")
    except DNSException as exc:
        return _resolver_failure(report, exc)

    records = [_parse_caa(item) for item in answer]
    report["records"] = records
    for record in records:
        tag = str(record["tag"]).lower()
        value = str(record["value"])
        if tag == "issue":
            report["issuers"].append(value)
        elif tag == "issuewild":
            report["issuewild"].append(value)
        elif tag == "iodef":
            report["iodef"].append(value)
    report["status"] = "ok" if records else "missing"
    return report


def caa_rows(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten a CAA report into table rows.

    Args:
        report: Value returned by :func:`check_caa`.

    Returns:
        One row per record, or a single status row.
    """
    records: list[dict[str, Any]] = report.get("records", [])
    if not records:
        return [
            {
                "domain": report.get("domain", ""),
                "flags": "—",
                "tag": "—",
                "value": report.get("error") or "no CAA records",
                "status": report.get("status", "missing"),
            },
        ]
    return [
        {
            "domain": report.get("domain", ""),
            "flags": record["flags"],
            "tag": record["tag"],
            "value": record["value"],
            "status": report.get("status", "ok"),
        }
        for record in records
    ]
