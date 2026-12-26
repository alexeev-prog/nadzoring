"""Zone delegation overview for a domain.

The command answers a practical question: does this name have its own zone,
which nameservers serve it, and does the parent zone exist and answer at all?
All queries use the same structured error handling as the rest of
``nadzoring.dns_lookup``.
"""

from __future__ import annotations

from typing import Any

from nadzoring.dns_lookup.types import DNSResult, RecordType
from nadzoring.dns_lookup.utils import resolve_with_timer
from nadzoring.utils.timeout import TimeoutConfig

_ZONE_TYPES: tuple[RecordType, ...] = ("SOA", "NS", "A", "AAAA", "MX", "TXT")


def _parent_domain(domain: str) -> str | None:
    """Return the parent zone name, or ``None`` for a top-level name."""
    if "." not in domain:
        return None
    parent = domain.split(".", 1)[1]
    return parent or None


def _query(
    domain: str,
    record_type: RecordType,
    nameserver: str | None,
    timeout_config: TimeoutConfig,
) -> DNSResult:
    """Resolve one record type with TTL information."""
    return resolve_with_timer(
        domain,
        record_type,
        nameserver,
        timeout_config,
        include_ttl=True,
    )


def check_zone(
    domain: str,
    *,
    nameserver: str | None = None,
    timeout_config: TimeoutConfig | None = None,
) -> dict[str, Any]:
    """Collect SOA, NS, address and mail records for a domain.

    The parent zone is queried separately so that a missing delegation can be
    distinguished from a broken authoritative server.

    Args:
        domain: Domain name to inspect.
        nameserver: Optional resolver override.
        timeout_config: Unified timeout configuration.

    Returns:
        Report with ``domain``, ``parent``, ``records`` (mapping of record type
        to :class:`~nadzoring.dns_lookup.types.DNSResult`), ``is_zone``,
        ``parent_ns`` and ``error``.
    """
    config = timeout_config or TimeoutConfig()
    normalized = domain.strip().rstrip(".").lower()
    if not normalized:
        return {
            "domain": normalized,
            "parent": None,
            "records": {},
            "is_zone": False,
            "parent_ns": [],
            "error": "Domain name is empty",
        }

    records = {record_type: _query(normalized, record_type, nameserver, config) for record_type in _ZONE_TYPES}
    soa = records["SOA"]
    is_zone = bool(soa.get("records")) and soa.get("error") is None

    parent = _parent_domain(normalized)
    parent_ns: list[str] = []
    if parent is not None:
        parent_result = _query(parent, "NS", nameserver, config)
        parent_ns = list(parent_result.get("records") or [])

    return {
        "domain": normalized,
        "parent": parent,
        "records": records,
        "is_zone": is_zone,
        "parent_ns": parent_ns,
        "error": None,
    }


def zone_rows(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten a zone report into table rows.

    Args:
        report: Value returned by :func:`check_zone`.

    Returns:
        One row per record type, followed by parent-zone information.
    """
    rows: list[dict[str, Any]] = []
    records: dict[str, DNSResult] = report.get("records", {})
    for record_type, result in records.items():
        values = result.get("records") or []
        if values:
            status = "ok"
            value = "\n".join(values)
        elif result.get("error"):
            status = "error"
            value = str(result["error"])
        else:
            status = "missing"
            value = "—"
        rows.append({
            "domain": report.get("domain", ""),
            "type": record_type,
            "status": status,
            "ttl": result.get("ttl", "—"),
            "value": value,
        })

    parent = report.get("parent")
    if parent:
        parent_ns = report.get("parent_ns") or []
        rows.append({
            "domain": parent,
            "type": "PARENT-NS",
            "status": "ok" if parent_ns else "missing",
            "ttl": "—",
            "value": "\n".join(parent_ns) if parent_ns else "—",
        })
    return rows
