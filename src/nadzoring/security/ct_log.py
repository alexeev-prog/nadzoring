"""Certificate Transparency log inspection via the public crt.sh mirror."""

from __future__ import annotations

from typing import Any

import requests

from nadzoring.logger import get_logger
from nadzoring.utils.timeout import TimeoutConfig

logger = get_logger(__name__)

_CRTSH_URL: str = "https://crt.sh/?q=%25.{domain}&output=json"


def _with_error(report: dict[str, Any], message: str) -> dict[str, Any]:
    """Attach an error message to a report and return it."""
    report["error"] = message
    return report


def _certificate_row(entry: dict[str, Any]) -> dict[str, Any]:
    """Extract a stable certificate summary from a crt.sh entry."""
    return {
        "common_name": entry.get("common_name") or "",
        "issuer": entry.get("issuer_name") or "",
        "not_before": entry.get("not_before") or "",
        "not_after": entry.get("not_after") or "",
        "serial_number": entry.get("serial_number") or "",
        "entry_timestamp": entry.get("entry_timestamp") or "",
        "names": entry.get("name_value") or "",
    }


def ct_log_certificates(
    domain: str,
    *,
    limit: int = 50,
    timeout_config: TimeoutConfig | None = None,
) -> dict[str, Any]:
    """Fetch issued certificates for a domain from crt.sh.

    Args:
        domain: Apex domain or hostname to search.
        limit: Maximum number of unique certificates to return.
        timeout_config: Unified timeout configuration.

    Returns:
        Report with ``domain``, ``certificates``, ``status`` and ``error``.
    """
    config = timeout_config or TimeoutConfig()
    normalized = domain.strip().rstrip(".").lower()
    report: dict[str, Any] = {
        "domain": normalized,
        "certificates": [],
        "status": "error",
        "error": None,
    }
    if not normalized:
        return _with_error(report, "Domain name is empty")

    url = _CRTSH_URL.format(domain=normalized)
    try:
        response = requests.get(url, timeout=(config.connect, config.read))
        response.raise_for_status()
        entries = response.json()
    except requests.RequestException as exc:
        logger.debug("crt.sh request failed for %s: %s", normalized, exc)
        return _with_error(report, "Certificate Transparency query failed")
    except ValueError:
        return _with_error(report, "Invalid JSON response")

    if not isinstance(entries, list):
        return _with_error(report, "Unexpected response format")

    seen: set[str] = set()
    certificates: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        row = _certificate_row(entry)
        key = str(row["serial_number"]) or str(row["common_name"])
        if key in seen:
            continue
        seen.add(key)
        certificates.append(row)
        if len(certificates) >= max(1, limit):
            break

    report["certificates"] = certificates
    report["status"] = "ok" if certificates else "empty"
    if not certificates:
        report["error"] = "No certificates found"
    return report


def ct_log_rows(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten a CT log report into table rows.

    Args:
        report: Value returned by :func:`ct_log_certificates`.

    Returns:
        One row per certificate, or a single status row.
    """
    certificates: list[dict[str, Any]] = report.get("certificates", [])
    if not certificates:
        return [
            {
                "domain": report.get("domain", ""),
                "common_name": "—",
                "issuer": report.get("error") or "no certificates",
                "not_before": "—",
                "not_after": "—",
                "serial_number": "—",
            },
        ]
    return [
        {
            "domain": report.get("domain", ""),
            "common_name": item["common_name"],
            "issuer": item["issuer"],
            "not_before": item["not_before"],
            "not_after": item["not_after"],
            "serial_number": item["serial_number"],
        }
        for item in certificates
    ]
