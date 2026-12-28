"""DNS-over-HTTPS queries against a configurable JSON endpoint.

The endpoint must support the Google/Cloudflare JSON API
(``?name=...&type=...`` with ``Accept: application/dns-json``).  Results use
the same error vocabulary as the plain DNS resolver.
"""

from __future__ import annotations

from time import perf_counter
from typing import Any

import requests

from nadzoring.logger import get_logger
from nadzoring.utils.timeout import (
    OperationTimeoutError,
    TimeoutConfig,
    timeout_context,
)

logger = get_logger(__name__)

DEFAULT_DOH_ENDPOINTS: tuple[str, ...] = (
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
)


def query_doh(
    domain: str,
    record_type: str = "A",
    *,
    server: str | None = None,
    timeout_config: TimeoutConfig | None = None,
) -> dict[str, Any]:
    """Resolve a name through a DNS-over-HTTPS JSON endpoint.

    Args:
        domain: Name to resolve.
        record_type: DNS record type supported by the endpoint (``A``,
            ``AAAA``, ``MX``, ``TXT``, ...).
        server: Endpoint URL.  Defaults to Cloudflare.
        timeout_config: Unified timeout configuration.

    Returns:
        Report with ``domain``, ``record_type``, ``server``, ``records``,
        ``status`` (``ok``, ``nxdomain``, ``no_records`` or ``error``),
        ``response_time`` and ``error``.
    """
    config = timeout_config or TimeoutConfig()
    endpoint = server or DEFAULT_DOH_ENDPOINTS[0]
    normalized = domain.strip().rstrip(".")
    result: dict[str, Any] = {
        "domain": normalized,
        "record_type": record_type.upper(),
        "server": endpoint,
        "records": [],
        "status": "error",
        "response_time": None,
        "error": None,
    }
    if not normalized:
        return _with_error(result, "Domain name is empty")

    start = perf_counter()
    try:
        with timeout_context(config):
            response = requests.get(
                endpoint,
                params={"name": normalized, "type": record_type.upper()},
                headers={"accept": "application/dns-json"},
                timeout=(config.connect, config.read),
            )
        result["response_time"] = round((perf_counter() - start) * 1000, 2)
        response.raise_for_status()
        payload = response.json()
    except OperationTimeoutError:
        return _with_error(result, "Operation exceeded lifetime timeout")
    except requests.RequestException as exc:
        logger.debug("DoH request failed for %s: %s", normalized, exc)
        return _with_error(result, "Request failed")
    except ValueError:
        return _with_error(result, "Invalid JSON response")

    if not isinstance(payload, dict):
        return _with_error(result, "Unexpected response format")
    return _apply_doh_payload(result, payload)


def _with_error(result: dict[str, Any], message: str) -> dict[str, Any]:
    """Record an error message on a DoH result and return it."""
    result["error"] = message
    return result


def _apply_doh_payload(result: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    """Map a DNS JSON payload onto the result dictionary."""
    status = payload.get("Status")
    if status == 3:
        result["status"] = "nxdomain"
        return _with_error(result, "Domain does not exist")
    if status not in {0, None}:
        return _with_error(result, f"DNS status {status}")

    records: list[str] = [
        data.rstrip(".")
        for answer in payload.get("Answer") or []
        if isinstance(answer, dict) and isinstance((data := answer.get("data")), str)
    ]
    if records:
        result["records"] = list(dict.fromkeys(records))
        result["status"] = "ok"
    else:
        result["status"] = "no_records"
        return _with_error(result, "No records of requested type")
    return result


def doh_rows(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten a DoH report into table rows.

    Args:
        report: Value returned by :func:`query_doh`.

    Returns:
        One row per record, or a single status row when no records exist.
    """
    if report.get("records"):
        return [
            {
                "domain": report.get("domain", ""),
                "type": report.get("record_type", ""),
                "server": report.get("server", ""),
                "status": report.get("status", ""),
                "value": record,
            }
            for record in report["records"]
        ]
    return [
        {
            "domain": report.get("domain", ""),
            "type": report.get("record_type", ""),
            "server": report.get("server", ""),
            "status": report.get("status", "error"),
            "value": report.get("error") or "—",
        },
    ]
