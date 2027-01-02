"""Registry-listing check against a public Rublacklist mirror.

The official Russian registry is not exposed as a public API.  This module
queries the community-maintained ``reestr.rublacklist.net`` mirror and marks
the result as non-official.  A registry entry describes a legal restriction;
it does not prove that the current ISP currently enforces it.
"""

from logging import Logger
from time import perf_counter
from typing import Any
from urllib.parse import urlparse

import requests

from nadzoring.blocking.budget import bounded_timeout, deadline_for
from nadzoring.blocking.constants import HTTP_USER_AGENT
from nadzoring.blocking.models import LayerReport, RegistryCheckReport
from nadzoring.logger import get_logger
from nadzoring.utils.timeout import (
    OperationTimeoutError,
    TimeoutConfig,
    timeout_context,
)

logger: Logger = get_logger(__name__)

REGISTRY_URL: str = "https://reestr.rublacklist.net/api/v3/domains/"
DPI_REGISTRY_URL: str = "https://reestr.rublacklist.net/api/v3/dpi/"
SOURCE_NAME: str = "reestr.rublacklist.net (community mirror)"


def _normalize_entry(value: Any) -> str | None:
    """Normalize a registry entry into a bare lowercase domain.

    Args:
        value: Raw registry value.

    Returns:
        Normalized domain, optionally prefixed with ``*.``; ``None`` for
        unusable values.
    """
    if not isinstance(value, str):
        return None
    entry = value.strip().lower().rstrip(".")
    if not entry:
        return None
    wildcard = entry.startswith("*.")
    if wildcard:
        entry = entry[2:]
    if "://" in entry:
        entry = urlparse(entry).hostname or ""
    entry = entry.split("/", maxsplit=1)[0].split("?", maxsplit=1)[0]
    if ":" in entry and entry.count(":") == 1:
        entry = entry.split(":", maxsplit=1)[0]
    entry = entry.strip(".")
    if not entry:
        return None
    return f"*.{entry}" if wildcard else entry


def _normalize_domain(domain: str) -> str:
    """Normalize a user-supplied domain for registry matching."""
    value = domain.strip().lower().rstrip(".")
    if "://" in value:
        value = urlparse(value).hostname or ""
    value = value.split("/", maxsplit=1)[0].split("?", maxsplit=1)[0]
    return value.strip(".")


def _index_entries(entries: list[str]) -> tuple[set[str], set[str]]:
    """Split registry entries into exact names and wildcard bases."""
    exact: set[str] = set()
    wildcards: set[str] = set()
    for entry in entries:
        if entry.startswith("*."):
            wildcards.add(entry[2:])
        else:
            exact.add(entry)
    return exact, wildcards


def _match_domain(domain: str, entries: list[str]) -> list[str]:
    """Return registry entries that cover *domain*.

    A listed parent domain covers its subdomains, matching how DNS-based
    registry filtering works in practice.

    Args:
        domain: Normalized domain.
        entries: Normalized registry entries.

    Returns:
        Matching entries, limited to ten unique values.
    """
    exact, wildcards = _index_entries(entries)
    labels = domain.split(".")
    matched: list[str] = []
    for index, _label in enumerate(labels):
        candidate = ".".join(labels[index:])
        if candidate in exact:
            matched.append(candidate)
        if candidate in wildcards:
            matched.append(f"*.{candidate}")
    return list(dict.fromkeys(matched))[:10]


def _fetch_list(url: str, timeout_config: TimeoutConfig) -> list[Any] | None:
    """Fetch a JSON array, returning ``None`` on expected failures."""
    try:
        response = requests.get(
            url,
            timeout=(timeout_config.connect, timeout_config.read),
            headers={"Accept": "application/json", "User-Agent": HTTP_USER_AGENT},
        )
        response.raise_for_status()
        payload = response.json()
    except requests.RequestException as exc:
        logger.debug("Registry lookup failed for %s: %s", url, exc)
        return None
    except ValueError:
        return None
    return payload if isinstance(payload, list) else None


def _extract_domains(payload: list[Any]) -> list[str]:
    """Extract normalized domain entries from a registry payload."""
    entries: list[str] = []
    for item in payload:
        values: list[Any]
        if isinstance(item, str):
            values = [item]
        elif isinstance(item, dict):
            raw = item.get("domains")
            values = raw if isinstance(raw, list) else []
        else:
            continue
        for value in values:
            entry = _normalize_entry(value)
            if entry is not None:
                entries.append(entry)
    return entries


def _layer(status: str, reason: str, detail: str, confidence: str, duration_ms: float | None = None) -> LayerReport:
    """Build a registry layer report."""
    return {
        "layer": "registry",
        "status": status,  # type: ignore[typeddict-item]
        "reason": reason,
        "detail": detail,
        "error": detail if status in {"blocked", "suspicious", "error", "inconclusive"} else None,
        "confidence": confidence,  # type: ignore[typeddict-item]
        "duration_ms": duration_ms,
    }


def _elapsed_ms(start: float) -> float:
    """Return elapsed milliseconds rounded to two decimals."""
    return round((perf_counter() - start) * 1000, 2)


def _make_report(
    normalized: str,
    layer: LayerReport,
    *,
    listed: bool | None,
    dpi_listed: bool | None,
    matched: list[str],
    checked: int,
    error: str | None,
) -> RegistryCheckReport:
    """Assemble a registry check report."""
    return {
        "layer": layer,
        "domain": normalized,
        "listed": listed,
        "dpi_listed": dpi_listed,
        "matched": matched,
        "source": SOURCE_NAME,
        "official": False,
        "checked_domains": checked,
        "error": error,
    }


def _invalid_report(normalized: str) -> RegistryCheckReport:
    """Build the report returned for an empty domain."""
    return _make_report(
        normalized,
        _layer("error", "registry_invalid", "Domain name is empty.", "high"),
        listed=None,
        dpi_listed=None,
        matched=[],
        checked=0,
        error="Domain name is empty",
    )


def _timeout_report(normalized: str, duration: float) -> RegistryCheckReport:
    """Build the report returned when the lifetime timeout expires."""
    return _make_report(
        normalized,
        _layer(
            "error",
            "registry_timeout",
            "Registry lookup exceeded its lifetime timeout.",
            "high",
            duration,
        ),
        listed=None,
        dpi_listed=None,
        matched=[],
        checked=0,
        error="Registry lookup exceeded its lifetime timeout",
    )


def _unavailable_report(normalized: str, duration: float) -> RegistryCheckReport:
    """Build the report returned when neither registry list is available."""
    detail = "Neither the registry list nor the DPI list could be downloaded."
    return _make_report(
        normalized,
        _layer("error", "registry_unavailable", detail, "low", duration),
        listed=None,
        dpi_listed=None,
        matched=[],
        checked=0,
        error=detail,
    )


def _result_report(
    normalized: str,
    *,
    payload: list[Any] | None,
    dpi_payload: list[Any] | None,
    entries: list[str],
    dpi_entries: list[str],
    start: float,
) -> RegistryCheckReport:
    """Build a registry report from downloaded payloads."""
    matched = _match_domain(normalized, entries)
    dpi_matched = _match_domain(normalized, dpi_entries)
    matched = list(dict.fromkeys([*matched, *dpi_matched]))
    checked = len(entries) + len(dpi_entries)
    duration = _elapsed_ms(start)
    if payload is None and dpi_payload is None:
        return _unavailable_report(normalized, duration)
    listed = bool(matched)
    dpi_listed = None if dpi_payload is None else bool(dpi_matched)
    if listed:
        joined = ", ".join(matched)
        detail = (
            f"Listed in the community registry mirror: {joined}. "
            "This is a legal-restriction entry, not proof that the current ISP enforces it."
        )
        layer = _layer("listed", "registry_listed", detail, "medium", duration)
    elif payload is None:
        detail = "The main registry list was unavailable; only the DPI list could be checked."
        layer = _layer("inconclusive", "registry_partial", detail, "low", duration)
    else:
        if dpi_payload is None:
            detail = f"Not found among {len(entries)} registry domains."
        else:
            detail = f"Not found among {len(entries)} registry domains and {len(dpi_entries)} DPI entries."
        layer = _layer("ok", "registry_not_listed", detail, "medium", duration)
    return _make_report(
        normalized,
        layer,
        listed=listed,
        dpi_listed=dpi_listed,
        matched=matched,
        checked=checked,
        error=None,
    )


def check_registry(
    domain: str,
    *,
    timeout_config: TimeoutConfig | None = None,
    include_dpi: bool = True,
    registry_url: str = REGISTRY_URL,
    dpi_url: str = DPI_REGISTRY_URL,
) -> RegistryCheckReport:
    """Check whether *domain* is present in a public registry mirror.

    Args:
        domain: Domain name or URL.
        timeout_config: Unified timeout configuration.
        include_dpi: Also query the separate DPI-blocked list.
        registry_url: Override the main registry endpoint.
        dpi_url: Override the DPI registry endpoint.

    Returns:
        Structured registry report.  The result is explicitly marked as
        non-official, and an entry does not imply local enforcement.
    """
    config = timeout_config or TimeoutConfig()
    start = perf_counter()
    normalized = _normalize_domain(domain)
    if not normalized:
        return _invalid_report(normalized)

    deadline = deadline_for(config)
    try:
        with timeout_context(config):
            payload = _fetch_list(registry_url, bounded_timeout(config, deadline))
            dpi_payload = _fetch_list(dpi_url, bounded_timeout(config, deadline)) if include_dpi else None
    except OperationTimeoutError:
        return _timeout_report(normalized, _elapsed_ms(start))

    entries = [] if payload is None else _extract_domains(payload)
    dpi_entries = [] if dpi_payload is None else _extract_domains(dpi_payload)
    return _result_report(
        normalized,
        payload=payload,
        dpi_payload=dpi_payload,
        entries=entries,
        dpi_entries=dpi_entries,
        start=start,
    )
