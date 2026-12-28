"""DNS health check functionality for comprehensive domain DNS evaluation."""

from collections import UserDict
from typing import Any

from nadzoring.dns_lookup.types import DNSResult, RecordType
from nadzoring.dns_lookup.utils import resolve_with_timer
from nadzoring.dns_lookup.validation import (
    calculate_record_score,
    determine_status,
    validate_mx_records,
    validate_txt_records,
)
from nadzoring.utils.timeout import TimeoutConfig

_HEALTH_RECORD_TYPES: tuple[RecordType, ...] = ("A", "AAAA", "MX", "NS", "TXT", "CNAME")
_DEFAULT_CHECK_TYPES: tuple[RecordType, ...] = ("A", "AAAA", "MX", "NS", "TXT", "CNAME")


class HealthCheckResult(UserDict[str, Any]):
    """
    Comprehensive DNS health check result.

    A dict subclass carrying overall health score, status, and a per-record-type
    score breakdown.

    Attributes:
        domain: Domain name that was checked.
        score: Overall health score (0-100).
        status: Health status — ``"healthy"``, ``"degraded"``, or ``"unhealthy"``.
        issues: Critical issues found during validation.
        warnings: Non-critical warnings found during validation.
        record_scores: Map of record type to its individual score.

    """

    domain: str
    score: int
    status: str
    issues: list[str]
    warnings: list[str]
    record_scores: dict[str, int]


class DetailedCheckResult(UserDict[str, Any]):
    """
    Detailed DNS check result with per-record-type information.

    A dict subclass providing granular information about each queried record
    type including resolved records, response times, errors, and optional
    validation results.

    Attributes:
        domain: Domain name that was checked.
        records: Map of record type to list of resolved record strings.
        errors: Map of record type to error message when resolution failed.
        response_times: Map of record type to response time in milliseconds.
        validations: Validation results for MX and TXT records when requested.

    """

    domain: str
    records: dict[str, list[str]]
    errors: dict[str, str]
    response_times: dict[str, float | None]
    validations: dict[str, dict[str, bool | list[str]]]


def health_check_dns(
    domain: str,
    nameserver: str | None = None,
    timeout_config: TimeoutConfig | None = None,
) -> HealthCheckResult:
    """
    Perform a comprehensive DNS health check with scoring.

    Evaluates ``A``, ``AAAA``, ``MX``, ``NS``, ``TXT``, and ``CNAME`` records,
    computes per-type scores, and derives an overall health score and status.

    ``CNAME`` at the apex (non-subdomain) is stored as 100 but excluded from
    the score average, since the record type is only meaningful for subdomains.

    Args:
        domain: Domain name to check (e.g. ``"example.com"``).
        nameserver: Optional nameserver IP. ``None`` uses the system default.
        timeout_config: Unified timeout configuration. If None, uses default.

    Returns:
        :class:`HealthCheckResult` dict with ``domain``, ``score``, ``status``,
        ``issues``, ``warnings``, and ``record_scores`` keys.

    Examples:
        >>> result = health_check_dns("example.com")
        >>> print(result["score"], result["status"])
        >>> for rtype, score in result["record_scores"].items():
        ...     print(f"  {rtype}: {score}")

    """
    if timeout_config is None:
        timeout_config = TimeoutConfig()

    result_dict: dict[str, Any] = {
        "domain": domain,
        "score": 0,
        "status": "healthy",
        "issues": [],
        "warnings": [],
        "record_scores": {},
    }

    is_subdomain: bool = len(domain.split(".")) > 2
    total_score = 0
    record_count = 0

    for rtype in _HEALTH_RECORD_TYPES:
        if rtype == "CNAME" and not is_subdomain:
            result_dict["record_scores"][rtype] = 100
            continue

        record_result: DNSResult = resolve_with_timer(
            domain,
            rtype,
            nameserver,
            timeout_config=timeout_config,
        )
        record_score: int = max(0, calculate_record_score(rtype, dict(record_result), result_dict))

        result_dict["record_scores"][rtype] = record_score
        total_score += record_score
        record_count += 1

    result_dict["score"] = total_score // record_count if record_count > 0 else 0
    result_dict["status"] = determine_status(result_dict["score"])

    return HealthCheckResult(result_dict)


def _store_validation(
    results_dict: dict[str, Any],
    record_type: RecordType,
    records: list[str],
    *,
    validate_mx: bool,
    validate_txt: bool,
) -> None:
    """Store optional MX or TXT validation results."""
    if validate_mx and record_type == "MX":
        results_dict["validations"]["mx"] = validate_mx_records(records)
    elif validate_txt and record_type == "TXT":
        results_dict["validations"]["txt"] = validate_txt_records(records)


def _store_record_result(
    results_dict: dict[str, Any],
    record_type: RecordType,
    record_result: DNSResult,
    *,
    validate_mx: bool,
    validate_txt: bool,
) -> None:
    """Store one record resolution outcome in the detailed check result."""
    records = record_result.get("records")
    if records:
        results_dict["records"][record_type] = records
        results_dict["response_times"][record_type] = record_result["response_time"]
        _store_validation(
            results_dict,
            record_type,
            records,
            validate_mx=validate_mx,
            validate_txt=validate_txt,
        )
    error = record_result.get("error")
    if error:
        results_dict["errors"][record_type] = error


def check_dns(
    domain: str,
    nameserver: str | None = None,
    record_types: list[RecordType] | None = None,
    *,
    validate_mx: bool = False,
    validate_txt: bool = False,
    timeout_config: TimeoutConfig | None = None,
) -> DetailedCheckResult:
    """
    Perform a comprehensive DNS check with detailed per-record information.

    Queries the specified record types and optionally validates MX priorities
    and SPF/DKIM TXT records.

    Args:
        domain: Domain name to check (e.g. ``"example.com"``).
        nameserver: Optional nameserver IP. ``None`` uses the system default.
        record_types: Record types to query. Defaults to
            ``["A", "AAAA", "MX", "NS", "TXT", "CNAME"]``.
        validate_mx: Validate MX record priorities when ``True``.
        validate_txt: Validate SPF and DKIM in TXT records when ``True``.
        timeout_config: Unified timeout configuration. If None, uses default.

    Returns:
        :class:`DetailedCheckResult` dict with ``domain``, ``records``,
        ``errors``, ``response_times``, and ``validations`` keys.

    Examples:
        >>> result = check_dns(
        ...     "example.com",
        ...     record_types=["MX", "TXT"],
        ...     validate_mx=True,
        ...     validate_txt=True,
        ... )
        >>> result["validations"].get("mx", {}).get("valid")
        True

    """
    if timeout_config is None:
        timeout_config = TimeoutConfig()

    if record_types is None:
        record_types = list(_DEFAULT_CHECK_TYPES)

    results_dict: dict[str, Any] = {
        "domain": domain,
        "records": {},
        "errors": {},
        "response_times": {},
        "validations": {},
    }

    for record_type in record_types:
        record_result: DNSResult = resolve_with_timer(
            domain,
            record_type,
            nameserver,
            timeout_config=timeout_config,
        )
        _store_record_result(
            results_dict,
            record_type,
            record_result,
            validate_mx=validate_mx,
            validate_txt=validate_txt,
        )

    return DetailedCheckResult(results_dict)
