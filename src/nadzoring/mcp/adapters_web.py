"""In-process domain adapters for HTTP, security, blocking, history and availability tools."""

from __future__ import annotations

from functools import partial
from typing import Any, cast

from nadzoring.blocking.constants import DEFAULT_CONTROL_RESOLVERS
from nadzoring.blocking.diagnose import diagnose, report_to_rows
from nadzoring.config import default_history_path
from nadzoring.history import filter_history, history_summary, history_trend, load_history
from nadzoring.mcp.inputs_web import (
    BlockCheckInput,
    BlockStatusInput,
    HistoryShowInput,
    HistorySummaryInput,
    HistoryTrendInput,
    HttpHeadersInput,
    HttpMethodsInput,
    HttpStatusInput,
    HttpTlsInput,
    IsitupIsDownInput,
    SecurityCheckEmailInput,
    SecurityCheckHeadersInput,
    SecurityCheckSslInput,
    SecuritySubdomainsInput,
)
from nadzoring.mcp.runtime import ToolRuntime, timeout_from_input
from nadzoring.network_base.availability import availability_history, check_availability
from nadzoring.network_base.http_tools import http_headers, http_methods, http_status
from nadzoring.security.check_website_ssl_cert import (
    check_ssl_certificate_safe,
    check_ssl_expiry_with_fallback,
    compact_ssl_result,
)
from nadzoring.security.crypto import CryptoPolicy, audit_tls
from nadzoring.security.email_security import check_email_security
from nadzoring.security.http_headers import check_http_security_headers
from nadzoring.security.subdomain_scan import scan_subdomains
from nadzoring.utils.parallel import parallel_map, run_parallel
from nadzoring.utils.timeout import TimeoutConfig

_BLOCKED_LAYERS: frozenset[str] = frozenset(("blocked", "suspicious", "listed"))


def _http_status_one(url: str, timeout: TimeoutConfig, args: HttpStatusInput) -> dict[str, Any]:
    """Fetch status metrics for one URL."""
    return http_status(
        url,
        method=args.method,
        follow_redirects=not args.no_redirects,
        verify_ssl=not args.no_verify,
        timeout_config=timeout,
    )


def http_status_tool(args: HttpStatusInput, runtime: ToolRuntime) -> list[dict[str, Any]]:
    """Fetch status metrics for each URL."""
    timeout = timeout_from_input(args, runtime.config)
    return run_parallel(partial(_http_status_one, args=args), args.urls, timeout)


def _http_headers_one(url: str, timeout: TimeoutConfig, args: HttpHeadersInput) -> dict[str, Any]:
    """List headers or analyse security headers for one URL."""
    if args.security:
        return check_http_security_headers(url, timeout_config=timeout, verify_ssl=not args.no_verify)
    return http_headers(url, verify_ssl=not args.no_verify, timeout_config=timeout)


def http_headers_tool(args: HttpHeadersInput, runtime: ToolRuntime) -> list[dict[str, Any]]:
    """List headers or analyse security headers for each URL."""
    timeout = timeout_from_input(args, runtime.config)
    return run_parallel(partial(_http_headers_one, args=args), args.urls, timeout)


def _http_methods_one(url: str, timeout: TimeoutConfig, args: HttpMethodsInput) -> dict[str, Any]:
    """Probe HTTP methods for one URL."""
    return http_methods(url, verify_ssl=not args.no_verify, timeout_config=timeout)


def http_methods_tool(args: HttpMethodsInput, runtime: ToolRuntime) -> list[dict[str, Any]]:
    """Probe HTTP methods for each URL."""
    timeout = timeout_from_input(args, runtime.config)
    return run_parallel(partial(_http_methods_one, args=args), args.urls, timeout)


def http_tls_tool(args: HttpTlsInput, runtime: ToolRuntime) -> dict[str, Any]:
    """Audit TLS policy for one endpoint."""
    policy = CryptoPolicy.from_config(runtime.config)
    return audit_tls(
        args.host,
        args.port,
        timeout_config=timeout_from_input(args, runtime.config),
        policy=policy,
    )


def _ssl_result(domain: str, timeout: TimeoutConfig, args: SecurityCheckSslInput) -> dict[str, Any]:
    """Check one domain certificate and apply compact/full selection."""
    if args.no_verify:
        result = check_ssl_expiry_with_fallback(domain, args.days_before, timeout_config=timeout)
    else:
        result = check_ssl_certificate_safe(domain, args.days_before, verify=True, timeout_config=timeout)
    return result if args.full else compact_ssl_result(result)


def security_check_ssl(args: SecurityCheckSslInput, runtime: ToolRuntime) -> list[dict[str, Any]]:
    """Inspect certificate posture for each domain."""
    timeout = timeout_from_input(args, runtime.config)
    return run_parallel(partial(_ssl_result, args=args), args.domains, timeout)


def _security_headers_one(url: str, timeout: TimeoutConfig, args: SecurityCheckHeadersInput) -> dict[str, Any]:
    """Audit HTTP security headers for one URL."""
    return check_http_security_headers(url, timeout_config=timeout, verify_ssl=not args.no_verify)


def security_check_headers(args: SecurityCheckHeadersInput, runtime: ToolRuntime) -> list[dict[str, Any]]:
    """Audit HTTP security headers for each URL."""
    timeout = timeout_from_input(args, runtime.config)
    return run_parallel(partial(_security_headers_one, args=args), args.urls, timeout)


def security_check_email(args: SecurityCheckEmailInput, _runtime: ToolRuntime) -> list[dict[str, Any]]:
    """Validate email security records for each domain."""
    return parallel_map(check_email_security, args.domains)


def security_subdomains(args: SecuritySubdomainsInput, runtime: ToolRuntime) -> list[dict[str, Any]]:
    """Discover subdomains via CT logs and optional DNS brute-force."""
    wordlist = "" if args.no_bruteforce else args.wordlist
    return scan_subdomains(
        args.domain,
        wordlist_path=wordlist,
        max_threads=args.threads,
        timeout_config=timeout_from_input(args, runtime.config),
    )


def _control_resolvers(value: list[str] | None) -> tuple[str, ...]:
    """Return explicit control resolvers or library defaults."""
    return tuple(value) if value else DEFAULT_CONTROL_RESOLVERS


def _block_check_target(target: str, timeout: TimeoutConfig, args: BlockCheckInput) -> Any:
    """Run one blocking diagnosis with the block_check options."""
    return diagnose(
        target,
        port=args.port,
        timeout_config=timeout,
        check_http_layer=not args.no_http,
        check_quic_layer=not args.no_quic,
        check_registry_layer=args.check_registry_layer,
        use_doh=not args.no_doh,
        control_resolvers=_control_resolvers(args.control_resolvers),
        control_sni=args.sni_control,
    )


def block_check(args: BlockCheckInput, runtime: ToolRuntime) -> list[Any]:
    """Run layered blocking diagnostics for each target concurrently."""
    timeout = timeout_from_input(args, runtime.config)
    reports = run_parallel(partial(_block_check_target, args=args), args.targets, timeout)
    if args.summary_only:
        return [report_to_rows(report, include_layers=False)[0] for report in reports]
    return reports


def _blocked_layer(layers: list[dict[str, Any]]) -> str:
    """Return the first layer whose status indicates blocking or suspicion."""
    for layer in layers:
        if layer.get("status") in _BLOCKED_LAYERS:
            return str(layer.get("layer", "none"))
    return "none"


def _block_status_target(target: str, timeout: TimeoutConfig, args: BlockStatusInput) -> Any:
    """Run one blocking diagnosis with the block_status options."""
    return diagnose(
        target,
        port=args.port,
        timeout_config=timeout,
        check_registry_layer=args.check_registry_layer,
        control_resolvers=_control_resolvers(args.control_resolvers),
    )


def block_status(args: BlockStatusInput, runtime: ToolRuntime) -> list[dict[str, Any]]:
    """Return a one-line blocking verdict for each target concurrently."""
    timeout = timeout_from_input(args, runtime.config)
    reports = run_parallel(partial(_block_status_target, args=args), args.targets, timeout)
    rows: list[dict[str, Any]] = []
    for report in reports:
        raw = cast(dict[str, Any], report)
        summary = report_to_rows(report, include_layers=False)[0]
        rows.append({
            "target": raw["target"],
            "verdict": raw["verdict"],
            "status": summary["status"],
            "blocked_layer": _blocked_layer(cast(list[dict[str, Any]], raw["layers"])),
            "reason": raw["reason"],
            "confidence": raw["confidence"],
            "detail": raw["detail"],
        })
    return rows


def _history_records(
    file: str | None,
    hours: float | None,
    kind: str | None,
    target: str | None,
) -> list[dict[str, Any]]:
    """Load and filter stored observations."""
    return filter_history(load_history(file), hours=hours, kind=kind, target=target)


def history_show(args: HistoryShowInput, _runtime: ToolRuntime) -> list[dict[str, Any]]:
    """Return the most recent filtered observations."""
    records = _history_records(args.file, args.hours, args.kind, args.target)
    return records[-max(1, args.limit) :]


def history_summary_tool(args: HistorySummaryInput, _runtime: ToolRuntime) -> list[dict[str, Any]]:
    """Aggregate stored observations per target."""
    return history_summary(_history_records(args.file, args.hours, args.kind, args.target))


def history_trend_tool(args: HistoryTrendInput, _runtime: ToolRuntime) -> list[dict[str, Any]]:
    """Compare first and last metric values per target."""
    metric = "latency_ms" if args.metric == "latency" else "success"
    return history_trend(_history_records(args.file, args.hours, args.kind, args.target), metric=metric)


def _availability_row(
    target: str,
    timeout: TimeoutConfig,
    args: IsitupIsDownInput,
    records: list[dict[str, Any]],
) -> dict[str, Any]:
    """Check one target and join its stored availability history."""
    report = check_availability(target, timeout_config=timeout)
    history_info = availability_history(report["target"], records, hours=args.hours)
    has_samples = bool(history_info["samples"])
    return {
        "target": report["target"],
        "status": report["status"],
        "status_code": report["status_code"],
        "latency_ms": report["latency_ms"],
        "resolved_ip": report["resolved_ip"],
        "scheme": report["scheme"],
        "uptime_pct": history_info["uptime_pct"] if has_samples else None,
        "observations": history_info["samples"],
        "error": report["error"],
    }


def isitup_is_down(args: IsitupIsDownInput, runtime: ToolRuntime) -> list[dict[str, Any]]:
    """Check availability and compute uptime from existing history (read-only)."""
    timeout = timeout_from_input(args, runtime.config)
    destination = (
        None if args.no_history else (args.history_file or runtime.config.history_file or default_history_path())
    )
    records = load_history(destination) if destination else []
    checker = partial(_availability_row, args=args, records=records)
    return run_parallel(checker, args.targets, timeout)
