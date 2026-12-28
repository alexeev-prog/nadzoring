"""CLI commands for RKN blocking diagnostics."""

from __future__ import annotations

from logging import Logger
from typing import Any, Never, cast

import click
from tqdm import tqdm

from nadzoring.blocking.constants import DEFAULT_CONTROL_RESOLVERS, DEFAULT_PROTOCOL_PORTS
from nadzoring.blocking.diagnose import diagnose, report_to_rows
from nadzoring.blocking.dns import check_dns
from nadzoring.blocking.http import check_http
from nadzoring.blocking.methods import METHODS, list_methods
from nadzoring.blocking.models import (
    DnsCheckReport,
    HttpCheckReport,
    QuicCheckReport,
    RegistryCheckReport,
    TcpCheckReport,
    TlsCheckReport,
)
from nadzoring.blocking.provider import detect_provider
from nadzoring.blocking.quic import check_quic
from nadzoring.blocking.registry import check_registry
from nadzoring.blocking.tcp import check_tcp, resolve_addresses
from nadzoring.blocking.tls import check_tls
from nadzoring.logger import get_logger
from nadzoring.network_base.service_on_port import get_service_on_port
from nadzoring.utils.decorators import common_cli_options
from nadzoring.utils.timeout import TimeoutConfig

logger: Logger = get_logger(__name__)

_LAYER_KEY: str = "layer"
_STATUS_KEY: str = "status"
_MAX_PORT: int = 65535
_HTTPS_PORT: int = 443

type _ReportMap = dict[str, Any]

_METHOD_LAYERS: tuple[str, ...] = tuple(sorted({method["layer"] for method in METHODS}))


def _row(
    target: str,
    layer: str,
    status: str,
    reason: str,
    detail: str,
    confidence: str,
    duration_ms: float | None,
) -> dict[str, Any]:
    """Build a stable CLI row."""
    return {
        "target": target,
        _LAYER_KEY: layer,
        _STATUS_KEY: status,
        "reason": reason,
        "detail": detail,
        "confidence": confidence,
        "duration_ms": duration_ms,
    }


def _progress(total: int, description: str, unit: str, *, quiet: bool) -> tqdm[Never] | None:
    """Create a progress bar unless quiet mode is active."""
    if quiet:
        return None
    return tqdm(total=total, desc=description, unit=unit)


def _parse_ports(raw: str) -> tuple[int, ...]:
    """Parse a comma-separated port list.

    Args:
        raw: Port list such as ``80,443,8443``.

    Returns:
        Unique ports in input order.

    Raises:
        click.BadParameter: If the list contains no valid port.
    """
    ports: list[int] = []
    for chunk in raw.split(","):
        value = chunk.strip()
        if not value:
            continue
        try:
            port = int(value)
        except ValueError as exc:
            raise click.BadParameter(f"Invalid port: {value}") from exc
        if not 1 <= port <= _MAX_PORT:
            raise click.BadParameter(f"Port out of range: {port}")
        ports.append(port)
    if not ports:
        raise click.BadParameter("At least one port is required")
    return tuple(dict.fromkeys(ports))


def _dns_detail(report: DnsCheckReport) -> str:
    """Render DNS evidence for a CLI row."""
    system = ", ".join(report["system"]["records"]) or report["system"]["status"]
    control = ", ".join(report["control"]["records"]) or report["control"]["status"]
    doh = ", ".join(report["doh"]["records"]) or report["doh"]["status"]
    sinkholes = ", ".join(report["sinkhole_ips"]) or "none"
    detail = cast(_ReportMap, report)[_LAYER_KEY]["detail"]
    return f"{detail} System: {system}; UDP control: {control}; DoH: {doh}; sinkhole: {sinkholes}."


def _tcp_detail(report: TcpCheckReport) -> str:
    """Render TCP evidence for a CLI row."""
    attempts_list: list[str] = []
    for attempt in report["attempts"]:
        error = attempt["error"]
        error_suffix = f" ({error})" if error else ""
        attempts_list.append(f"{attempt['address']}:{attempt['port']} {attempt['status']}{error_suffix}")
    attempts = "; ".join(attempts_list)
    attempts_text = attempts or "none"
    detail = cast(_ReportMap, report)[_LAYER_KEY]["detail"]
    return f"{detail} Attempts: {attempts_text}."


def _tls_detail(report: TlsCheckReport) -> str:
    """Render TLS evidence for a CLI row."""
    real_list: list[str] = []
    for attempt in report["with_sni"]:
        error = attempt["error"]
        error_suffix = f" ({error})" if error else ""
        real_list.append(f"{attempt['address']} {attempt['status']}{error_suffix}")
    control_list: list[str] = []
    for attempt in report["without_sni"]:
        error = attempt["error"]
        error_suffix = f" ({error})" if error else ""
        control_list.append(f"{attempt['address']} {attempt['status']}{error_suffix}")
    real = "; ".join(real_list)
    control = "; ".join(control_list)
    real_text = real or "none"
    control_text = control or "none"
    detail = cast(_ReportMap, report)[_LAYER_KEY]["detail"]
    return f"{detail} Real SNI: {real_text}; control: {control_text}."


def _http_detail(report: HttpCheckReport) -> str:
    """Render HTTP evidence for a CLI row."""
    detail = cast(_ReportMap, report)[_LAYER_KEY]["detail"]
    https = report["https"]
    http = report["http"]
    markers = ", ".join(https["markers"] + http["markers"]) or "none"
    https_code = https["status_code"] or ""
    https_target = https["final_url"] or https["error"] or ""
    http_code = http["status_code"] or ""
    http_target = http["final_url"] or http["error"] or ""
    return (
        f"{detail} HTTPS: {https['status']} {https_code} {https_target}; "
        f"HTTP: {http['status']} {http_code} {http_target}; markers: {markers}."
    )


def _quic_detail(report: QuicCheckReport) -> str:
    """Render QUIC evidence for a CLI row."""
    attempts = "; ".join(
        f"{attempt['address']}:{attempt['port']} {attempt['status']}" for attempt in report["attempts"]
    )
    attempts_text = attempts or "none"
    detail = cast(_ReportMap, report)[_LAYER_KEY]["detail"]
    return f"{detail} Attempts: {attempts_text}."


def _registry_detail(report: RegistryCheckReport) -> str:
    """Render registry evidence for a CLI row."""
    detail = cast(_ReportMap, report)[_LAYER_KEY]["detail"]
    matched = ", ".join(report["matched"]) or "none"
    source = report["source"]
    return f"{detail} Matched: {matched}; source: {source}; official: no."


@click.group(name="block")
def block_group() -> None:
    """RKN blocking diagnostics: DNS, TCP, TLS/SNI, HTTP, QUIC, provider and registry.

    The commands are diagnostic only.  They report what was observed on the
    current network path and never modify resolver, routing or TLS settings.
    """


@block_group.result_callback()
def _finish_status(rows: Any, **_kwargs: Any) -> None:
    """Exit with a machine-readable code for verdict rows."""
    if not isinstance(rows, list) or not rows:
        return
    verdicts = [row.get("verdict") for row in rows if isinstance(row, dict) and "verdict" in row]
    if not verdicts:
        return
    code = max(_verdict_exit_code(str(verdict)) for verdict in verdicts)
    if code:
        raise click.exceptions.Exit(code)


def _verdict_exit_code(verdict: str) -> int:
    """Map a blocking verdict to a process exit code."""
    if verdict == "not_blocked":
        return 0
    if verdict in {"registry_listed", "dns_divergent", "tls_intercepted", "partial_block"}:
        return 1
    if verdict == "inconclusive":
        return 3
    if verdict == "error":
        return 4
    return 2


def _next_step(verdict: str) -> str:
    """Return a short recommendation for a verdict."""
    if verdict == "not_blocked":
        return "No action required"
    if verdict in {"dns_blocked", "dns_sinkholed"}:
        return "Check resolver configuration and the registry listing"
    if verdict in {"ip_blocked", "tls_sni_blocked", "tls_failed"}:
        return "Compare transport layers and contact the provider"
    if verdict in {"http_blockpage", "http_legal_block"}:
        return "Open the block page for the stated reason"
    if verdict == "registry_listed":
        return "Registry mirrors are non-official; verify with the official register"
    return "Re-run the diagnosis with registry and QUIC layers enabled"


@block_group.command(name="check")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("targets", nargs=-1, required=True)
@click.option("--port", "-p", type=click.IntRange(1, _MAX_PORT), default=None, help="Override the target TCP port.")
@click.option("--no-http", is_flag=True, help="Skip the HTTP block-page probe.")
@click.option("--no-quic", is_flag=True, help="Skip the QUIC/UDP-443 probe.")
@click.option("--registry", "check_registry_layer", is_flag=True, help="Also query the public registry mirror.")
@click.option(
    "--control-resolver",
    "control_resolvers",
    multiple=True,
    help="Public UDP resolver used as a control path (repeatable).",
)
@click.option("--no-doh", is_flag=True, help="Disable DNS-over-HTTPS as the primary control path.")
@click.option("--sni-control", default=None, help="Neutral SNI for the TLS control handshake.")
@click.option("--summary-only", is_flag=True, help="Print only the summary row per target.")
def check_command(
    targets: tuple[str, ...],
    port: int | None,
    timeout_config: TimeoutConfig,
    **options: Any,
) -> list[dict[str, Any]]:
    """Run a full layered diagnosis for one or more targets."""
    no_http = bool(options.get("no_http"))
    no_quic = bool(options.get("no_quic"))
    check_registry_layer = bool(options.get("check_registry_layer"))
    control_resolvers = options.get("control_resolvers", ())
    no_doh = bool(options.get("no_doh"))
    sni_control = options.get("sni_control")
    summary_only = bool(options.get("summary_only"))
    quiet = bool(options.get("quiet"))
    rows: list[dict[str, Any]] = []
    progress_bar = _progress(len(targets), "Diagnosing targets", "target", quiet=quiet)
    for target in targets:
        try:
            report = diagnose(
                target,
                port=port,
                timeout_config=timeout_config,
                check_http_layer=not no_http,
                check_quic_layer=not no_quic,
                check_registry_layer=check_registry_layer,
                use_doh=not no_doh,
                control_resolvers=control_resolvers or DEFAULT_CONTROL_RESOLVERS,
                control_sni=sni_control,
            )
            rows.extend(report_to_rows(report, include_layers=not summary_only))
        except Exception as exc:  # pragma: no cover - defensive batch boundary
            logger.exception("Unexpected diagnosis failure for %s", target)
            rows.append(_row(target, "summary", "error", "unexpected_error", str(exc), "low", None))
        if progress_bar:
            progress_bar.set_description(f"Diagnosing {target}")
            progress_bar.update(1)
    if progress_bar:
        progress_bar.close()
    return rows


@block_group.command(name="dns")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("domains", nargs=-1, required=True)
@click.option(
    "--control-resolver",
    "control_resolvers",
    multiple=True,
    help="Public UDP resolver used as a control path (repeatable).",
)
@click.option("--no-doh", is_flag=True, help="Disable DNS-over-HTTPS as the primary control path.")
def dns_command(
    domains: tuple[str, ...],
    timeout_config: TimeoutConfig,
    *,
    control_resolvers: tuple[str, ...],
    no_doh: bool,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Compare system DNS with DNS-over-HTTPS and public resolvers."""
    rows: list[dict[str, Any]] = []
    progress_bar = _progress(len(domains), "Checking DNS", "domain", quiet=quiet)
    for domain in domains:
        dns_report = check_dns(
            domain,
            timeout_config=timeout_config,
            control_resolvers=control_resolvers or DEFAULT_CONTROL_RESOLVERS,
            use_doh=not no_doh,
        )
        dns_layer = cast(_ReportMap, dns_report)[_LAYER_KEY]
        rows.append(
            _row(
                domain,
                "dns",
                dns_layer[_STATUS_KEY],
                dns_layer["reason"],
                _dns_detail(dns_report),
                dns_layer["confidence"],
                dns_layer["duration_ms"],
            )
        )
        if progress_bar:
            progress_bar.set_description(f"Checking {domain}")
            progress_bar.update(1)
    if progress_bar:
        progress_bar.close()
    return rows


@block_group.command(name="tcp")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("targets", nargs=-1, required=True)
@click.option("--port", "-p", type=click.IntRange(1, _MAX_PORT), default=_HTTPS_PORT, show_default=True)
@click.option("--max-addresses", type=int, default=4, show_default=True)
def tcp_command(
    targets: tuple[str, ...],
    port: int,
    max_addresses: int,
    timeout_config: TimeoutConfig,
    *,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Probe TCP reachability per resolved address."""
    rows: list[dict[str, Any]] = []
    progress_bar = _progress(len(targets), "Probing TCP", "target", quiet=quiet)
    for target in targets:
        tcp_report = check_tcp(target, port, timeout_config=timeout_config, max_addresses=max_addresses)
        tcp_layer = cast(_ReportMap, tcp_report)[_LAYER_KEY]
        rows.append(
            _row(
                target,
                "tcp",
                tcp_layer[_STATUS_KEY],
                tcp_layer["reason"],
                _tcp_detail(tcp_report),
                tcp_layer["confidence"],
                tcp_layer["duration_ms"],
            )
        )
        if progress_bar:
            progress_bar.set_description(f"Probing {target}:{port}")
            progress_bar.update(1)
    if progress_bar:
        progress_bar.close()
    return rows


@block_group.command(name="tls")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("targets", nargs=-1, required=True)
@click.option("--port", "-p", type=click.IntRange(1, _MAX_PORT), default=_HTTPS_PORT, show_default=True)
@click.option("--sni-control", default=None, help="Neutral SNI for the control handshake.")
@click.option("--max-addresses", type=int, default=4, show_default=True)
def tls_command(
    targets: tuple[str, ...],
    port: int,
    sni_control: str | None,
    max_addresses: int,
    timeout_config: TimeoutConfig,
    *,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Compare TLS handshakes with the real SNI and a control handshake."""
    rows: list[dict[str, Any]] = []
    progress_bar = _progress(len(targets), "Probing TLS", "target", quiet=quiet)
    for target in targets:
        tls_report = check_tls(
            target,
            port,
            timeout_config=timeout_config,
            control_sni=sni_control,
            max_addresses=max_addresses,
        )
        tls_layer = cast(_ReportMap, tls_report)[_LAYER_KEY]
        rows.append(
            _row(
                target,
                "tls",
                tls_layer[_STATUS_KEY],
                tls_layer["reason"],
                _tls_detail(tls_report),
                tls_layer["confidence"],
                tls_layer["duration_ms"],
            )
        )
        if progress_bar:
            progress_bar.set_description(f"Probing {target}:{port}")
            progress_bar.update(1)
    if progress_bar:
        progress_bar.close()
    return rows


@block_group.command(name="http")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("urls", nargs=-1, required=True)
@click.option("--no-plain-http", is_flag=True, help="Skip the plain HTTP probe on port 80.")
def http_command(
    urls: tuple[str, ...],
    timeout_config: TimeoutConfig,
    *,
    no_plain_http: bool,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Inspect HTTPS and HTTP responses for block pages and HTTP 451."""
    rows: list[dict[str, Any]] = []
    progress_bar = _progress(len(urls), "Checking HTTP", "url", quiet=quiet)
    for url in urls:
        http_report = check_http(url, timeout_config=timeout_config, check_plain_http=not no_plain_http)
        http_layer = cast(_ReportMap, http_report)[_LAYER_KEY]
        rows.append(
            _row(
                url,
                "http",
                http_layer[_STATUS_KEY],
                http_layer["reason"],
                _http_detail(http_report),
                http_layer["confidence"],
                http_layer["duration_ms"],
            )
        )
        if progress_bar:
            progress_bar.set_description(f"Checking {url}")
            progress_bar.update(1)
    if progress_bar:
        progress_bar.close()
    return rows


@block_group.command(name="quic")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("targets", nargs=-1, required=True)
@click.option("--port", "-p", type=click.IntRange(1, _MAX_PORT), default=_HTTPS_PORT, show_default=True)
@click.option("--max-addresses", type=int, default=4, show_default=True)
def quic_command(
    targets: tuple[str, ...],
    port: int,
    max_addresses: int,
    timeout_config: TimeoutConfig,
    *,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Probe QUIC/UDP-443 reachability with a Version Negotiation test."""
    rows: list[dict[str, Any]] = []
    progress_bar = _progress(len(targets), "Probing QUIC", "target", quiet=quiet)
    for target in targets:
        quic_report = check_quic(target, port, timeout_config=timeout_config, max_addresses=max_addresses)
        quic_layer = cast(_ReportMap, quic_report)[_LAYER_KEY]
        rows.append(
            _row(
                target,
                "quic",
                quic_layer[_STATUS_KEY],
                quic_layer["reason"],
                _quic_detail(quic_report),
                quic_layer["confidence"],
                quic_layer["duration_ms"],
            )
        )
        if progress_bar:
            progress_bar.set_description(f"Probing {target}:{port}/udp")
            progress_bar.update(1)
    if progress_bar:
        progress_bar.close()
    return rows


@block_group.command(name="provider")
@common_cli_options(include_quiet=True, include_timeout=True)
def provider_command(timeout_config: TimeoutConfig, *, quiet: bool) -> list[dict[str, Any]]:
    """Show the current public IP, ASN, organization and local gateway."""
    info = detect_provider(timeout_config=timeout_config)
    local_ip = info["local_ip"] or "unknown"
    gateway = info["gateway"] or "unknown"
    local = f"local {local_ip}, gateway {gateway}"
    layer_report = cast(_ReportMap, info)[_LAYER_KEY]
    detail = f"{layer_report['detail']} ({local})."
    return [
        _row(
            info["public_ip"] or "unknown",
            "provider",
            layer_report[_STATUS_KEY],
            layer_report["reason"],
            detail,
            layer_report["confidence"],
            layer_report["duration_ms"],
        )
    ]


@block_group.command(name="registry")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("domains", nargs=-1, required=True)
@click.option("--no-dpi", is_flag=True, help="Skip the separate DPI-blocked list.")
def registry_command(
    domains: tuple[str, ...],
    timeout_config: TimeoutConfig,
    *,
    no_dpi: bool,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Check domains against the community Rublacklist registry mirror."""
    rows: list[dict[str, Any]] = []
    progress_bar = _progress(len(domains), "Checking registry", "domain", quiet=quiet)
    for domain in domains:
        registry_report = check_registry(domain, timeout_config=timeout_config, include_dpi=not no_dpi)
        registry_layer = cast(_ReportMap, registry_report)[_LAYER_KEY]
        rows.append(
            _row(
                domain,
                "registry",
                registry_layer[_STATUS_KEY],
                registry_layer["reason"],
                _registry_detail(registry_report),
                registry_layer["confidence"],
                registry_layer["duration_ms"],
            )
        )
        if progress_bar:
            progress_bar.set_description(f"Checking {domain}")
            progress_bar.update(1)
    if progress_bar:
        progress_bar.close()
    return rows


@block_group.command(name="protocols")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("target", required=True)
@click.option(
    "--ports",
    default=",".join(str(default_port) for default_port in DEFAULT_PROTOCOL_PORTS),
    show_default=True,
    help="Comma-separated TCP ports to probe.",
)
@click.option("--max-addresses", type=int, default=4, show_default=True)
def protocols_command(
    target: str,
    ports: str,
    max_addresses: int,
    timeout_config: TimeoutConfig,
    *,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Probe common service ports and QUIC on one target."""
    selected = _parse_ports(ports)
    addresses = resolve_addresses(target, selected[0], timeout_config, max_addresses)
    rows: list[dict[str, Any]] = []
    for port in selected:
        port_report = check_tcp(
            target,
            port,
            timeout_config=timeout_config,
            addresses=addresses,
            max_addresses=max_addresses,
        )
        statuses = {attempt["status"] for attempt in port_report["attempts"]}
        service = get_service_on_port(port)
        port_layer = cast(_ReportMap, port_report)[_LAYER_KEY]
        if "connected" in statuses:
            status, reason = "ok", "port_open"
        elif statuses == {"refused"}:
            status, reason = "ok", "port_closed"
        elif port_layer[_STATUS_KEY] == "blocked":
            status, reason = "blocked", "port_filtered"
        else:
            status, reason = "inconclusive", port_layer["reason"]
        detail = f"{service}: {port_layer['detail']}"
        rows.append(
            _row(
                target,
                f"tcp/{port}",
                status,
                reason,
                detail,
                port_layer["confidence"],
                port_layer["duration_ms"],
            )
        )
    if _HTTPS_PORT in selected:
        quic_result = check_quic(
            target,
            _HTTPS_PORT,
            timeout_config=timeout_config,
            addresses=addresses,
            max_addresses=max_addresses,
        )
        quic_layer = cast(_ReportMap, quic_result)[_LAYER_KEY]
        rows.append(
            _row(
                target,
                f"quic/{_HTTPS_PORT}",
                quic_layer[_STATUS_KEY],
                quic_layer["reason"],
                _quic_detail(quic_result),
                quic_layer["confidence"],
                quic_layer["duration_ms"],
            )
        )
    return rows


@block_group.command(name="methods")
@common_cli_options(include_quiet=True)
@click.option(
    "--layer",
    type=click.Choice(_METHOD_LAYERS, case_sensitive=False),
    default=None,
    help="Filter the catalogue by layer.",
)
def methods_command(layer: str | None, *, quiet: bool) -> list[dict[str, Any]]:
    """List documented blocking techniques and their observable signatures."""
    entries = list_methods(layer)
    if not entries:
        raise click.ClickException(f"No blocking methods documented for layer '{layer}'")
    return [dict(entry) for entry in entries]


@block_group.command(name="status")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("targets", nargs=-1, required=True)
@click.option("--port", "-p", type=click.IntRange(1, _MAX_PORT), default=None, help="Override the target TCP port.")
@click.option("--registry", "check_registry_layer", is_flag=True, help="Also query the public registry mirror.")
@click.option("--control-resolver", "control_resolvers", multiple=True)
def status_command(
    targets: tuple[str, ...],
    port: int | None,
    timeout_config: TimeoutConfig,
    *,
    check_registry_layer: bool,
    control_resolvers: tuple[str, ...],
    quiet: bool,
) -> list[dict[str, Any]]:
    """Return a one-line verdict with a script-friendly exit code."""
    rows: list[dict[str, Any]] = []
    for target in targets:
        report = diagnose(
            target,
            port=port,
            timeout_config=timeout_config,
            check_registry_layer=check_registry_layer,
            control_resolvers=control_resolvers or DEFAULT_CONTROL_RESOLVERS,
        )
        blocked_layer = next(
            (
                cast(_ReportMap, layer)[_LAYER_KEY]
                for layer in report["layers"]
                if cast(_ReportMap, layer)[_STATUS_KEY] in {"blocked", "suspicious", "listed"}
            ),
            "none",
        )
        summary = report_to_rows(report, include_layers=False)[0]
        rows.append({
            "target": report["target"],
            "verdict": report["verdict"],
            _STATUS_KEY: summary[_STATUS_KEY],
            "blocked_layer": blocked_layer,
            "reason": report["reason"],
            "confidence": report["confidence"],
            "detail": report["detail"],
        })
    return rows


@block_group.command(name="report")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("targets", nargs=-1, required=True)
@click.option("--port", "-p", type=click.IntRange(1, _MAX_PORT), default=None, help="Override the target TCP port.")
@click.option("--registry", "check_registry_layer", is_flag=True, help="Also query the public registry mirror.")
def report_command(
    targets: tuple[str, ...],
    port: int | None,
    timeout_config: TimeoutConfig,
    *,
    check_registry_layer: bool,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Build a full layer-by-layer report suitable for Markdown or HTML."""
    rows: list[dict[str, Any]] = []
    for target in targets:
        report = diagnose(
            target,
            port=port,
            timeout_config=timeout_config,
            check_registry_layer=check_registry_layer,
        )
        target_rows = report_to_rows(report, include_layers=True)
        if target_rows:
            target_rows[0]["next_step"] = _next_step(report["verdict"])
        rows.extend(target_rows)
    return rows
