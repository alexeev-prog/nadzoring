"""CLI commands for RKN blocking diagnostics."""

from __future__ import annotations

from logging import Logger
from typing import Any, Never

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
        "layer": layer,
        "status": status,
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
        if not 1 <= port <= 65535:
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
    return f"{report['layer']['detail']} System: {system}; UDP control: {control}; DoH: {doh}; sinkhole: {sinkholes}."


def _tcp_detail(report: TcpCheckReport) -> str:
    """Render TCP evidence for a CLI row."""
    attempts = "; ".join(
        f"{attempt['address']}:{attempt['port']} {attempt['status']}"
        + (f" ({attempt['error']})" if attempt["error"] else "")
        for attempt in report["attempts"]
    )
    return f"{report['layer']['detail']} Attempts: {attempts or 'none'}."


def _tls_detail(report: TlsCheckReport) -> str:
    """Render TLS evidence for a CLI row."""
    real = "; ".join(
        f"{attempt['address']} {attempt['status']}" + (f" ({attempt['error']})" if attempt["error"] else "")
        for attempt in report["with_sni"]
    )
    control = "; ".join(
        f"{attempt['address']} {attempt['status']}" + (f" ({attempt['error']})" if attempt["error"] else "")
        for attempt in report["without_sni"]
    )
    return f"{report['layer']['detail']} Real SNI: {real or 'none'}; control: {control or 'none'}."


def _http_detail(report: HttpCheckReport) -> str:
    """Render HTTP evidence for a CLI row."""
    https = report["https"]
    http = report["http"]
    markers = ", ".join(https["markers"] + http["markers"]) or "none"
    return (
        f"{report['layer']['detail']} HTTPS: {https['status']} {https['status_code'] or ''} "
        f"{https['final_url'] or https['error'] or ''}; HTTP: {http['status']} {http['status_code'] or ''} "
        f"{http['final_url'] or http['error'] or ''}; markers: {markers}."
    )


def _quic_detail(report: QuicCheckReport) -> str:
    """Render QUIC evidence for a CLI row."""
    attempts = "; ".join(
        f"{attempt['address']}:{attempt['port']} {attempt['status']}" for attempt in report["attempts"]
    )
    return f"{report['layer']['detail']} Attempts: {attempts or 'none'}."


def _registry_detail(report: RegistryCheckReport) -> str:
    """Render registry evidence for a CLI row."""
    return (
        f"{report['layer']['detail']} Matched: {', '.join(report['matched']) or 'none'}; "
        f"source: {report['source']}; official: no."
    )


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
@click.option("--port", "-p", type=click.IntRange(1, 65535), default=None, help="Override the target TCP port.")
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
    *,
    no_http: bool,
    no_quic: bool,
    check_registry_layer: bool,
    control_resolvers: tuple[str, ...],
    no_doh: bool,
    sni_control: str | None,
    summary_only: bool,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Run a full layered diagnosis for one or more targets."""
    rows: list[dict[str, Any]] = []
    bar = _progress(len(targets), "Diagnosing targets", "target", quiet=quiet)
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
        if bar:
            bar.set_description(f"Diagnosing {target}")
            bar.update(1)
    if bar:
        bar.close()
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
    bar = _progress(len(domains), "Checking DNS", "domain", quiet=quiet)
    for domain in domains:
        report = check_dns(
            domain,
            timeout_config=timeout_config,
            control_resolvers=control_resolvers or DEFAULT_CONTROL_RESOLVERS,
            use_doh=not no_doh,
        )
        rows.append(
            _row(
                domain,
                "dns",
                report["layer"]["status"],
                report["layer"]["reason"],
                _dns_detail(report),
                report["layer"]["confidence"],
                report["layer"]["duration_ms"],
            )
        )
        if bar:
            bar.set_description(f"Checking {domain}")
            bar.update(1)
    if bar:
        bar.close()
    return rows


@block_group.command(name="tcp")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("targets", nargs=-1, required=True)
@click.option("--port", "-p", type=click.IntRange(1, 65535), default=443, show_default=True)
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
    bar = _progress(len(targets), "Probing TCP", "target", quiet=quiet)
    for target in targets:
        report = check_tcp(target, port, timeout_config=timeout_config, max_addresses=max_addresses)
        rows.append(
            _row(
                target,
                "tcp",
                report["layer"]["status"],
                report["layer"]["reason"],
                _tcp_detail(report),
                report["layer"]["confidence"],
                report["layer"]["duration_ms"],
            )
        )
        if bar:
            bar.set_description(f"Probing {target}:{port}")
            bar.update(1)
    if bar:
        bar.close()
    return rows


@block_group.command(name="tls")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("targets", nargs=-1, required=True)
@click.option("--port", "-p", type=click.IntRange(1, 65535), default=443, show_default=True)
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
    bar = _progress(len(targets), "Probing TLS", "target", quiet=quiet)
    for target in targets:
        report = check_tls(
            target,
            port,
            timeout_config=timeout_config,
            control_sni=sni_control,
            max_addresses=max_addresses,
        )
        rows.append(
            _row(
                target,
                "tls",
                report["layer"]["status"],
                report["layer"]["reason"],
                _tls_detail(report),
                report["layer"]["confidence"],
                report["layer"]["duration_ms"],
            )
        )
        if bar:
            bar.set_description(f"Probing {target}:{port}")
            bar.update(1)
    if bar:
        bar.close()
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
    bar = _progress(len(urls), "Checking HTTP", "url", quiet=quiet)
    for url in urls:
        report = check_http(url, timeout_config=timeout_config, check_plain_http=not no_plain_http)
        rows.append(
            _row(
                url,
                "http",
                report["layer"]["status"],
                report["layer"]["reason"],
                _http_detail(report),
                report["layer"]["confidence"],
                report["layer"]["duration_ms"],
            )
        )
        if bar:
            bar.set_description(f"Checking {url}")
            bar.update(1)
    if bar:
        bar.close()
    return rows


@block_group.command(name="quic")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("targets", nargs=-1, required=True)
@click.option("--port", "-p", type=click.IntRange(1, 65535), default=443, show_default=True)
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
    bar = _progress(len(targets), "Probing QUIC", "target", quiet=quiet)
    for target in targets:
        report = check_quic(target, port, timeout_config=timeout_config, max_addresses=max_addresses)
        rows.append(
            _row(
                target,
                "quic",
                report["layer"]["status"],
                report["layer"]["reason"],
                _quic_detail(report),
                report["layer"]["confidence"],
                report["layer"]["duration_ms"],
            )
        )
        if bar:
            bar.set_description(f"Probing {target}:{port}/udp")
            bar.update(1)
    if bar:
        bar.close()
    return rows


@block_group.command(name="provider")
@common_cli_options(include_quiet=True, include_timeout=True)
def provider_command(timeout_config: TimeoutConfig, *, quiet: bool) -> list[dict[str, Any]]:
    """Show the current public IP, ASN, organization and local gateway."""
    _ = quiet
    info = detect_provider(timeout_config=timeout_config)
    local = f"local {info['local_ip'] or 'unknown'}, gateway {info['gateway'] or 'unknown'}"
    return [
        _row(
            info["public_ip"] or "unknown",
            "provider",
            info["layer"]["status"],
            info["layer"]["reason"],
            f"{info['layer']['detail']} ({local}).",
            info["layer"]["confidence"],
            info["layer"]["duration_ms"],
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
    bar = _progress(len(domains), "Checking registry", "domain", quiet=quiet)
    for domain in domains:
        report = check_registry(domain, timeout_config=timeout_config, include_dpi=not no_dpi)
        rows.append(
            _row(
                domain,
                "registry",
                report["layer"]["status"],
                report["layer"]["reason"],
                _registry_detail(report),
                report["layer"]["confidence"],
                report["layer"]["duration_ms"],
            )
        )
        if bar:
            bar.set_description(f"Checking {domain}")
            bar.update(1)
    if bar:
        bar.close()
    return rows


@block_group.command(name="protocols")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("target", required=True)
@click.option(
    "--ports",
    default=",".join(str(port) for port in DEFAULT_PROTOCOL_PORTS),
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
    _ = quiet
    selected = _parse_ports(ports)
    addresses = resolve_addresses(target, selected[0], timeout_config, max_addresses)
    rows: list[dict[str, Any]] = []
    for port in selected:
        report = check_tcp(
            target,
            port,
            timeout_config=timeout_config,
            addresses=addresses,
            max_addresses=max_addresses,
        )
        statuses = {attempt["status"] for attempt in report["attempts"]}
        service = get_service_on_port(port)
        if "connected" in statuses:
            status, reason = "ok", "port_open"
        elif statuses == {"refused"}:
            status, reason = "ok", "port_closed"
        elif report["layer"]["status"] == "blocked":
            status, reason = "blocked", "port_filtered"
        else:
            status, reason = "inconclusive", report["layer"]["reason"]
        rows.append(
            _row(
                target,
                f"tcp/{port}",
                status,
                reason,
                f"{service}: {report['layer']['detail']}",
                report["layer"]["confidence"],
                report["layer"]["duration_ms"],
            )
        )
    if 443 in selected:
        quic_result = check_quic(
            target,
            443,
            timeout_config=timeout_config,
            addresses=addresses,
            max_addresses=max_addresses,
        )
        rows.append(
            _row(
                target,
                "quic/443",
                quic_result["layer"]["status"],
                quic_result["layer"]["reason"],
                _quic_detail(quic_result),
                quic_result["layer"]["confidence"],
                quic_result["layer"]["duration_ms"],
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
    _ = quiet
    entries = list_methods(layer)
    if not entries:
        raise click.ClickException(f"No blocking methods documented for layer '{layer}'")
    return [dict(entry) for entry in entries]


@block_group.command(name="status")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("targets", nargs=-1, required=True)
@click.option("--port", "-p", type=click.IntRange(1, 65535), default=None, help="Override the target TCP port.")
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
    _ = quiet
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
            (layer["layer"] for layer in report["layers"] if layer["status"] in {"blocked", "suspicious", "listed"}),
            "none",
        )
        summary = report_to_rows(report, include_layers=False)[0]
        rows.append({
            "target": report["target"],
            "verdict": report["verdict"],
            "status": summary["status"],
            "blocked_layer": blocked_layer,
            "reason": report["reason"],
            "confidence": report["confidence"],
            "detail": report["detail"],
        })
    return rows


@block_group.command(name="report")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("targets", nargs=-1, required=True)
@click.option("--port", "-p", type=click.IntRange(1, 65535), default=None, help="Override the target TCP port.")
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
    _ = quiet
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
