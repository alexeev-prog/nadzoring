"""Network base CLI commands."""

from __future__ import annotations

from functools import partial
from logging import Logger
from time import sleep
from typing import Any, Literal, Never, cast

import click
from tqdm import tqdm

from nadzoring.config import active_config, default_history_path
from nadzoring.history import record_probe, trend_direction
from nadzoring.logger import get_logger
from nadzoring.network_base import (
    address_tools,
    bandwidth,
    dns_leak,
    domain_info,
    geolocation_ip,
    interfaces,
    ipv4_local_cli,
    latency,
    ping_address,
    service_on_port,
)
from nadzoring.network_base import (
    http_ping as http_ping_module,
)
from nadzoring.network_base import (
    mtr as mtr_module,
)
from nadzoring.network_base import (
    network_params as network_params_module,
)
from nadzoring.network_base import (
    parse_url as parse_url_module,
)
from nadzoring.network_base import (
    router_ip as router_ip_module,
)
from nadzoring.network_base import (
    traceroute as traceroute_module,
)
from nadzoring.network_base import (
    whois_lookup as whois_lookup_module,
)
from nadzoring.network_base.connections import ConnectionEntry, get_connections
from nadzoring.network_base.port_scanner import (
    ScanConfig,
    ScanMode,
    ScanResult,
    get_ports_from_mode,
    scan_ports,
)
from nadzoring.network_base.route_table import RouteEntry, get_route_table
from nadzoring.network_base.router_ip import (
    check_ipv4,
    check_ipv6,
    get_ip_from_host,
)
from nadzoring.network_base.service_detector import (
    ServiceDetectionResult,
    detect_service_on_host,
)
from nadzoring.utils.decorators import common_cli_options
from nadzoring.utils.formatters import format_scan_results
from nadzoring.utils.parallel import run_parallel
from nadzoring.utils.timeout import OperationTimeoutError, TimeoutConfig

logger: Logger = get_logger(__name__)

analyse_mac = address_tools.analyse_mac
subnet_info = address_tools.subnet_info
measure_download = bandwidth.measure_download
dns_leak_test = dns_leak.dns_leak_test
get_domain_info = domain_info.get_domain_info
geo_ip = geolocation_ip.geo_ip
http_ping = http_ping_module.http_ping
list_interfaces = interfaces.list_interfaces
get_local_ipv4 = ipv4_local_cli.get_local_ipv4
measure_tcp_latency = latency.measure_tcp_latency
mtr = mtr_module.mtr
network_param = network_params_module.network_param
parse_url = parse_url_module.parse_url
ping_addr = ping_address.ping_addr
router_ip = router_ip_module.router_ip
get_service_on_port = service_on_port.get_service_on_port
traceroute = traceroute_module.traceroute
whois_lookup = whois_lookup_module.whois_lookup

_DEFAULT_WORKERS: int = 50
_DEFAULT_MAX_HOPS: int = 30
_DEFAULT_PER_HOP_TIMEOUT: float = 2.0
_DEFAULT_MAX_BYTES: int = 5_000_000
_DEFAULT_MAX_SECONDS: float = 10.0
_DEFAULT_TCP_PORT: int = 443
_MAX_TCP_PORT: int = 65535
_MAX_MTR_CYCLES: int = 50
_MAX_MTR_HOPS: int = 64
_MAX_PER_HOP_TIMEOUT: float = 30.0
_EMPTY_VALUE: str = "—"


class _ProgressTracker:
    """Manage optional tqdm progress updates for CLI commands."""

    def __init__(
        self,
        pbar: tqdm[Never] | None,
        *,
        target_label: str = "",
        target_index: int = 0,
        total_targets: int = 0,
    ) -> None:
        self.pbar = pbar
        self.target_label = target_label
        self.target_index = target_index
        self.total_targets = total_targets

    def __call__(self, desc: str, completed: int, total: int) -> None:
        """Update a batch scan progress bar from the scanner callback."""
        if self.pbar is not None:
            self.pbar.desc = f"[{self.target_index}/{self.total_targets}] {self.target_label} | {desc}"
            if self.pbar.total != total:
                self.pbar.total = total
            self.pbar.n = completed
            self.pbar.refresh()

    def advance(self, description: str) -> None:
        """Update the description and advance an active progress bar."""
        if self.pbar is not None:
            self.pbar.set_description(description)
            self.pbar.update(1)

    def close(self) -> None:
        """Close an active progress bar."""
        if self.pbar is not None:
            self.pbar.close()

    def run_mtr(
        self,
        target: str,
        *,
        cycles: int,
        max_hops: int,
        per_hop_timeout: float,
        use_sudo: bool,
        timeout_config: TimeoutConfig,
    ) -> list[dict[str, Any]]:
        """Run MTR-style tracing and convert lifetime timeouts to CLI errors."""
        try:
            return mtr(
                target,
                cycles=cycles,
                max_hops=max_hops,
                per_hop_timeout=max(0.1, min(per_hop_timeout, timeout_config.read)),
                use_sudo=use_sudo,
                timeout_config=timeout_config,
            )
        except OperationTimeoutError as exc:
            raise click.ClickException(str(exc)) from exc


@click.group(name="network-base")
def network_group() -> None:
    """Network base commands for analysis and diagnostics."""


@network_group.command(name="detect-service")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("target", required=True)
@click.argument("ports", type=int, nargs=-1, required=True)
@click.option(
    "--no-probe",
    is_flag=True,
    help="Don't send protocol-specific probes",
)
def detect_service_command(
    target: str,
    ports: tuple[int, ...],
    *,
    timeout_config: TimeoutConfig,
    no_probe: bool,
    quiet: bool,
) -> list[dict[str, Any]]:
    """
    Detect actual services running on specific ports of a target host.

    Connects to each specified port, grabs a banner if possible,
    and analyzes it to determine the real service.

    Examples:
        nadzoring network-base detect-service example.com 80 443 22
        nadzoring network-base detect-service --timeout 5 192.168.1.1 8080 3306

    """
    results: list[dict[str, Any]] = []
    total: int = len(ports)

    pbar: Any | None = None if quiet else tqdm(total=total, desc="Detecting services", unit="port")
    progress = _ProgressTracker(pbar=pbar)

    for port in ports:
        result: ServiceDetectionResult = detect_service_on_host(
            host=target,
            port=port,
            timeout_config=timeout_config,
            send_probe=not no_probe,
        )

        detected: str = result.detected_service or result.guessed_service or "unknown"
        status: str = result.detected_service or "guessed"
        if result.error:
            status = f"error: {result.error}"

        results.append({
            "target": target,
            "port": port,
            "detected_service": detected,
            "status": status,
            "banner": result.banner or "",
            "method": result.method,
        })

        progress.advance(f"Port {port}")

    progress.close()

    return results


@network_group.command(name="port-scan")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("targets", nargs=-1, required=True)
@click.option(
    "--mode",
    type=click.Choice(["fast", "full", "custom"], case_sensitive=False),
    default="fast",
    show_default=True,
    help="Scan mode: fast (common ports), full (1-65535), or custom",
)
@click.option(
    "--ports",
    help="Custom ports or range (e.g., '22,80,443' or '1-1024')",
)
@click.option(
    "--protocol",
    type=click.Choice(["tcp", "udp"], case_sensitive=False),
    default="tcp",
    show_default=True,
    help="Protocol to scan",
)
@click.option(
    "--workers",
    type=int,
    default=_DEFAULT_WORKERS,
    show_default=True,
    help="Maximum number of concurrent workers per target",
)
@click.option(
    "--show-closed",
    is_flag=True,
    help="Show closed ports in results",
)
@click.option(
    "--no-banner",
    is_flag=True,
    help="Disable banner grabbing",
)
def port_scan_command(
    targets: tuple[str, ...],
    mode: str,
    ports: str | None,
    protocol: str,
    timeout_config: TimeoutConfig,
    workers: int,
    *,
    show_closed: bool,
    no_banner: bool,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Scan for open ports on one or more targets."""
    parsed_ports: tuple[list[int] | None, tuple[int, int] | None] = _parse_port_specification(mode, ports)

    mode_literal: ScanMode = cast(
        ScanMode,
        {"fast": "fast", "full": "full", "custom": "custom"}.get(mode, "custom"),
    )
    protocol_literal: Literal["tcp", "udp"] = "tcp" if protocol == "tcp" else "udp"

    base_config = ScanConfig(
        targets=list(targets),
        mode=mode_literal,
        protocol=protocol_literal,
        custom_ports=parsed_ports[0],
        port_range=parsed_ports[1],
        timeout_config=timeout_config,
        max_workers=workers,
        grab_banner=not no_banner,
    )

    ports_to_scan: list[int] = get_ports_from_mode(base_config)
    if not ports_to_scan:
        click.secho("No ports to scan. Check your configuration.", fg="red", err=True)
        return []

    total_ports_per_target: int = len(ports_to_scan)
    batch_size: int = workers
    num_batches: int = (total_ports_per_target + batch_size - 1) // batch_size

    if not quiet:
        click.echo(
            f"Scanning {len(targets)} target(s) | "
            f"{total_ports_per_target} ports each | "
            f"{num_batches} batches of {batch_size} workers",
            err=True,
        )

    scan_results: list[ScanResult] = []

    for target_idx, target in enumerate(targets, 1):
        target_config = ScanConfig(
            targets=[target],
            mode=mode_literal,
            protocol=protocol_literal,
            custom_ports=parsed_ports[0],
            port_range=parsed_ports[1],
            timeout_config=timeout_config,
            max_workers=workers,
            grab_banner=not no_banner,
        )

        if quiet:
            result: list[ScanResult] = scan_ports(target_config)
            if result:
                scan_results.extend(result)
            continue

        with tqdm(
            total=total_ports_per_target,
            desc=f"[{target_idx}/{len(targets)}] {target}",
            unit="ports",
            dynamic_ncols=True,
            bar_format="{desc}: {percentage:3.0f}%|{bar}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}, {rate_fmt}]",
        ) as pbar:
            target_config.progress_callback = _ProgressTracker(
                pbar,
                target_label=target,
                target_index=target_idx,
                total_targets=len(targets),
            )
            result_scan: list[ScanResult] = scan_ports(target_config)
            if result_scan:
                scan_results.extend(result_scan)

    return format_scan_results(scan_results, show_closed=show_closed)


def _parse_port_specification(
    mode: str,
    ports: str | None,
) -> tuple[list[int] | None, tuple[int, int] | None]:
    """
    Parse a port specification string into custom ports or a range.

    Args:
        mode: Scan mode string; only ``"custom"`` triggers parsing.
        ports: Raw port string such as ``"22,80,443"`` or ``"1-1024"``.

    Returns:
        Two-tuple of ``(custom_ports, port_range)`` where exactly one
        element is non-``None`` when ``mode == "custom"`` and ``ports``
        is provided, and both are ``None`` otherwise.

    Raises:
        click.BadParameter: When the port string cannot be parsed.

    """
    if mode != "custom" or not ports:
        return None, None

    if "-" in ports and "," not in ports:
        try:
            start, end = map(int, ports.split("-"))
        except ValueError as err:
            raise click.BadParameter("Port range must be in format 'start-end' (e.g., '1-1024')") from err
        return None, (start, end)

    try:
        custom_ports: list[int] = [int(part.strip()) for part in ports.split(",")]
    except ValueError as err:
        raise click.BadParameter("Ports must be comma-separated integers") from err

    return custom_ports, None


@network_group.command(name="ping")
@common_cli_options(include_quiet=True, include_watch=True)
@click.argument("addresses", type=str, nargs=-1, required=True)
def ping_command(
    addresses: tuple[str, ...],
    *,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Ping one or more addresses."""
    results: list[dict[str, Any]] = []
    total: int = len(addresses)

    pbar: tqdm[Never] | None = None if quiet else tqdm(total=total, desc="Pinging addresses", unit="ping")
    progress = _ProgressTracker(pbar=pbar)

    for address in addresses:
        is_pinged: bool = ping_addr(address)
        results.append({
            "address": address,
            "is_pinged": "yes" if is_pinged else "no",
            "status": "up" if is_pinged else "down",
        })
        progress.advance(f"Pinging {address}")

    progress.close()

    return results


@network_group.command(name="parse-url")
@common_cli_options(include_quiet=True)
@click.argument("urls", type=str, nargs=-1, required=True)
def parse_url_command(
    urls: tuple[str, ...],
    *,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Parse one or more URLs into their components."""
    results: list[dict[str, Any]] = []
    total: int = len(urls)

    pbar: tqdm[Never] | None = None if quiet else tqdm(total=total, desc="Parsing URLs", unit="URL")
    progress = _ProgressTracker(pbar=pbar)

    for url in urls:
        results.append(parse_url(url))
        progress.advance(f"Parsing {url}")

    progress.close()

    return results


@network_group.command(name="geolocation")
@common_cli_options(include_quiet=True)
@click.argument("ips", type=str, nargs=-1, required=True)
def geolocation_command(
    ips: tuple[str, ...],
    *,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Get geolocation for one or more IP addresses."""
    results: list[dict[str, Any]] = []
    total: int = len(ips)

    pbar: tqdm[Never] | None = None if quiet else tqdm(total=total, desc="Getting geolocation", unit="ip")
    progress = _ProgressTracker(pbar=pbar)

    for ip in ips:
        geo: dict[str, str] = geo_ip(ip)
        results.append({
            "ip_address": ip,
            "latitude": geo.get("lat", "Unknown"),
            "longitude": geo.get("lon", "Unknown"),
            "country": geo.get("country", "Unknown"),
            "city": geo.get("city", "Unknown"),
        })
        progress.advance(f"Locating {ip}")

    progress.close()

    return results


@network_group.command(name="params")
@common_cli_options()
def params_command() -> list[dict[str, Any]]:
    """Display network configuration parameters for the current system."""
    data: dict[str, str | None] = network_param() or {}
    data["local_ipv4"] = get_local_ipv4()
    return [data]


@network_group.command(name="host-to-ip")
@common_cli_options(include_quiet=True)
@click.argument("hostnames", type=str, nargs=-1, required=True)
def host_to_ip_command(
    hostnames: tuple[str, ...],
    *,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Resolve one or more hostnames to IP addresses."""
    results: list[dict[str, Any]] = []
    total: int = len(hostnames)

    pbar: tqdm[Never] | None = None if quiet else tqdm(total=total, desc="Resolving hostnames", unit="host")
    progress = _ProgressTracker(pbar)

    router_ipv4: str | None = router_ip(ipv6=False)
    router_ipv6: str | None = router_ip(ipv6=True)

    for hostname in hostnames:
        results.append({
            "hostname": hostname,
            "ip_address": get_ip_from_host(hostname),
            "ipv4_check": check_ipv4(hostname),
            "ipv6_check": check_ipv6(hostname),
            "router_ipv4": router_ipv4 or "Not found",
            "router_ipv6": router_ipv6 or "Not found",
        })
        progress.advance(f"Resolving {hostname}")

    progress.close()

    return results


@network_group.command(name="port-service")
@common_cli_options(include_quiet=True)
@click.argument("ports", type=int, nargs=-1, required=True)
def port_service_command(
    ports: tuple[int, ...],
    *,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Get service names for one or more port numbers."""
    results: list[dict[str, Any]] = []
    total: int = len(ports)

    pbar: tqdm[Never] | None = None if quiet else tqdm(total=total, desc="Looking up ports", unit="port")
    progress = _ProgressTracker(pbar)

    for port in ports:
        results.append({
            "port": port,
            "service": get_service_on_port(port),
            "protocol": "tcp/udp",
        })
        progress.advance(f"Port {port}")

    progress.close()

    return results


@network_group.command(name="http-ping")
@common_cli_options(include_quiet=True, include_timeout=True, include_watch=True)
@click.argument("urls", nargs=-1, required=True)
@click.option(
    "--no-ssl-verify",
    is_flag=True,
    help="Disable SSL certificate verification",
)
@click.option(
    "--no-redirects",
    is_flag=True,
    help="Do not follow HTTP redirects",
)
@click.option(
    "--show-headers",
    is_flag=True,
    help="Include response headers in output",
)
def http_ping_command(
    urls: tuple[str, ...],
    timeout_config: TimeoutConfig,
    *,
    no_ssl_verify: bool,
    no_redirects: bool,
    show_headers: bool,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Check HTTP/HTTPS response timing and status for one or more URLs."""
    results: list[dict[str, Any]] = []
    targets: list[str] = [part for raw in urls for part in str(raw).split()]
    if not targets:
        return results
    total: int = len(targets)

    pbar: tqdm[Never] | None = None if quiet else tqdm(total=total, desc="Probing URLs", unit="url")
    progress = _ProgressTracker(pbar)

    for url in targets:
        result = http_ping(
            url,
            timeout_config=timeout_config,
            verify_ssl=not no_ssl_verify,
            follow_redirects=not no_redirects,
            include_headers=show_headers,
        )

        row: dict[str, Any] = {
            "url": result.url,
            "status": result.status_code or result.error or "error",
            "dns_ms": "n/a" if result.dns_ms is None else result.dns_ms,
            "ttfb_ms": "n/a" if result.ttfb_ms is None else result.ttfb_ms,
            "total_ms": "n/a" if result.total_ms is None else result.total_ms,
            "size_bytes": "n/a" if result.content_length is None else result.content_length,
        }

        if result.final_url:
            row["redirected_to"] = result.final_url

        if show_headers and result.headers:
            for header_key in (
                "Content-Type",
                "Server",
                "Cache-Control",
                "X-Powered-By",
            ):
                value: str | None = result.headers.get(header_key) or result.headers.get(header_key.lower())
                if value:
                    header_name = header_key.lower().replace("-", "_")
                    row[f"header_{header_name}"] = value

        results.append(row)

        progress.advance(f"Probing {url}")

    progress.close()

    return results


@network_group.command(name="whois")
@common_cli_options(include_quiet=True)
@click.argument("targets", nargs=-1, required=True)
def whois_command(
    targets: tuple[str, ...],
    *,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Look up WHOIS registration info for one or more domains or IPs."""
    results: list[dict[str, Any]] = []
    total: int = len(targets)

    pbar: tqdm[Never] | None = None if quiet else tqdm(total=total, desc="Running WHOIS", unit="target")
    progress = _ProgressTracker(pbar)

    for target in targets:
        info: dict[str, str | None] = whois_lookup(target)
        results.append({field: value for field, value in info.items() if value is not None})

        progress.advance(f"WHOIS {target}")

    progress.close()

    return results


@network_group.command(name="domain-info")
@common_cli_options(include_quiet=True)
@click.argument("domains", nargs=-1, required=True)
def domain_info_command(
    domains: tuple[str, ...],
    *,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Get comprehensive info (WHOIS, DNS, geo) for one or more domains."""
    results: list[dict[str, Any]] = []
    total: int = len(domains)

    pbar: tqdm[Never] | None = None if quiet else tqdm(total=total, desc="Getting domain info", unit="domain")
    progress = _ProgressTracker(pbar)

    for domain in domains:
        results.append(get_domain_info(domain))

        progress.advance(f"Getting info for {domain}")

    progress.close()

    return results


@network_group.command(name="connections")
@common_cli_options(include_quiet=True)
@click.option(
    "--protocol",
    "-p",
    type=click.Choice(["tcp", "udp", "all"], case_sensitive=False),
    default="all",
    show_default=True,
    help="Filter by protocol",
)
@click.option(
    "--state",
    "-s",
    "state_filter",
    default=None,
    help="Filter by state substring, e.g. LISTEN or ESTABLISHED",
)
@click.option(
    "--no-process",
    is_flag=True,
    help="Skip process/PID info (avoids permission errors)",
)
def connections_command(
    protocol: str,
    state_filter: str | None,
    *,
    no_process: bool,
    quiet: bool,
) -> list[dict[str, Any]]:
    """List active TCP/UDP network connections on the current system."""
    entries: list[ConnectionEntry] = get_connections(
        protocol=protocol,
        state_filter=state_filter,
        include_process=not no_process,
    )

    results: list[dict[str, Any]] = []
    for entry in entries:
        row: dict[str, Any] = {
            "protocol": entry.protocol,
            "local_address": entry.local_address,
            "remote_address": entry.remote_address,
            "state": entry.state or _EMPTY_VALUE,
        }
        if entry.pid is not None:
            row["pid"] = entry.pid
        if entry.process is not None:
            row["process"] = entry.process
        results.append(row)

    if not quiet and not results:
        click.echo("No connections found matching the given filters.", err=True)

    return results


@network_group.command(name="traceroute")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("targets", nargs=-1, required=True)
@click.option(
    "--max-hops",
    type=int,
    default=_DEFAULT_MAX_HOPS,
    show_default=True,
    help="Maximum number of hops",
)
@click.option(
    "--sudo",
    "use_sudo",
    is_flag=True,
    help="Run traceroute with sudo (required on some Linux systems)",
)
@click.option(
    "--continuous",
    is_flag=True,
    help="Repeat the trace and aggregate loss and latency per hop (MTR-style).",
)
@click.option("--cycles", type=int, default=5, show_default=True, help="Rounds for --continuous mode.")
@click.option("--per-hop-timeout", type=float, default=_DEFAULT_PER_HOP_TIMEOUT, show_default=True)
def traceroute_command(
    targets: tuple[str, ...],
    max_hops: int,
    timeout_config: TimeoutConfig,
    *,
    use_sudo: bool,
    continuous: bool = False,
    cycles: int = 5,
    per_hop_timeout: float = _DEFAULT_PER_HOP_TIMEOUT,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Trace the network path to one or more hosts."""
    if continuous:
        rows: list[dict[str, Any]] = []
        tracker = _ProgressTracker(None)
        for target in targets:
            rows.extend(
                tracker.run_mtr(
                    target,
                    cycles=cycles,
                    max_hops=max_hops,
                    per_hop_timeout=per_hop_timeout,
                    use_sudo=use_sudo,
                    timeout_config=timeout_config,
                )
            )
        return rows

    results: list[dict[str, Any]] = []
    total: int = len(targets)

    pbar: tqdm[Never] | None = None if quiet else tqdm(total=total, desc="Tracing routes", unit="target")
    progress = _ProgressTracker(pbar)

    for target in targets:
        if not quiet:
            click.echo(f"\nTraceroute to {target}:", err=True)

        hops = traceroute(
            target,
            max_hops=max_hops,
            per_hop_timeout=timeout_config.connect,
            use_sudo=use_sudo,
        )

        for hop in hops:
            rtt_values: list[str] = ["*" if rtt is None else f"{rtt:.1f} ms" for rtt in hop.rtt_ms]
            results.append({
                "target": target,
                "hop": hop.hop,
                "host": hop.host or "*",
                "ip": hop.ip or "*",
                "rtt": " / ".join(rtt_values),
            })

        if not hops and not quiet:
            click.echo(f"No hops returned for {target}.", err=True)

        progress.advance(f"Tracing {target}")

    progress.close()

    return results


@network_group.command(name="route")
@common_cli_options(include_quiet=True)
def route_command(*, quiet: bool = False) -> list[dict[str, Any]]:
    """Display the system IP routing table."""
    entries: list[RouteEntry] = get_route_table()

    if not entries and not quiet:
        click.echo(
            "Could not retrieve routing table. Check that 'ip' (Linux) or 'route' (Windows) is available.",
            err=True,
        )
        return []

    return [
        {
            "destination": entry.destination,
            "gateway": entry.gateway,
            "netmask": entry.netmask or _EMPTY_VALUE,
            "interface": entry.interface or _EMPTY_VALUE,
            "metric": entry.metric or _EMPTY_VALUE,
        }
        for entry in entries
    ]


@network_group.command(name="bandwidth-test")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("target", required=True)
@click.option(
    "--max-bytes",
    type=int,
    default=_DEFAULT_MAX_BYTES,
    show_default=True,
    help="Maximum bytes to download.",
)
@click.option(
    "--max-seconds",
    type=float,
    default=_DEFAULT_MAX_SECONDS,
    show_default=True,
    help="Maximum transfer duration.",
)
@click.option("--no-verify", is_flag=True, help="Disable TLS verification.")
def bandwidth_test_command(
    target: str,
    max_bytes: int,
    max_seconds: float,
    timeout_config: TimeoutConfig,
    *,
    no_verify: bool,
) -> list[dict[str, Any]]:
    """Estimate download throughput from a URL or host."""
    return [
        measure_download(
            target,
            max_bytes=max(1024, max_bytes),
            max_seconds=max(0.1, max_seconds),
            timeout_config=timeout_config,
            verify_ssl=not no_verify,
        )
    ]


@network_group.command(name="latency-trend")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("hosts", nargs=-1, required=True)
@click.option("--port", "-p", type=int, default=_DEFAULT_TCP_PORT, show_default=True)
@click.option("--samples", "-s", type=int, default=10, show_default=True, help="Connections per round.")
@click.option("--cycles", "-c", type=int, default=5, show_default=True, help="Number of rounds.")
@click.option("--interval", "-i", type=float, default=60.0, show_default=True, help="Seconds between rounds.")
@click.option("--history", "history_file", type=click.Path(), default=None, help="History JSONL path.")
@click.option("--no-history", is_flag=True, help="Do not write observations to history.")
def latency_trend_command(
    hosts: tuple[str, ...],
    port: int,
    samples: int,
    cycles: int,
    interval: float,
    history_file: str | None,
    timeout_config: TimeoutConfig,
    *,
    no_history: bool,
) -> list[dict[str, Any]]:
    """Sample TCP latency repeatedly and report p50/p95 and the trend."""
    config = active_config()
    destination = None if no_history else (history_file or config.history_file or str(default_history_path()))
    rows: list[dict[str, Any]] = []
    for host in hosts:
        previous_avg: float | None = None
        for cycle in range(1, max(1, cycles) + 1):
            report = measure_tcp_latency(host, port=port, samples=samples, timeout_config=timeout_config)
            summary = report["summary"] or {}
            average = summary.get("avg_ms")
            direction = "new"
            if previous_avg is not None and average is not None:
                delta = float(0) if previous_avg == 0 else round((average - previous_avg) / previous_avg * 100, 2)
                direction = trend_direction(delta, lower_is_better=True)
            if average is not None:
                previous_avg = average
            if destination:
                record_probe(
                    kind="latency",
                    target=f"{host}:{port}",
                    status=report["status"],
                    latency_ms=average if isinstance(average, int | float) else None,
                    details=summary,
                    path=destination,
                )
            rows.append({
                "host": host,
                "port": port,
                "cycle": cycle,
                "sent": report["sent"],
                "received": report["received"],
                "loss_pct": report["loss_pct"],
                "min_ms": summary.get("min_ms", _EMPTY_VALUE),
                "avg_ms": summary.get("avg_ms", _EMPTY_VALUE),
                "median_ms": summary.get("median_ms", _EMPTY_VALUE),
                "p95_ms": summary.get("p95_ms", _EMPTY_VALUE),
                "max_ms": summary.get("max_ms", _EMPTY_VALUE),
                "jitter_ms": summary.get("jitter_ms", _EMPTY_VALUE),
                "direction": direction,
            })
            if cycle < cycles:
                sleep(max(float(0), interval))
    return rows


@network_group.command(name="interface")
@common_cli_options(include_quiet=True)
def interface_command() -> list[dict[str, Any]]:
    """Show detailed local network interfaces (addresses, MAC, MTU, speed)."""
    rows = list_interfaces()
    return rows or [{"interface": _EMPTY_VALUE, "mac": _EMPTY_VALUE, "ipv4": "no interfaces found"}]


@network_group.command(name="dns-leak-test")
@common_cli_options(include_quiet=True, include_timeout=True)
def dns_leak_command(timeout_config: TimeoutConfig) -> list[dict[str, Any]]:
    """Compare system DNS resolvers with the public egress ASN."""
    report = dns_leak_test(timeout_config=timeout_config)
    rows: list[dict[str, Any]] = [
        {
            "public_ip": report["public_ip"] or "unknown",
            "egress_asn": report["egress_asn"] or _EMPTY_VALUE,
            "country": report["country"] or _EMPTY_VALUE,
            "resolver": resolver["resolver"],
            "scope": resolver["scope"],
            "resolver_asn": resolver["asn"] or _EMPTY_VALUE,
            "relation": resolver["relation"],
            "verdict": report["verdict"],
            "status": report["status"],
        }
        for resolver in report["resolvers"]
    ]
    if not rows:
        rows.append({
            "public_ip": report["public_ip"] or "unknown",
            "egress_asn": report["egress_asn"] or _EMPTY_VALUE,
            "country": report["country"] or _EMPTY_VALUE,
            "resolver": _EMPTY_VALUE,
            "scope": _EMPTY_VALUE,
            "resolver_asn": _EMPTY_VALUE,
            "relation": _EMPTY_VALUE,
            "verdict": report["verdict"],
            "status": report["status"],
        })
    return rows


@network_group.command(name="subnet")
@common_cli_options()
@click.argument("cidr")
def subnet_command(cidr: str) -> list[dict[str, Any]]:
    """Calculate network parameters for an IPv4/IPv6 CIDR block."""
    try:
        return [subnet_info(cidr)]
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc


@network_group.command(name="mac")
@common_cli_options()
@click.argument("address")
def mac_command(address: str) -> list[dict[str, Any]]:
    """Validate and classify a MAC address."""
    try:
        return [analyse_mac(address)]
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc


def _tcp_ping_row(
    host: str,
    timeout_config: TimeoutConfig,
    *,
    port: int,
    samples: int,
) -> dict[str, Any]:
    """Measure TCP latency for one host and build its row."""
    report = measure_tcp_latency(host, port=port, samples=samples, timeout_config=timeout_config)
    summary = report["summary"] or {}
    return {
        "host": host,
        "port": port,
        "status": report["status"],
        "sent": report["sent"],
        "received": report["received"],
        "loss_pct": report["loss_pct"],
        "min_ms": summary.get("min_ms", _EMPTY_VALUE),
        "avg_ms": summary.get("avg_ms", _EMPTY_VALUE),
        "p95_ms": summary.get("p95_ms", _EMPTY_VALUE),
        "max_ms": summary.get("max_ms", _EMPTY_VALUE),
        "jitter_ms": summary.get("jitter_ms", _EMPTY_VALUE),
        "error": report["error"] or "",
    }


@network_group.command(name="tcp-ping")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("hosts", nargs=-1, required=True)
@click.option(
    "--port",
    "-p",
    type=click.IntRange(1, _MAX_TCP_PORT),
    default=_DEFAULT_TCP_PORT,
    show_default=True,
    help="TCP port.",
)
@click.option("--samples", "-s", type=click.IntRange(1, 100), default=4, show_default=True, help="Connection samples.")
def tcp_ping_command(
    hosts: tuple[str, ...],
    port: int,
    samples: int,
    timeout_config: TimeoutConfig,
    *,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Measure TCP connect latency and loss for one or more hosts."""
    checker = partial(_tcp_ping_row, port=port, samples=samples)
    return run_parallel(checker, hosts, timeout_config)


@network_group.command(name="mtr")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("target", required=True)
@click.option(
    "--cycles",
    "-c",
    type=click.IntRange(1, _MAX_MTR_CYCLES),
    default=5,
    show_default=True,
    help="Traceroute rounds.",
)
@click.option(
    "--max-hops",
    type=click.IntRange(1, _MAX_MTR_HOPS),
    default=_DEFAULT_MAX_HOPS,
    show_default=True,
    help="Maximum hops.",
)
@click.option("--per-hop-timeout", type=click.FloatRange(0.1, _MAX_PER_HOP_TIMEOUT), default=1.0, show_default=True)
@click.option("--sudo", "use_sudo", is_flag=True, help="Run traceroute with sudo where supported.")
def mtr_command(
    target: str,
    cycles: int,
    max_hops: int,
    per_hop_timeout: float,
    timeout_config: TimeoutConfig,
    *,
    use_sudo: bool,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Run MTR-style repeated traceroutes with per-hop statistics."""
    return _ProgressTracker(None).run_mtr(
        target,
        cycles=max(1, cycles),
        max_hops=max(1, max_hops),
        per_hop_timeout=per_hop_timeout,
        use_sudo=use_sudo,
        timeout_config=timeout_config,
    )
