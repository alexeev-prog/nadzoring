"""DNS-related CLI commands."""

from __future__ import annotations

from dataclasses import dataclass
from functools import partial
from logging import Logger
from typing import Any, Never, cast

import click
from tqdm import tqdm

from nadzoring.config import active_config
from nadzoring.dns_lookup import (
    RECORD_TYPES,
    benchmark_dns_servers,
    check_dns,
    check_dns_poisoning,
    compare_dns_servers,
    health_check_dns,
    resolve_dns,
    reverse_dns,
    trace_dns,
)
from nadzoring.dns_lookup.compare import ServerComparisonResult
from nadzoring.dns_lookup.dnssec import check_dnssec, dnssec_rows
from nadzoring.dns_lookup.doh import doh_rows, query_doh
from nadzoring.dns_lookup.email_validation import validate_email_format
from nadzoring.dns_lookup.health import DetailedCheckResult, HealthCheckResult
from nadzoring.dns_lookup.idn import convert_idn
from nadzoring.dns_lookup.monitor import (
    AlertEvent,
    CycleResult,
    DNSMonitor,
    MonitorConfig,
    load_log,
)
from nadzoring.dns_lookup.types import (
    BenchmarkResult,
    DNSResult,
    PoisoningCheckResult,
    RecordType,
    ReverseDNSResult,
)
from nadzoring.dns_lookup.zone import check_zone, zone_rows
from nadzoring.logger import get_logger
from nadzoring.network_base.whois_lookup import whois_domain_lookup
from nadzoring.utils.decorators import common_cli_options
from nadzoring.utils.formatters import (
    format_dns_comparison,
    format_dns_health,
    format_dns_poisoning,
    format_dns_record,
    format_dns_trace,
)
from nadzoring.utils.parallel import run_parallel
from nadzoring.utils.timeout import TimeoutConfig

logger: Logger = get_logger(__name__)


def _nameserver(value: str | None) -> str | None:
    """Return an explicit nameserver or the configured default."""
    if value:
        return value
    servers = active_config().nameservers
    return servers[0] if servers else None


_QUERYABLE_RECORD_TYPES: tuple[RecordType, ...] = tuple(
    cast(RecordType, record_type)
    for record_type in RECORD_TYPES
    if record_type != "PTR"
)

_DEFAULT_NAMESERVERS: tuple[str, str] = ("8.8.8.8", "1.1.1.1")
_DEFAULT_MAX_RESPONSE_TIME_MS: float = 500.0
_DEFAULT_MIN_SUCCESS_RATE: float = 0.95
_MONITOR_ARG_NAMES: tuple[str, ...] = (
    "domain",
    "nameservers",
    "interval",
    "record_type",
    "queries",
    "max_rt",
    "min_success",
    "log_file",
    "cycles",
)

_RECORD_TYPE_CHOICE: click.Choice = click.Choice(
    ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "ALL"],
    case_sensitive=False,
)


@dataclass(frozen=True)
class _MonitorParams:
    """Parsed CLI options for the DNS monitor command."""

    domain: str
    nameservers: tuple[str, ...]
    interval: float
    record_type: RecordType
    queries: int
    max_rt: float
    min_success: float
    log_file: str | None
    cycles: int
    timeout_config: TimeoutConfig

    @classmethod
    def from_cli(
        cls,
        args: tuple[Any, ...],
        options: dict[str, Any],
        timeout_config: TimeoutConfig | None,
    ) -> _MonitorParams:
        """Build monitor parameters from positional or keyword CLI arguments."""
        values = args or (*tuple(options[name] for name in _MONITOR_ARG_NAMES), timeout_config)
        return cls(
            domain=values[0],
            nameservers=values[1],
            interval=values[2],
            record_type=cast(RecordType, values[3]),
            queries=values[4],
            max_rt=values[5],
            min_success=values[6],
            log_file=values[7],
            cycles=values[8],
            timeout_config=values[9],
        )


def _echo_alert(alert: AlertEvent, *, quiet: bool) -> None:
    """Print a monitor alert unless quiet."""
    if not quiet:
        alert_type = alert.alert_type.upper()
        click.secho(f"  ⚠  [{alert_type}] {alert.message}", fg="red", err=True)


def _on_progress(
    progress_bar: tqdm[Never] | None,
    first: Any = None,
    second: Any = None,
) -> None:
    """Advance a progress bar with an optional benchmark label."""
    if progress_bar:
        if first is not None:
            progress_bar.set_description(f"Benchmarking {first}")
        progress_bar.update(1)


def _aggregate_cycle(
    cycle: dict[str, Any],
    server_filter: str | None,
    rts: dict[str, list[float]],
    successes: dict[str, list[float]],
    alert_counts: dict[str, int],
) -> None:
    """Accumulate one monitoring cycle into aggregated statistics."""
    for sample in cycle.get("samples", []):
        server: str = sample.get("server", "unknown")
        if server_filter and server != server_filter:
            continue
        rts.setdefault(server, [])
        successes.setdefault(server, [])
        alert_counts.setdefault(server, 0)
        response_time: float | None = sample.get("avg_response_time_ms")
        if response_time is not None:
            rts[server].append(response_time)
        successes[server].append(sample.get("success_rate", 0))

    for alert in cycle.get("alerts", []):
        server = alert.get("server", "unknown")
        if server_filter and server != server_filter:
            continue
        alert_counts[server] = alert_counts.get(server, 0) + 1


def _expand_record_types(record_types: tuple[str, ...]) -> list[RecordType]:
    """
    Expand a tuple of CLI record type tokens into a concrete list.

    Replaces the special ``ALL`` token with every queryable record type
    (i.e. all types except ``PTR``).

    Args:
        record_types: Tuple of record type strings as received from Click.

    Returns:
        Flat list of concrete DNS record type strings.

    """
    if "ALL" in record_types:
        return list(_QUERYABLE_RECORD_TYPES)

    return [record_type for record_type in record_types if record_type in _QUERYABLE_RECORD_TYPES]


def _make_pbar(
    total: int,
    desc: str,
    unit: str,
    *,
    quiet: bool,
) -> tqdm[Never] | None:
    """
    Create a tqdm progress bar or return ``None`` when in quiet mode.

    Args:
        total: Total number of steps.
        desc: Initial description label.
        unit: Unit label for the progress bar.
        quiet: When ``True``, no progress bar is created.

    Returns:
        A :class:`tqdm` instance, or ``None`` if *quiet* is ``True``.

    """
    if quiet:
        return None
    return tqdm(total=total, desc=desc, unit=unit)


@click.group(name="dns")
def dns_group() -> None:
    """DNS lookup and analysis commands."""


@dns_group.command(name="whois")
@click.argument("domain", required=True)
@common_cli_options(include_quiet=True)
def whois_command(domain: str, *, quiet: bool) -> list[dict[str, str]]:
    """Perform a WHOIS lookup for a domain."""
    result = whois_domain_lookup(domain)
    if result and "error" in result[0]:
        raise click.ClickException(result[0]["error"])
    return result


@dns_group.command(name="monitor")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("domain", required=True)
@click.option(
    "--nameservers",
    "-n",
    multiple=True,
    help="DNS server IP to monitor (repeatable).",
)
@click.option(
    "--interval",
    "-i",
    type=float,
    default=60.0,
    show_default=True,
    help="Seconds between monitoring cycles.",
)
@click.option(
    "--type",
    "-t",
    "record_type",
    default="A",
    show_default=True,
    type=click.Choice(["A", "AAAA", "MX", "NS", "TXT"]),
    help="DNS record type to query each cycle.",
)
@click.option(
    "--queries",
    "-q",
    type=int,
    default=3,
    show_default=True,
    help="Queries sent to each server per cycle.",
)
@click.option(
    "--max-rt",
    type=float,
    default=_DEFAULT_MAX_RESPONSE_TIME_MS,
    show_default=True,
    help="Alert threshold: max average response time (ms).",
)
@click.option(
    "--min-success",
    type=float,
    default=_DEFAULT_MIN_SUCCESS_RATE,
    show_default=True,
    help="Alert threshold: minimum success rate (0-1).",
)
@click.option(
    "--no-health",
    is_flag=True,
    help="Skip DNS health check each cycle (faster for high-frequency use).",
)
@click.option(
    "--log-file",
    "-l",
    default=None,
    help="JSONL file to append all cycle results to.",
)
@click.option(
    "--cycles",
    "-c",
    type=int,
    default=0,
    show_default=True,
    help="Stop after N cycles (0 = run indefinitely).",
)
def monitor_command(
    *args: Any,
    no_health: bool,
    quiet: bool,
    timeout_config: TimeoutConfig | None = None,
    **options: Any,
) -> list[dict[str, Any]]:
    r"""
    Continuously monitor DNS server health and performance over time.

    Runs periodic check cycles against one or more DNS servers, tracking
    response times, success rates, and DNS health scores. Fires alerts
    when thresholds are breached and optionally persists all results to a
    JSONL log file.

    Args:
        *args: Positional CLI values in command declaration order.
        no_health: When ``True``, skip the DNS health check each cycle.
        quiet: When ``True``, suppress all console output.
        timeout_config: unified timeout configuration.
        **options: Keyword CLI values supplied by Click.

    Returns:
        List of cycle-result dictionaries for ``--output`` formatting.

    Example:
        .. code-block:: bash

            nadzoring dns monitor example.com \\
                -n 8.8.8.8 -n 1.1.1.1 \\
                --interval 30 \\
                --log-file dns_monitor.jsonl

    """
    params = _MonitorParams.from_cli(args, options, timeout_config)
    servers = list(params.nameservers) if params.nameservers else list(_DEFAULT_NAMESERVERS)
    config = MonitorConfig(
        domain=params.domain,
        nameservers=servers,
        record_type=params.record_type,
        interval=params.interval,
        queries_per_sample=params.queries,
        max_response_time_ms=params.max_rt,
        min_success_rate=params.min_success,
        run_health_check=not no_health,
        log_file=params.log_file,
        alert_callback=partial(_echo_alert, quiet=quiet),
        timeout_config=params.timeout_config,
    )
    monitor = DNSMonitor(config)

    if params.cycles > 0:
        results: list[CycleResult] = monitor.run_cycles(params.cycles)
    else:
        monitor.run()
        results = monitor.history()

    if not quiet:
        report = monitor.report()
        click.echo(f"\n{report}", err=True)

    return [cycle.to_dict() for cycle in results]


@dns_group.command(name="monitor-report")
@common_cli_options()
@click.argument("log_file", required=True)
@click.option(
    "--server",
    "-s",
    default=None,
    help="Filter statistics to a specific server IP.",
)
def monitor_report_command(
    log_file: str,
    server: str | None,
) -> list[dict[str, Any]]:
    r"""
    Analyse a JSONL monitoring log and return aggregated statistics.

    Args:
        log_file: Path to the JSONL file produced by ``dns monitor``.
        server: Optional server IP to filter statistics to.

    Returns:
        List of per-server statistic rows for ``--output`` formatting.

    Raises:
        click.ClickException: If the log file is missing or empty.

    Example:
        .. code-block:: bash

            nadzoring dns monitor-report dns_monitor.jsonl
            nadzoring dns monitor-report dns_monitor.jsonl -s 8.8.8.8
            nadzoring dns monitor-report dns_monitor.jsonl \\
                -o json --save report.json

    """
    try:
        cycles: list[dict[str, Any]] = load_log(log_file)
    except FileNotFoundError:
        raise click.ClickException(f"Log file not found: {log_file}") from None

    if not cycles:
        raise click.ClickException("Log file is empty.")

    return _aggregate_log(cycles, server)


def _aggregate_log(
    cycles: list[dict[str, Any]],
    server_filter: str | None,
) -> list[dict[str, Any]]:
    """
    Aggregate per-server statistics from raw cycle dictionaries.

    Args:
        cycles: List of cycle-result dictionaries from :func:`load_log`.
        server_filter: When set, only include data for this server IP.

    Returns:
        List of aggregated per-server statistic rows.

    """
    rts: dict[str, list[float]] = {}
    successes: dict[str, list[float]] = {}
    alert_counts: dict[str, int] = {}

    for cycle in cycles:
        _aggregate_cycle(cycle, server_filter, rts, successes, alert_counts)

    rows: list[dict[str, Any]] = []
    for server, rt_list in rts.items():
        ok_list: list[float] = successes.get(server, [])
        avg_rt = sum(rt_list) / len(rt_list) if rt_list else 0
        avg_success = sum(ok_list) / len(ok_list) * 100 if ok_list else 0
        rows.append({
            "server": server,
            "samples": len(rt_list),
            "avg_rt_ms": f"{avg_rt:.2f}" if rt_list else "N/A",
            "min_rt_ms": f"{min(rt_list):.2f}" if rt_list else "N/A",
            "max_rt_ms": f"{max(rt_list):.2f}" if rt_list else "N/A",
            "avg_success_pct": f"{avg_success:.1f}" if ok_list else "N/A",
            "total_alerts": alert_counts.get(server, 0),
        })
    return rows


@dns_group.command(name="resolve")
@common_cli_options(include_quiet=True, include_timeout=True, include_watch=True)
@click.argument("domains", nargs=-1, required=True)
@click.option(
    "--type",
    "-t",
    "record_types",
    multiple=True,
    type=_RECORD_TYPE_CHOICE,
    default=["A"],
    help="DNS record type to query (repeatable; use ALL for every type).",
)
@click.option("--nameserver", "-n", help="Specific nameserver to use.")
@click.option("--short", is_flag=True, help="Compact output (like host command style).")
@click.option("--show-ttl", is_flag=True, help="Include TTL value for each record.")
@click.option(
    "--format-style",
    type=click.Choice(["standard", "bind", "host", "dig"]),
    default="standard",
    help="Output format style.",
)
def resolve_command(
    domains: tuple[str, ...],
    record_types: tuple[str, ...],
    nameserver: str | None,
    format_style: str,
    timeout_config: TimeoutConfig,
    *,
    quiet: bool,
    short: bool,
    show_ttl: bool,
) -> list[dict[str, Any]]:
    """Resolve DNS records for one or more domains."""
    types_to_query: list[RecordType] = _expand_record_types(record_types)
    total: int = len(domains) * len(types_to_query)

    pbar: tqdm[Never] | None = _make_pbar(total, "Resolving DNS records", "query", quiet=quiet)

    results: list[dict[str, Any]] = []

    for domain in domains:
        domain_result: dict[str, Any] = {"domain": domain, "records": {}}

        for rtype in types_to_query:
            result: DNSResult = resolve_dns(
                domain=domain,
                record_type=rtype,
                nameserver=_nameserver(nameserver),
                include_ttl=show_ttl,
                timeout_config=timeout_config,
            )
            domain_result["records"][rtype] = result

            if pbar:
                pbar.set_description(f"Resolving {domain} {rtype}")
                pbar.update(1)

        results.append(domain_result)

    if pbar:
        pbar.close()

    style: str = "short" if short else format_style
    return format_dns_record(results, style=style, show_ttl=show_ttl)


@dns_group.command(name="reverse")
@common_cli_options(include_quiet=True)
@click.argument("ip_addresses", nargs=-1, required=True)
@click.option("--nameserver", "-n", help="Specific nameserver to use.")
def reverse_command(
    ip_addresses: tuple[str, ...],
    nameserver: str | None,
    *,
    quiet: bool,
) -> list[dict[str, Any]]:
    """
    Perform a reverse DNS lookup for one or more IP addresses.

    Queries PTR records to resolve each IP address to its associated
    hostname. Results include the original IP, resolved hostname, and
    query response time.

    Args:
        ip_addresses: One or more IP addresses to look up.
        nameserver: Optional DNS server to use instead of the system default.
        quiet: Suppress progress bar output when ``True``.

    Returns:
        List of dicts with keys ``ip_address``, ``hostname``, and
        ``response_time_ms`` for each queried address.

    """
    pbar: tqdm[Never] | None = _make_pbar(len(ip_addresses), "Performing reverse lookups", "lookup", quiet=quiet)

    results: list[dict[str, Any]] = []

    for ip in ip_addresses:
        result: ReverseDNSResult = reverse_dns(ip, _nameserver(nameserver))
        results.append({
            "ip_address": result["ip_address"],
            "hostname": result["hostname"] or "Not found",
            "response_time_ms": result["response_time"] or "N/A",
        })

        if pbar:
            pbar.set_description(f"Looking up {ip}")
            pbar.update(1)

    if pbar:
        pbar.close()

    return results


@dns_group.command(name="check")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("domains", nargs=-1, required=True)
@click.option("--nameserver", "-n", help="Specific nameserver to use.")
@click.option(
    "--types",
    "-t",
    "record_types",
    multiple=True,
    type=_RECORD_TYPE_CHOICE,
    default=["ALL"],
    help="DNS record types to check (repeatable; default: ALL).",
)
def check_command(
    domains: tuple[str, ...],
    nameserver: str | None,
    record_types: tuple[str, ...],
    timeout_config: TimeoutConfig,
    *,
    quiet: bool,
) -> list[dict[str, Any]]:
    """
    Perform a comprehensive DNS check for one or more domains.

    Validates MX priorities, SPF/DKIM TXT records, and reports any
    resolution errors per record type.

    Args:
        domains: One or more domain names to check.
        nameserver: Optional DNS server to use instead of the system default.
        record_types: Record types to query; ``ALL`` expands to every
            supported type except PTR.
        quiet: Suppress progress bar output when ``True``.
        timeout_config: unified timeout configuration.

    Returns:
        List of dicts with one entry per domain. Each entry contains the
        domain name and a column per record type with its resolved value
        or an error string.

    """
    types_to_check: list[RecordType] = _expand_record_types(record_types)

    pbar: tqdm[Never] | None = _make_pbar(len(domains), "Performing DNS checks", "domain", quiet=quiet)

    results: list[dict[str, Any]] = []

    for domain in domains:
        result: DetailedCheckResult = check_dns(
            domain=domain,
            nameserver=_nameserver(nameserver),
            record_types=types_to_check,
            validate_mx=True,
            validate_txt=True,
            timeout_config=timeout_config,
        )

        row: dict[str, Any] = {"domain": domain}
        records = result["records"]
        errors = result["errors"]

        for record_type in types_to_check:
            record_values = records.get(record_type)
            if record_values:
                if record_type == "MX":
                    row[record_type] = "\n".join(f"Priority {record}" for record in record_values)
                else:
                    row[record_type] = "\n".join(record_values)
            else:
                error = errors.get(record_type)
                row[record_type] = f"[{error}]" if error else "None"

        results.append(row)

        if pbar:
            pbar.set_description(f"Checking {domain}")
            pbar.update(1)

    if pbar:
        pbar.close()

    return results


@dns_group.command(name="trace")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("domain", required=True)
@click.option("--nameserver", "-n", help="Starting nameserver to use.")
def trace_command(
    domain: str,
    nameserver: str | None,
    timeout_config: TimeoutConfig,
    *,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Trace the full DNS resolution path for a domain."""
    if not quiet:
        click.echo(f"Tracing DNS for {domain}...", err=True)

    result: dict[str, Any] = trace_dns(
        domain,
        _nameserver(nameserver),
        timeout_config=timeout_config,
    )
    return format_dns_trace(result)


@dns_group.command(name="compare")
@common_cli_options(include_quiet=True)
@click.argument("domain", required=True)
@click.option(
    "--servers",
    "-s",
    multiple=True,
    default=["8.8.8.8", "1.1.1.1", "9.9.9.9"],
    help="DNS servers to compare (repeatable).",
)
@click.option(
    "--type",
    "-t",
    "record_types",
    multiple=True,
    default=["A"],
    help="Record types to compare (repeatable).",
)
def compare_command(
    domain: str,
    servers: tuple[str, ...],
    record_types: tuple[str, ...],
    *,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Compare DNS responses for a domain across multiple nameservers."""
    types_to_query: list[str] = list(record_types) if record_types else ["A"]
    total: int = len(servers) * len(types_to_query)

    pbar: tqdm[Never] | None = _make_pbar(total, "Comparing DNS servers", "query", quiet=quiet)
    progress_callback = None if quiet else partial(_on_progress, pbar)
    result: ServerComparisonResult = compare_dns_servers(
        domain,
        list(servers),
        types_to_query,
        progress_callback=progress_callback,
    )

    if pbar:
        pbar.close()

    return format_dns_comparison(dict(result))


@dns_group.command(name="health")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("domain", required=True)
@click.option("--nameserver", "-n", help="Nameserver to use for health checks.")
def health_command(
    domain: str,
    nameserver: str | None,
    timeout_config: TimeoutConfig,
    *,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Run a comprehensive DNS health check for a domain."""
    if not quiet:
        click.echo(f"Checking DNS health for {domain}...", err=True)

    result: HealthCheckResult = health_check_dns(
        domain,
        _nameserver(nameserver),
        timeout_config=timeout_config,
    )
    return format_dns_health(dict(result))


@dns_group.command(name="benchmark")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.option(
    "--domain",
    "-d",
    default="google.com",
    show_default=True,
    help="Domain to use for benchmarking.",
)
@click.option(
    "--servers",
    "-s",
    multiple=True,
    help="DNS servers to benchmark (repeatable; defaults to public resolvers).",
)
@click.option(
    "--type",
    "-t",
    "record_type",
    default="A",
    show_default=True,
    type=click.Choice(["A", "AAAA", "MX", "NS", "TXT"]),
    help="Record type to query.",
)
@click.option(
    "--queries",
    "-q",
    default=10,
    show_default=True,
    type=int,
    help="Number of queries per server.",
)
@click.option(
    "--parallel/--sequential",
    default=True,
    help="Run benchmarks in parallel (default) or sequentially.",
)
def benchmark_command(
    domain: str,
    servers: tuple[str, ...],
    record_type: str,
    queries: int,
    timeout_config: TimeoutConfig,
    *,
    parallel: bool,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Benchmark DNS server performance."""
    if not quiet:
        click.echo(f"Benchmarking DNS servers for {domain}...", err=True)

    servers_list: list[str] | None = list(servers) if servers else None
    total_servers: int = len(servers_list) if servers_list else 10

    pbar: tqdm[Never] | None = _make_pbar(total_servers, "Benchmarking servers", "server", quiet=quiet)
    progress_callback = None if quiet else partial(_on_progress, pbar)
    record_type_literal = cast(RecordType, record_type)
    results: list[BenchmarkResult] = benchmark_dns_servers(
        domain=domain,
        servers=servers_list,
        record_type=record_type_literal,
        queries=queries,
        parallel=parallel,
        progress_callback=progress_callback,
        timeout_config=timeout_config,
    )

    if pbar:
        pbar.close()

    return [
        {
            "server": benchmark_result["server"],
            "avg_ms": f"{benchmark_result['avg_response_time']:.2f}",
            "min_ms": f"{benchmark_result['min_response_time']:.2f}",
            "max_ms": f"{benchmark_result['max_response_time']:.2f}",
            "success_rate": f"{benchmark_result['success_rate']}%",
        }
        for benchmark_result in results
    ]


@dns_group.command(name="poisoning")
@common_cli_options(include_timeout=True)
@click.argument("domain", required=True)
@click.option(
    "--control-server",
    "-c",
    default="8.8.8.8",
    show_default=True,
    help="Trusted control server used as reference.",
)
@click.option(
    "--test-servers",
    "-t",
    multiple=True,
    help="Servers to test against the control.",
)
@click.option(
    "--type",
    "-T",
    "record_type",
    default="A",
    show_default=True,
    help="Record type to check.",
)
@click.option(
    "--additional-types",
    "-a",
    multiple=True,
    help="Extra record types to query on the control server.",
)
def poisoning_command(
    domain: str,
    control_server: str,
    test_servers: tuple[str, ...],
    record_type: str,
    additional_types: tuple[str, ...],
    timeout_config: TimeoutConfig,
) -> list[dict[str, Any]]:
    """Detect DNS poisoning, censorship, or CDN routing variations for a domain."""
    test_servers_list: list[str] | None = list(test_servers) if test_servers else None
    additional: list[str] | None = list(additional_types) if additional_types else None

    result: PoisoningCheckResult = check_dns_poisoning(
        domain,
        control_server,
        test_servers_list,
        record_type,
        additional,
        timeout_config=timeout_config,
    )

    return format_dns_poisoning(dict(result))


def _zone_rows_for(
    domain: str,
    timeout_config: TimeoutConfig,
    *,
    nameserver: str | None,
) -> list[dict[str, Any]]:
    """Build zone rows for one domain."""
    return zone_rows(check_zone(domain, nameserver=nameserver, timeout_config=timeout_config))


def _dnssec_rows_for(
    domain: str,
    timeout_config: TimeoutConfig,
    *,
    nameserver: str | None,
) -> list[dict[str, Any]]:
    """Build DNSSEC rows for one domain."""
    return dnssec_rows(check_dnssec(domain, nameserver=nameserver, timeout_config=timeout_config))


def _doh_rows_for(
    domain: str,
    timeout_config: TimeoutConfig,
    *,
    server: str | None,
    record_type: str,
) -> list[dict[str, Any]]:
    """Resolve one domain over DoH and build rows."""
    report = query_doh(domain, record_type, server=server, timeout_config=timeout_config)
    return doh_rows(report)


@dns_group.command(name="zone")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("domains", nargs=-1, required=True)
@click.option("--nameserver", "-n", help="Specific nameserver to use.")
def zone_command(
    domains: tuple[str, ...],
    nameserver: str | None,
    timeout_config: TimeoutConfig,
) -> list[dict[str, Any]]:
    """Show SOA, NS, address, MX and TXT records plus parent-zone info."""
    checker = partial(_zone_rows_for, nameserver=_nameserver(nameserver))
    groups = run_parallel(checker, domains, timeout_config)
    return [row for rows in groups for row in rows]


@dns_group.command(name="dnssec")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("domains", nargs=-1, required=True)
@click.option("--nameserver", "-n", help="Specific nameserver to use.")
def dnssec_command(
    domains: tuple[str, ...],
    nameserver: str | None,
    timeout_config: TimeoutConfig,
) -> list[dict[str, Any]]:
    """Check whether DNSKEY and DS records are published."""
    checker = partial(_dnssec_rows_for, nameserver=_nameserver(nameserver))
    groups = run_parallel(checker, domains, timeout_config)
    return [row for rows in groups for row in rows]


@dns_group.command(name="doh")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("domains", nargs=-1, required=True)
@click.option(
    "--server",
    "-s",
    default=None,
    help="DoH JSON endpoint URL (default: Cloudflare).",
)
@click.option(
    "--type",
    "-t",
    "record_type",
    default="A",
    show_default=True,
    help="DNS record type to query.",
)
def doh_command(
    domains: tuple[str, ...],
    server: str | None,
    record_type: str,
    timeout_config: TimeoutConfig,
) -> list[dict[str, Any]]:
    """Resolve names through a DNS-over-HTTPS JSON endpoint."""
    checker = partial(_doh_rows_for, server=server, record_type=record_type)
    groups = run_parallel(checker, domains, timeout_config)
    return [row for rows in groups for row in rows]


@dns_group.command(name="validate-email-format")
@common_cli_options(include_quiet=True)
@click.argument("emails", nargs=-1, required=True)
def validate_email_format_command(emails: tuple[str, ...]) -> list[dict[str, Any]]:
    """Validate email address syntax offline (no DNS or SMTP checks)."""
    reports = [validate_email_format(email) for email in emails]
    return [
        {
            "input": report["input"],
            "valid": "yes" if report["valid"] else "no",
            "local": report["local"] or "—",
            "domain": report["domain"] or "—",
            "ascii_domain": report["ascii_domain"] or "—",
            "issues": "; ".join(report["issues"]),
        }
        for report in reports
    ]


@dns_group.command(name="idn")
@common_cli_options(include_quiet=True)
@click.argument("names", nargs=-1, required=True)
def idn_command(names: tuple[str, ...]) -> list[dict[str, Any]]:
    """Convert domain names between Unicode and Punycode."""
    reports = [convert_idn(name) for name in names]
    return [
        {
            "input": report["input"],
            "unicode": report["unicode"] or "—",
            "ascii": report["ascii"] or "—",
            "changed": "yes" if report["changed"] else "no",
            "error": report["error"] or "",
        }
        for report in reports
    ]
