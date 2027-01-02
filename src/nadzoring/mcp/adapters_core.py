"""In-process domain adapters for DNS and network-base MCP tools."""

from __future__ import annotations

from collections.abc import Sequence
from functools import partial
from typing import Any, cast

from nadzoring.dns_lookup import RECORD_TYPES, check_dns, resolve_dns, reverse_dns, trace_dns
from nadzoring.dns_lookup.types import RecordType
from nadzoring.mcp.inputs_dns_network import (
    DnsCheckInput,
    DnsResolveInput,
    DnsReverseInput,
    DnsTraceInput,
    NetworkBaseConnectionsInput,
    NetworkBaseDomainInfoInput,
    NetworkBaseHttpPingInput,
    NetworkBaseInterfaceInput,
    NetworkBasePingInput,
    NetworkBasePortScanInput,
    NetworkBaseTcpPingInput,
    NetworkBaseTracerouteInput,
)
from nadzoring.mcp.port_spec import parse_port_spec
from nadzoring.mcp.runtime import ToolRuntime, timeout_from_input
from nadzoring.network_base.connections import get_connections
from nadzoring.network_base.domain_info import get_domain_info
from nadzoring.network_base.http_ping import http_ping
from nadzoring.network_base.interfaces import list_interfaces
from nadzoring.network_base.latency import measure_tcp_latency
from nadzoring.network_base.ping_address import ping_addr
from nadzoring.network_base.port_scanner import ScanConfig, ScanResult, scan_ports
from nadzoring.network_base.traceroute import traceroute
from nadzoring.utils.parallel import parallel_map, run_parallel
from nadzoring.utils.timeout import TimeoutConfig


def _expand_record_types(record_types: Sequence[str]) -> list[RecordType]:
    """Expand ALL and cast selected record types."""
    if "ALL" in record_types:
        return [cast(RecordType, item) for item in RECORD_TYPES if item != "PTR"]
    return [cast(RecordType, item) for item in record_types if item != "ALL"]


def _resolve_record(
    query: tuple[str, RecordType],
    timeout: TimeoutConfig,
    args: DnsResolveInput,
) -> tuple[str, str, Any]:
    """Resolve one domain and record type."""
    domain, record_type = query
    result = resolve_dns(
        domain=domain,
        record_type=record_type,
        nameserver=args.nameserver,
        include_ttl=args.show_ttl,
        timeout_config=timeout,
    )
    return domain, record_type, result


def dns_resolve(args: DnsResolveInput, runtime: ToolRuntime) -> list[dict[str, Any]]:
    """Resolve DNS records for each requested domain in-process."""
    timeout = timeout_from_input(args, runtime.config)
    types_to_query = _expand_record_types(args.record_types)
    queries = [(item_domain, record_type) for item_domain in args.domains for record_type in types_to_query]
    resolved = run_parallel(partial(_resolve_record, args=args), queries, timeout)
    records_by_domain: dict[str, dict[str, Any]] = {item_domain: {} for item_domain in args.domains}
    for resolved_domain, record_type, report in resolved:
        records_by_domain[resolved_domain][record_type] = report
    return [
        {"domain": requested_domain, "records": records_by_domain[requested_domain]}
        for requested_domain in args.domains
    ]


def _reverse_one(ip_address: str, args: DnsReverseInput) -> Any:
    """Reverse-resolve one address."""
    return reverse_dns(ip_address, args.nameserver)


def dns_reverse(args: DnsReverseInput, _runtime: ToolRuntime) -> list[Any]:
    """Reverse-resolve each IP address."""
    return parallel_map(partial(_reverse_one, args=args), args.ip_addresses)


def _check_domain(
    domain: str,
    timeout: TimeoutConfig,
    args: DnsCheckInput,
    types_to_check: list[RecordType],
) -> Any:
    """Run detailed DNS validation for one domain."""
    return check_dns(
        domain=domain,
        nameserver=args.nameserver,
        record_types=types_to_check,
        validate_mx=True,
        validate_txt=True,
        timeout_config=timeout,
    )


def dns_check(args: DnsCheckInput, runtime: ToolRuntime) -> list[Any]:
    """Run detailed DNS validation for each domain."""
    timeout = timeout_from_input(args, runtime.config)
    types_to_check = _expand_record_types(args.record_types)
    checker = partial(_check_domain, args=args, types_to_check=types_to_check)
    return run_parallel(checker, args.domains, timeout)


def dns_trace(args: DnsTraceInput, runtime: ToolRuntime) -> dict[str, Any]:
    """Trace the delegation chain for a domain."""
    return trace_dns(args.domain, args.nameserver, timeout_config=timeout_from_input(args, runtime.config))


def _ping_row(address: str) -> dict[str, Any]:
    """Ping one address and build its result row."""
    reachable = bool(ping_addr(address))
    return {"address": address, "reachable": reachable, "status": "up" if reachable else "down"}


def network_base_ping(args: NetworkBasePingInput, _runtime: ToolRuntime) -> list[dict[str, Any]]:
    """Ping each address and report reachability."""
    return parallel_map(_ping_row, args.addresses)


def _http_ping_one(url: str, timeout: TimeoutConfig, args: NetworkBaseHttpPingInput) -> Any:
    """Measure HTTP timing for one URL."""
    return http_ping(
        url,
        timeout_config=timeout,
        verify_ssl=not args.no_ssl_verify,
        follow_redirects=not args.no_redirects,
        include_headers=args.show_headers,
    )


def network_base_http_ping(args: NetworkBaseHttpPingInput, runtime: ToolRuntime) -> list[Any]:
    """Measure HTTP timing for each URL."""
    timeout = timeout_from_input(args, runtime.config)
    return run_parallel(partial(_http_ping_one, args=args), args.urls, timeout)


def _scan_payload(result: ScanResult, *, show_closed: bool) -> dict[str, Any]:
    """Convert one scan result into a filtered JSON-friendly mapping."""
    ports = sorted(result.results.values(), key=lambda item: item.port)
    if not show_closed:
        ports = [item for item in ports if item.state == "open"]
    return {
        "target": result.target,
        "target_ip": result.target_ip,
        "duration": result.duration,
        "open_ports": result.open_ports,
        "results": [
            {
                "port": item.port,
                "state": item.state,
                "service": item.service,
                "banner": item.banner,
                "response_time": item.response_time,
            }
            for item in ports
        ],
    }


def network_base_port_scan(args: NetworkBasePortScanInput, runtime: ToolRuntime) -> list[dict[str, Any]]:
    """Scan ports and return open results unless closed ports were requested."""
    custom_ports, port_range = parse_port_spec(args.mode, args.ports)
    config = ScanConfig(
        targets=list(args.targets),
        mode=args.mode,
        protocol=args.protocol,
        custom_ports=custom_ports,
        port_range=port_range,
        timeout_config=timeout_from_input(args, runtime.config),
        max_workers=args.workers,
        grab_banner=not args.no_banner,
    )
    return [_scan_payload(result, show_closed=args.show_closed) for result in scan_ports(config)]


def _tcp_ping_host(host: str, timeout: TimeoutConfig, args: NetworkBaseTcpPingInput) -> dict[str, Any]:
    """Measure TCP latency for one host."""
    report = measure_tcp_latency(host, port=args.port, samples=args.samples, timeout_config=timeout)
    return {"host": host, **report}


def network_base_tcp_ping(args: NetworkBaseTcpPingInput, runtime: ToolRuntime) -> list[dict[str, Any]]:
    """Measure TCP latency for each host."""
    timeout = timeout_from_input(args, runtime.config)
    return run_parallel(partial(_tcp_ping_host, args=args), args.hosts, timeout)


def _traceroute_row(target: str, args: NetworkBaseTracerouteInput) -> dict[str, Any]:
    """Trace the network path to one target."""
    return {
        "target": target,
        "hops": traceroute(
            target,
            max_hops=args.max_hops,
            per_hop_timeout=args.per_hop_timeout,
        ),
    }


def network_base_traceroute(args: NetworkBaseTracerouteInput, _runtime: ToolRuntime) -> list[dict[str, Any]]:
    """Trace the network path to each target."""
    return parallel_map(partial(_traceroute_row, args=args), args.targets)


def network_base_connections(args: NetworkBaseConnectionsInput, _runtime: ToolRuntime) -> list[Any]:
    """List local connections using the domain collector."""
    return get_connections(
        protocol=args.protocol,
        state_filter=args.state_filter,
        include_process=not args.no_process,
    )


def network_base_interface(_args: NetworkBaseInterfaceInput, _runtime: ToolRuntime) -> list[dict[str, Any]]:
    """List local network interfaces."""
    return list_interfaces()


def network_base_domain_info(args: NetworkBaseDomainInfoInput, _runtime: ToolRuntime) -> list[dict[str, Any]]:
    """Collect domain information for each domain."""
    return parallel_map(get_domain_info, args.domains)
