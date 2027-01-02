"""Tests for MCP domain adapters (DNS, network, HTTP, security, blocking and history)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from nadzoring.config import NadzoringConfig
from nadzoring.history import Observation, append_observation
from nadzoring.mcp import adapters_core as core
from nadzoring.mcp import adapters_web as web_adapters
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
from nadzoring.mcp.port_spec import parse_port_spec
from nadzoring.mcp.runtime import ToolRuntime
from nadzoring.network_base.port_scanner import PortResult, ScanResult


def _runtime(**overrides: Any) -> ToolRuntime:
    """Create a deterministic runtime."""
    config = NadzoringConfig(timeout=30.0, connect_timeout=3.0, read_timeout=7.0, **overrides)
    return ToolRuntime(config=config, allow_mutating=False)


def test_dns_adapters(monkeypatch):
    """DNS adapters expand record types and forward timeout/nameserver options."""
    resolve_calls: list[dict[str, Any]] = []

    def fake_resolve(**kwargs: Any) -> dict[str, Any]:
        resolve_calls.append(kwargs)
        return {"domain": kwargs["domain"], "record_type": kwargs["record_type"], "records": ["1.2.3.4"], "error": None}

    monkeypatch.setattr(core, "resolve_dns", fake_resolve)
    runtime = _runtime()
    result = core.dns_resolve(
        DnsResolveInput(
            domains=["example.com"],
            record_types=["A"],
            nameserver="9.9.9.9",
            show_ttl=True,
            timeout=12,
        ),
        runtime,
    )
    assert result == [
        {"domain": "example.com", "records": {"A": {"domain": "example.com", "record_type": "A", "records": ["1.2.3.4"], "error": None}}},
    ]
    assert resolve_calls[0]["nameserver"] == "9.9.9.9"
    assert resolve_calls[0]["include_ttl"] is True
    assert resolve_calls[0]["timeout_config"].lifetime == 12
    assert core._expand_record_types(["ALL"]) == [
        "A",
        "AAAA",
        "CNAME",
        "MX",
        "NS",
        "TXT",
        "SOA",
        "DNSKEY",
    ]
    assert core._expand_record_types(["A"]) == ["A"]

    reverse_calls: list[tuple[str, str | None]] = []
    monkeypatch.setattr(
        core,
        "reverse_dns",
        lambda ip, nameserver: reverse_calls.append((ip, nameserver)) or {"ip_address": ip, "hostname": "host"},
    )
    reverse_result = core.dns_reverse(DnsReverseInput(ip_addresses=["1.1.1.1"], nameserver="8.8.8.8"), runtime)
    assert reverse_result == [{"ip_address": "1.1.1.1", "hostname": "host"}]
    assert reverse_calls == [("1.1.1.1", "8.8.8.8")]

    check_calls: list[dict[str, Any]] = []

    def fake_check(**kwargs: Any) -> dict[str, Any]:
        check_calls.append(kwargs)
        return {"domain": kwargs["domain"], "records": {}, "errors": {}}

    monkeypatch.setattr(core, "check_dns", fake_check)
    checked = core.dns_check(DnsCheckInput(domains=["example.com"], record_types=["ALL"]), runtime)
    assert checked == [{"domain": "example.com", "records": {}, "errors": {}}]
    assert check_calls[0]["validate_mx"] is True
    assert check_calls[0]["validate_txt"] is True
    assert "PTR" not in check_calls[0]["record_types"]

    trace_calls: list[dict[str, Any]] = []

    def fake_trace(domain: str, nameserver: str | None, timeout_config: Any) -> dict[str, Any]:
        trace_calls.append({"domain": domain, "nameserver": nameserver, "timeout": timeout_config})
        return {"domain": domain, "hops": []}

    monkeypatch.setattr(core, "trace_dns", fake_trace)
    assert core.dns_trace(DnsTraceInput(domain="example.com", nameserver="1.1.1.1"), runtime) == {
        "domain": "example.com",
        "hops": [],
    }
    assert trace_calls[0]["nameserver"] == "1.1.1.1"


def test_network_adapters(monkeypatch):
    """Network adapters forward options and shape dataclass results."""
    monkeypatch.setattr(core, "ping_addr", lambda address: address == "1.1.1.1")
    pinged = core.network_base_ping(NetworkBasePingInput(addresses=["1.1.1.1", "2.2.2.2"]), _runtime())
    assert pinged == [
        {"address": "1.1.1.1", "reachable": True, "status": "up"},
        {"address": "2.2.2.2", "reachable": False, "status": "down"},
    ]

    ping_calls: list[dict[str, Any]] = []

    def fake_http_ping(url: str, **kwargs: Any) -> dict[str, Any]:
        ping_calls.append({"url": url, **kwargs})
        return {"url": url, "status_code": 200}

    monkeypatch.setattr(core, "http_ping", fake_http_ping)
    http_results = core.network_base_http_ping(
        NetworkBaseHttpPingInput(urls=["https://example.com"], no_ssl_verify=True, no_redirects=True, show_headers=True),
        _runtime(),
    )
    assert http_results == [{"url": "https://example.com", "status_code": 200}]
    assert ping_calls[0]["verify_ssl"] is False
    assert ping_calls[0]["follow_redirects"] is False
    assert ping_calls[0]["include_headers"] is True

    monkeypatch.setattr(
        core,
        "measure_tcp_latency",
        lambda host, **kwargs: {"status": "ok", "sent": kwargs["samples"], "port": kwargs["port"]},
    )
    tcp = core.network_base_tcp_ping(
        NetworkBaseTcpPingInput(hosts=["example.com"], port=8443, samples=2),
        _runtime(),
    )
    assert tcp == [{"host": "example.com", "status": "ok", "sent": 2, "port": 8443}]

    trace_calls: list[dict[str, Any]] = []
    monkeypatch.setattr(
        core,
        "traceroute",
        lambda target, **kwargs: trace_calls.append({"target": target, **kwargs}) or [{"hop": 1}],
    )
    traceroute = core.network_base_traceroute(
        NetworkBaseTracerouteInput(targets=["example.com"], max_hops=5, per_hop_timeout=1.5),
        _runtime(),
    )
    assert traceroute == [{"target": "example.com", "hops": [{"hop": 1}]}]
    assert trace_calls == [{"target": "example.com", "max_hops": 5, "per_hop_timeout": 1.5}]

    conn_calls: list[dict[str, Any]] = []
    monkeypatch.setattr(
        core,
        "get_connections",
        lambda **kwargs: conn_calls.append(kwargs) or [{"protocol": "tcp"}],
    )
    connections = core.network_base_connections(
        NetworkBaseConnectionsInput(protocol="tcp", state_filter="LISTEN", no_process=True),
        _runtime(),
    )
    assert connections == [{"protocol": "tcp"}]
    assert conn_calls == [{"protocol": "tcp", "state_filter": "LISTEN", "include_process": False}]

    monkeypatch.setattr(core, "list_interfaces", lambda: [{"name": "lo"}])
    assert core.network_base_interface(NetworkBaseInterfaceInput(), _runtime()) == [{"name": "lo"}]

    monkeypatch.setattr(core, "get_domain_info", lambda domain: {"domain": domain})
    assert core.network_base_domain_info(NetworkBaseDomainInfoInput(domains=["example.com"]), _runtime()) == [
        {"domain": "example.com"}
    ]


def test_parallel_mcp_adapters_preserve_order(monkeypatch):
    """Multi-target core and web adapters keep input order under parallel execution."""
    monkeypatch.setattr(
        core,
        "resolve_dns",
        lambda **kwargs: {
            "domain": kwargs["domain"],
            "record_type": kwargs["record_type"],
            "records": ["1.2.3.4"],
            "error": None,
        },
    )
    resolved = core.dns_resolve(
        DnsResolveInput(domains=["second.example", "first.example"], record_types=["A", "AAAA"]),
        _runtime(),
    )
    assert [item["domain"] for item in resolved] == ["second.example", "first.example"]
    assert list(resolved[0]["records"]) == ["A", "AAAA"]
    assert resolved[0]["records"]["A"]["domain"] == "second.example"

    monkeypatch.setattr(
        web_adapters,
        "http_status",
        lambda url, **kwargs: {"url": url, "status_code": 200},
    )
    statuses = web_adapters.http_status_tool(
        HttpStatusInput(urls=["https://second.example", "https://first.example"]),
        _runtime(),
    )
    assert [item["url"] for item in statuses] == ["https://second.example", "https://first.example"]


def _scan_result(*, closed: bool = True) -> ScanResult:
    """Build a synthetic scan result with open and closed ports."""
    start = datetime(2026, 1, 1, tzinfo=UTC)
    results = {
        443: PortResult(port=443, state="open", service="https", banner="nginx"),
        22: PortResult(port=22, state="closed", service="ssh"),
    }
    if not closed:
        results.pop(22)
    return ScanResult(target="example.com", target_ip="1.2.3.4", start_time=start, end_time=start + timedelta(seconds=2), results=results)


def test_port_scan_parsing_and_payloads(monkeypatch):
    """Port specification parsing, payload shaping and scan configuration work."""
    assert parse_port_spec("fast", "80") == (None, None)
    assert parse_port_spec("custom", None) == (None, None)
    assert parse_port_spec("custom", "10-20") == (None, (10, 20))
    assert parse_port_spec("custom", "443, 80,443") == ([443, 80], None)
    invalid_specs = {
        "1-2-3": "Port range must be",
        "10-5": "must not exceed",
        "0-5": "Port out of range",
        "70000": "Port out of range",
        "abc": "comma-separated integers",
    }
    for bad, message in invalid_specs.items():
        with pytest.raises(ValueError, match=message):
            parse_port_spec("custom", bad)
        with pytest.raises(ValidationError):
            NetworkBasePortScanInput.model_validate({"targets": ["127.0.0.1"], "mode": "custom", "ports": bad})
    valid_model = NetworkBasePortScanInput.model_validate({
        "targets": ["127.0.0.1"],
        "mode": "custom",
        "ports": "22,80",
    })
    assert valid_model.ports == "22,80"

    payload = core._scan_payload(_scan_result(), show_closed=False)
    assert payload["target"] == "example.com"
    assert payload["duration"] == 2.0
    assert payload["open_ports"] == [443]
    assert [item["port"] for item in payload["results"]] == [443]
    full_payload = core._scan_payload(_scan_result(), show_closed=True)
    assert [item["port"] for item in full_payload["results"]] == [22, 443]

    configs: list[Any] = []
    monkeypatch.setattr(core, "scan_ports", lambda config: configs.append(config) or [_scan_result()])
    result = core.network_base_port_scan(
        NetworkBasePortScanInput(
            targets=["example.com"],
            mode="custom",
            ports="22,443",
            protocol="udp",
            workers=7,
            no_banner=True,
        ),
        _runtime(),
    )
    assert configs[0].custom_ports == [22, 443]
    assert configs[0].port_range is None
    assert configs[0].mode == "custom"
    assert configs[0].protocol == "udp"
    assert configs[0].max_workers == 7
    assert configs[0].grab_banner is False
    assert result[0]["target"] == "example.com"


def test_http_adapters(monkeypatch):
    """HTTP adapters pass flags, timeouts and security-analysis branches."""
    calls: list[dict[str, Any]] = []

    def fake_status(url: str, **kwargs: Any) -> dict[str, Any]:
        calls.append({"url": url, **kwargs})
        return {"url": url, "status_code": 200}

    monkeypatch.setattr(web_adapters, "http_status", fake_status)
    statuses = web_adapters.http_status_tool(
        HttpStatusInput(urls=["https://example.com"], method="HEAD", no_redirects=True, no_verify=True),
        _runtime(),
    )
    assert statuses == [{"url": "https://example.com", "status_code": 200}]
    assert calls[0]["method"] == "HEAD"
    assert calls[0]["follow_redirects"] is False
    assert calls[0]["verify_ssl"] is False

    monkeypatch.setattr(web_adapters, "http_headers", lambda url, **kwargs: {"url": url, "headers": {}})
    monkeypatch.setattr(
        web_adapters,
        "check_http_security_headers",
        lambda url, **kwargs: {"url": url, "score": 10},
    )
    plain = web_adapters.http_headers_tool(HttpHeadersInput(urls=["https://example.com"]), _runtime())
    secured = web_adapters.http_headers_tool(
        HttpHeadersInput(urls=["https://example.com"], security=True, no_verify=True),
        _runtime(),
    )
    assert plain[0]["headers"] == {}
    assert secured[0]["score"] == 10

    monkeypatch.setattr(web_adapters, "http_methods", lambda url, **kwargs: {"url": url, "allow": ["GET"]})
    methods = web_adapters.http_methods_tool(HttpMethodsInput(urls=["https://example.com"]), _runtime())
    assert methods[0]["allow"] == ["GET"]

    tls_calls: list[dict[str, Any]] = []

    def fake_audit_tls(host: str, port: int, **kwargs: Any) -> dict[str, Any]:
        tls_calls.append({"host": host, "port": port, **kwargs})
        return {"host": host, "port": port, "status": "ok"}

    monkeypatch.setattr(web_adapters, "audit_tls", fake_audit_tls)
    tls = web_adapters.http_tls_tool(HttpTlsInput(host="example.com", port=8443), _runtime())
    assert tls == {"host": "example.com", "port": 8443, "status": "ok"}
    assert tls_calls[0]["policy"] is not None


def test_security_adapters(monkeypatch, tmp_path: Path):
    """Security adapters cover compact/full SSL results and subdomain options."""
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("www\n", encoding="utf-8")
    full_result: dict[str, Any] = {
        "domain": "example.com",
        "status": "ok",
        "remaining_days": 20,
        "expiry_date": "2026-12-31",
        "verification": True,
        "issuer": {"CN": "Issuer"},
        "subject": {"CN": "Subject"},
        "public_key": {"algorithm": "RSA", "curve": "P-256", "key_size": 2048},
        "domain_match": True,
        "protocols": {"supported": ["TLSv1.2", "TLSv1.3"], "has_outdated": False},
        "warning": "soon",
        "error": "none",
    }
    key_size_result: dict[str, Any] = {
        "domain": "example.com",
        "public_key": {"algorithm": "RSA", "key_size": 2048},
    }
    minimal_result: dict[str, Any] = {"domain": "example.com"}
    ssl_calls: list[dict[str, Any]] = []

    def fake_safe(domain: str, days_before: int, **kwargs: Any) -> dict[str, Any]:
        ssl_calls.append({"kind": "safe", "domain": domain, "days": days_before, **kwargs})
        if domain == "key.example":
            return key_size_result
        if domain == "minimal.example":
            return minimal_result
        return full_result

    def fake_fallback(domain: str, days_before: int, **kwargs: Any) -> dict[str, Any]:
        ssl_calls.append({"kind": "fallback", "domain": domain, "days": days_before, **kwargs})
        return full_result

    monkeypatch.setattr(web_adapters, "check_ssl_certificate_safe", fake_safe)
    monkeypatch.setattr(web_adapters, "check_ssl_expiry_with_fallback", fake_fallback)
    compact = web_adapters.security_check_ssl(
        SecurityCheckSslInput(domains=["example.com", "key.example", "minimal.example"]),
        _runtime(),
    )
    assert compact[0]["issuer_cn"] == "Issuer"
    assert compact[0]["key"] == "RSA/P-256"
    assert compact[0]["protocols_supported"] == "TLSv1.2, TLSv1.3"
    assert compact[0]["warning"] == "soon"
    assert compact[0]["error"] == "none"
    assert compact[1]["key"] == "RSA/2048"
    assert "key" not in compact[2]
    assert "issuer_cn" in compact[2]
    full = web_adapters.security_check_ssl(
        SecurityCheckSslInput(domains=["example.com"], no_verify=True, full=True),
        _runtime(),
    )
    assert full == [full_result]
    assert ssl_calls[-1]["kind"] == "fallback"

    monkeypatch.setattr(
        web_adapters,
        "check_http_security_headers",
        lambda url, **kwargs: {"url": url, "score": 80},
    )
    headers = web_adapters.security_check_headers(
        SecurityCheckHeadersInput(urls=["https://example.com"], no_verify=True),
        _runtime(),
    )
    assert headers == [{"url": "https://example.com", "score": 80}]

    monkeypatch.setattr(web_adapters, "check_email_security", lambda domain: {"domain": domain})
    assert web_adapters.security_check_email(SecurityCheckEmailInput(domains=["example.com"]), _runtime()) == [
        {"domain": "example.com"}
    ]

    sub_calls: list[dict[str, Any]] = []
    monkeypatch.setattr(
        web_adapters,
        "scan_subdomains",
        lambda domain, **kwargs: sub_calls.append({"domain": domain, **kwargs}) or [{"subdomain": "www.example.com"}],
    )
    bruteforce = web_adapters.security_subdomains(
        SecuritySubdomainsInput(domain="example.com", wordlist=str(wordlist), threads=5),
        _runtime(),
    )
    ct_only = web_adapters.security_subdomains(
        SecuritySubdomainsInput(domain="example.com", no_bruteforce=True),
        _runtime(),
    )
    assert bruteforce == [{"subdomain": "www.example.com"}]
    assert sub_calls[0]["wordlist_path"] == str(wordlist)
    assert sub_calls[1]["wordlist_path"] == ""
    assert ct_only == [{"subdomain": "www.example.com"}]


def test_blocking_adapters(monkeypatch):
    """Blocking adapters map diagnose arguments, summary rows and verdict layers."""
    report = {
        "target": "example.com",
        "host": "example.com",
        "port": 443,
        "verdict": "blocked",
        "reason": "dns_blocked",
        "detail": "detail",
        "confidence": "high",
        "layers": [
            {"layer": "dns", "status": "ok"},
            {"layer": "tcp", "status": "blocked"},
        ],
    }
    calls: list[dict[str, Any]] = []

    def fake_diagnose(target: str, **kwargs: Any) -> dict[str, Any]:
        calls.append({"target": target, **kwargs})
        return report

    monkeypatch.setattr(web_adapters, "diagnose", fake_diagnose)
    monkeypatch.setattr(
        web_adapters,
        "report_to_rows",
        lambda value, include_layers=True: [{"target": value["target"], "status": "blocked", "include": include_layers}],
    )
    checked = web_adapters.block_check(
        BlockCheckInput(
            targets=["example.com"],
            port=8443,
            no_http=True,
            no_quic=True,
            check_registry_layer=True,
            control_resolvers=["9.9.9.9"],
            no_doh=True,
            sni_control="neutral.example",
            summary_only=True,
        ),
        _runtime(),
    )
    assert checked == [{"target": "example.com", "status": "blocked", "include": False}]
    assert calls[0]["port"] == 8443
    assert calls[0]["check_http_layer"] is False
    assert calls[0]["check_quic_layer"] is False
    assert calls[0]["check_registry_layer"] is True
    assert calls[0]["use_doh"] is False
    assert calls[0]["control_resolvers"] == ("9.9.9.9",)
    assert calls[0]["control_sni"] == "neutral.example"

    full_reports = web_adapters.block_check(BlockCheckInput(targets=["example.com"]), _runtime())
    assert full_reports == [report]
    assert calls[-1]["control_resolvers"] == ("1.1.1.1", "8.8.8.8", "9.9.9.9")
    assert calls[-1]["use_doh"] is True
    assert calls[-1]["check_http_layer"] is True
    assert calls[-1]["check_quic_layer"] is True

    statuses = web_adapters.block_status(
        BlockStatusInput(targets=["example.com"], check_registry_layer=True),
        _runtime(),
    )
    assert statuses == [
        {
            "target": "example.com",
            "verdict": "blocked",
            "status": "blocked",
            "blocked_layer": "tcp",
            "reason": "dns_blocked",
            "confidence": "high",
            "detail": "detail",
        }
    ]
    assert calls[-1]["control_resolvers"] == ("1.1.1.1", "8.8.8.8", "9.9.9.9")
    assert calls[-1]["check_registry_layer"] is True

    monkeypatch.setattr(
        web_adapters,
        "diagnose",
        lambda target, **kwargs: {**report, "layers": [{"layer": "dns", "status": "ok"}]},
    )
    unblocked = web_adapters.block_status(
        BlockStatusInput(targets=["example.com"], control_resolvers=["8.8.4.4"]),
        _runtime(),
    )
    assert unblocked[0]["blocked_layer"] == "none"


def test_blocking_adapters_run_targets_concurrently(monkeypatch):
    """Multiple targets run concurrently while results keep request order."""
    calls: list[str] = []

    def fake_diagnose(target: str, **kwargs: Any) -> dict[str, Any]:
        calls.append(target)
        return {
            "target": target,
            "host": target,
            "port": 443,
            "verdict": "not_blocked",
            "reason": "tls_ok",
            "detail": "ok",
            "confidence": "high",
            "layers": [{"layer": "tls", "status": "ok", "duration_ms": 0.0}],
        }

    monkeypatch.setattr(web_adapters, "diagnose", fake_diagnose)
    reports = web_adapters.block_check(BlockCheckInput(targets=["first.example", "second.example"]), _runtime())
    assert [report["target"] for report in reports] == ["first.example", "second.example"]
    assert sorted(calls) == ["first.example", "second.example"]

    statuses = web_adapters.block_status(BlockStatusInput(targets=["first.example", "second.example"]), _runtime())
    assert [row["target"] for row in statuses] == ["first.example", "second.example"]
    assert [row["blocked_layer"] for row in statuses] == ["none", "none"]


def test_history_adapters(tmp_path: Path):
    """History adapters load, filter and format stored observations."""
    path = tmp_path / "history.jsonl"
    for index, latency in enumerate((10.0, 20.0, 30.0)):
        append_observation(
            Observation(
                timestamp=(datetime.now(UTC) - timedelta(minutes=3 - index)).isoformat(),
                kind="http",
                target="example.com",
                status="ok",
                latency_ms=latency,
            ),
            path,
        )
    append_observation(
        Observation(
            timestamp=datetime.now(UTC).isoformat(),
            kind="dns",
            target="other.example",
            status="down",
            latency_ms=None,
        ),
        path,
    )
    runtime = _runtime()
    shown = web_adapters.history_show(HistoryShowInput(file=str(path), kind="http", target="example.com", limit=2), runtime)
    assert len(shown) == 2
    assert shown[-1]["latency_ms"] == 30.0
    summary = web_adapters.history_summary_tool(
        HistorySummaryInput(file=str(path), hours=24, kind="http", target="example.com"),
        runtime,
    )
    assert summary[0]["samples"] == 3
    latency_trend = web_adapters.history_trend_tool(
        HistoryTrendInput(file=str(path), kind="http", metric="latency"),
        runtime,
    )
    assert latency_trend[0]["metric"] == "latency_ms"
    success_trend = web_adapters.history_trend_tool(
        HistoryTrendInput(file=str(path), metric="success"),
        runtime,
    )
    assert success_trend[0]["metric"] == "success"


def test_isitup_adapter_read_only_branches(tmp_path: Path, monkeypatch):
    """Availability adapter reads history lazily without recording observations."""
    report = {
        "target": "https://example.com",
        "status": "up",
        "status_code": 200,
        "latency_ms": 12.5,
        "resolved_ip": "1.2.3.4",
        "scheme": "https",
        "error": None,
    }
    monkeypatch.setattr(web_adapters, "check_availability", lambda target, **kwargs: report)
    history_calls: list[Any] = []
    monkeypatch.setattr(
        web_adapters,
        "load_history",
        lambda destination: history_calls.append(destination) or [{"target": "https://example.com"}],
    )
    monkeypatch.setattr(
        web_adapters,
        "availability_history",
        lambda target, records, *, hours: {"samples": len(records), "uptime_pct": 50.0},
    )
    runtime = _runtime()
    no_history = web_adapters.isitup_is_down(
        IsitupIsDownInput(targets=["https://example.com"], no_history=True),
        runtime,
    )
    assert history_calls == []
    assert no_history[0]["uptime_pct"] is None
    assert no_history[0]["observations"] == 0

    explicit_file = tmp_path / "history.jsonl"
    explicit = web_adapters.isitup_is_down(
        IsitupIsDownInput(targets=["https://example.com"], history_file=str(explicit_file)),
        runtime,
    )
    assert history_calls[-1] == str(explicit_file)
    assert explicit[0]["uptime_pct"] == 50.0
    assert explicit[0]["observations"] == 1

    config_runtime = ToolRuntime(
        config=NadzoringConfig(history_file=str(tmp_path / "configured.jsonl")),
        allow_mutating=False,
    )
    web_adapters.isitup_is_down(IsitupIsDownInput(targets=["https://example.com"]), config_runtime)
    assert history_calls[-1] == str(tmp_path / "configured.jsonl")

    default_path = tmp_path / "default.jsonl"
    monkeypatch.setattr(web_adapters, "default_history_path", lambda: default_path)
    web_adapters.isitup_is_down(IsitupIsDownInput(targets=["https://example.com"]), _runtime())
    assert history_calls[-1] == default_path
