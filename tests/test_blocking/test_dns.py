"""Tests for DNS-layer blocking detection."""

from __future__ import annotations

from typing import Any

import dns.exception
import dns.resolver
import pytest
import requests

from nadzoring.blocking import dns as dns_module
from nadzoring.blocking.dns import (
    _classify_dns,
    _deduplicate,
    _doh_query,
    _empty_probe,
    _probe_with_resolver,
    _query_doh,
    _query_system,
    _query_type,
    _query_udp,
    _system_resolver,
    check_dns,
    is_sinkhole_ip,
)
from nadzoring.blocking.normalize import is_ip_address
from nadzoring.utils.timeout import OperationTimeoutError, TimeoutConfig


class FakeResolver:
    """Resolver double that records calls and returns configured answers."""

    def __init__(self, answers: dict[str, Any] | None = None, error: Exception | None = None) -> None:
        self.answers = answers or {}
        self.error = error
        self.nameservers: list[str] = []
        self.timeout: float | None = None
        self.lifetime: float | None = None
        self.calls: list[tuple[str, str, float | None]] = []

    def resolve(self, domain: str, record_type: str, lifetime: float | None = None) -> Any:
        self.calls.append((domain, record_type, lifetime))
        if self.error is not None:
            raise self.error
        value = self.answers.get(record_type, [])
        if isinstance(value, Exception):
            raise value
        return value


def probe(
    source: str = "system",
    records: list[str] | None = None,
    status: str = "ok",
    error: str | None = None,
    duration_ms: float | None = 1.0,
) -> dict[str, Any]:
    return {
        "source": source,
        "records": records or [],
        "status": status,
        "error": error,
        "duration_ms": duration_ms,
    }


def layer(status: str, reason: str, detail: str = "", confidence: str = "high") -> dict[str, Any]:
    return {
        "layer": "dns",
        "status": status,
        "reason": reason,
        "detail": detail,
        "error": detail if status in {"blocked", "error", "inconclusive"} else None,
        "confidence": confidence,
        "duration_ms": 1.0,
    }


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("0.0.0.0", True),
        ("127.0.0.1", True),
        ("10.1.2.3", True),
        ("78.17.32.5", True),
        ("109.70.27.10", True),
        ("::1", True),
        ("fc00::1", True),
        ("1.1.1.1", False),
        ("2606:4700:4700::1111", False),
        ("not-an-ip", False),
    ],
)
def test_is_sinkhole_ip(value, expected):
    assert is_sinkhole_ip(value) is expected


def test_empty_probe_and_deduplicate():
    assert _empty_probe("x")["status"] == "error"
    assert _deduplicate(["a", "b", "a"]) == ["a", "b"]


def test_query_type_success():
    resolver = FakeResolver({"A": ["192.0.2.1", "192.0.2.2."]})
    records, error = _query_type(resolver, "example.com", "A", 1.0)
    assert records == ["192.0.2.1", "192.0.2.2"]
    assert error is None


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (dns.resolver.NXDOMAIN(), "nxdomain"),
        (dns.resolver.NoAnswer(), "no_records"),
        (dns.exception.Timeout(), "timeout"),
        (dns.exception.DNSException("boom"), "error"),
    ],
)
def test_query_type_failures(error, expected):
    records, failure = _query_type(FakeResolver(error=error), "example.com", "A", 1.0)
    assert records == []
    assert failure == expected


def test_probe_with_resolver_success():
    resolver = FakeResolver({"A": ["192.0.2.1"], "AAAA": ["2001:db8::1"]})
    result = _probe_with_resolver("example.com", "system", resolver, TimeoutConfig(lifetime=1))
    assert result["status"] == "ok"
    assert result["records"] == ["192.0.2.1", "2001:db8::1"]
    assert result["duration_ms"] is not None


def test_probe_with_resolver_nxdomain_stops():
    resolver = FakeResolver({"A": dns.resolver.NXDOMAIN()})
    result = _probe_with_resolver("example.com", "system", resolver, TimeoutConfig(lifetime=1))
    assert result["status"] == "nxdomain"
    assert len(resolver.calls) == 1


def test_probe_with_resolver_timeout():
    resolver = FakeResolver({"A": dns.exception.Timeout(), "AAAA": dns.exception.Timeout()})
    result = _probe_with_resolver("example.com", "system", resolver, TimeoutConfig(lifetime=1))
    assert result["status"] == "timeout"


def test_probe_with_resolver_no_records():
    resolver = FakeResolver({"A": dns.resolver.NoAnswer(), "AAAA": dns.resolver.NoAnswer()})
    result = _probe_with_resolver("example.com", "system", resolver, TimeoutConfig(lifetime=1))
    assert result["status"] == "no_records"


def test_probe_with_resolver_partial_failure_keeps_records():
    resolver = FakeResolver({"A": ["192.0.2.1"], "AAAA": dns.exception.Timeout()})
    result = _probe_with_resolver("example.com", "system", resolver, TimeoutConfig(lifetime=1))
    assert result["status"] == "ok"
    assert result["records"] == ["192.0.2.1"]


def test_system_resolver_override(monkeypatch):
    created: list[FakeResolver] = []

    def factory(*args, **kwargs):
        resolver = FakeResolver()
        created.append(resolver)
        return resolver

    monkeypatch.setattr(dns_module.dns.resolver, "Resolver", factory)
    resolver = _system_resolver("1.1.1.1")
    assert resolver.nameservers == ["1.1.1.1"]
    resolver_without_override = _system_resolver(None)
    assert resolver_without_override.nameservers == []
    assert len(created) == 2


def test_query_system_sets_timeouts(monkeypatch):
    resolver = FakeResolver({"A": ["192.0.2.1"]})
    monkeypatch.setattr(dns_module.dns.resolver, "Resolver", lambda: resolver)
    result = _query_system("example.com", TimeoutConfig(connect=1, read=2, lifetime=3), None)
    assert result["records"] == ["192.0.2.1"]
    assert resolver.timeout == 2
    assert resolver.lifetime == 3


def test_query_udp_returns_first_success(monkeypatch):
    probes = [
        probe("udp:1.1.1.1", status="timeout", error="timeout"),
        probe("udp:8.8.8.8", ["192.0.2.1"]),
    ]
    monkeypatch.setattr(dns_module, "_probe_with_resolver", lambda *args: probes.pop(0))
    result = _query_udp("example.com", ("1.1.1.1", "8.8.8.8"), TimeoutConfig(lifetime=1))
    assert result["source"] == "udp:8.8.8.8"


def test_query_udp_returns_nxdomain(monkeypatch):
    monkeypatch.setattr(dns_module, "_probe_with_resolver", lambda *args: probe(status="nxdomain"))
    result = _query_udp("example.com", ("1.1.1.1",), TimeoutConfig(lifetime=1))
    assert result["status"] == "nxdomain"


def test_query_udp_all_fail(monkeypatch):
    monkeypatch.setattr(dns_module, "_probe_with_resolver", lambda *args: probe("udp:x", status="timeout"))
    result = _query_udp("example.com", ("1.1.1.1", "8.8.8.8"), TimeoutConfig(lifetime=1))
    assert result["source"] == "udp:x"


def test_doh_query_success(monkeypatch):
    response = type(
        "Response",
        (),
        {
            "raise_for_status": lambda self: None,
            "json": lambda self: {
                "Status": 0,
                "Answer": [
                    {"type": 1, "data": "192.0.2.1"},
                    {"type": 28, "data": "2001:db8::1"},
                    {"type": 5, "data": "alias.example.com"},
                    "not-a-dict",
                ],
            },
        },
    )()
    monkeypatch.setattr(dns_module.requests, "get", lambda *args, **kwargs: response)
    records, error = _doh_query("example.com", "A", "https://doh", TimeoutConfig(lifetime=1))
    assert records == ["192.0.2.1", "2001:db8::1"]
    assert error is None


@pytest.mark.parametrize(
    ("status", "expected"),
    [(3, "nxdomain"), (2, "error")],
)
def test_doh_query_status_codes(monkeypatch, status, expected):
    response = type("Response", (), {"raise_for_status": lambda self: None, "json": lambda self: {"Status": status}})()
    monkeypatch.setattr(dns_module.requests, "get", lambda *args, **kwargs: response)
    records, error = _doh_query("example.com", "A", "https://doh", TimeoutConfig(lifetime=1))
    assert records == []
    assert error == expected


def test_doh_query_no_answer(monkeypatch):
    response = type("Response", (), {"raise_for_status": lambda self: None, "json": lambda self: {"Status": 0}})()
    monkeypatch.setattr(dns_module.requests, "get", lambda *args, **kwargs: response)
    records, error = _doh_query("example.com", "A", "https://doh", TimeoutConfig(lifetime=1))
    assert records == []
    assert error == "no_records"


def test_doh_query_request_error(monkeypatch):
    def fail(*args, **kwargs):
        raise requests.ConnectionError("network")

    monkeypatch.setattr(dns_module.requests, "get", fail)
    records, error = _doh_query("example.com", "A", "https://doh", TimeoutConfig(lifetime=1))
    assert records == []
    assert error == "error"


def test_doh_query_json_error(monkeypatch):
    response = type(
        "Response",
        (),
        {"raise_for_status": lambda self: None, "json": lambda self: (_ for _ in ()).throw(ValueError("bad"))},
    )()
    monkeypatch.setattr(dns_module.requests, "get", lambda *args, **kwargs: response)
    records, error = _doh_query("example.com", "A", "https://doh", TimeoutConfig(lifetime=1))
    assert records == []
    assert error == "error"


def test_query_doh_success(monkeypatch):
    calls: list[tuple[str, str]] = []

    def fake_query(domain, record_type, endpoint, config):
        calls.append((record_type, endpoint))
        if record_type == "A":
            return ["192.0.2.1"], None
        return [], "no_records"

    monkeypatch.setattr(dns_module, "_doh_query", fake_query)
    result = _query_doh("example.com", TimeoutConfig(lifetime=1), "https://doh")
    assert result["status"] == "ok"
    assert result["records"] == ["192.0.2.1"]
    assert calls[0] == ("A", "https://doh")


def test_query_doh_falls_back(monkeypatch):
    calls: list[tuple[str, str]] = []

    def fake_query(domain, record_type, endpoint, config):
        calls.append((record_type, endpoint))
        if endpoint == "https://primary":
            return [], "error"
        if record_type == "A":
            return ["192.0.2.1"], None
        return [], "no_records"

    monkeypatch.setattr(dns_module, "_doh_query", fake_query)
    result = _query_doh("example.com", TimeoutConfig(lifetime=1), "https://primary")
    assert result["records"] == ["192.0.2.1"]
    assert calls[-1][1] == dns_module.FALLBACK_DOH_URL


def test_query_doh_nxdomain(monkeypatch):
    monkeypatch.setattr(dns_module, "_doh_query", lambda *args: ([], "nxdomain"))
    result = _query_doh("example.com", TimeoutConfig(lifetime=1), "https://doh")
    assert result["status"] == "nxdomain"


def test_query_doh_all_fail(monkeypatch):
    monkeypatch.setattr(dns_module, "_doh_query", lambda *args: ([], "error"))
    result = _query_doh("example.com", TimeoutConfig(lifetime=1), "https://doh")
    assert result["status"] == "error"


def test_query_doh_single_endpoint(monkeypatch):
    calls: list[str] = []

    def fake_query(domain, record_type, endpoint, config):
        calls.append(endpoint)
        return [], "error"

    monkeypatch.setattr(dns_module, "_doh_query", fake_query)
    _query_doh("example.com", TimeoutConfig(lifetime=1), dns_module.FALLBACK_DOH_URL)
    assert set(calls) == {dns_module.FALLBACK_DOH_URL}


def test_classify_dns_sinkhole():
    result = _classify_dns(
        probe(records=["78.17.32.5"]),
        probe("udp", ["1.1.1.1"]),
        probe("doh", ["1.1.1.1"]),
    )
    assert result["status"] == "blocked"
    assert result["reason"] == "dns_sinkhole"


def test_classify_dns_divergent():
    result = _classify_dns(
        probe(records=["1.1.1.1"]),
        probe("udp", ["8.8.8.8"]),
        probe("doh", ["8.8.8.8"]),
    )
    assert result["status"] == "suspicious"
    assert result["reason"] == "dns_divergent"


def test_classify_dns_consistent():
    result = _classify_dns(
        probe(records=["1.1.1.1"]),
        probe("udp", ["1.1.1.1"]),
        probe("doh", ["1.1.1.1"]),
    )
    assert result["status"] == "ok"
    assert result["reason"] == "dns_consistent"


def test_classify_dns_blocked():
    result = _classify_dns(
        probe(status="nxdomain", error="nxdomain"),
        probe("udp", ["1.1.1.1"]),
        probe("doh", ["1.1.1.1"]),
    )
    assert result["status"] == "blocked"
    assert result["reason"] == "dns_blocked"


def test_classify_dns_unverified():
    result = _classify_dns(
        probe(records=["1.1.1.1"]),
        probe("udp", status="error", error="error"),
        probe("doh", status="error", error="error"),
    )
    assert result["status"] == "inconclusive"
    assert result["reason"] == "dns_unverified"


def test_classify_dns_unresolvable():
    result = _classify_dns(
        probe(status="nxdomain", error="nxdomain"),
        probe("udp", status="error", error="error"),
        probe("doh", status="error", error="error"),
    )
    assert result["status"] == "inconclusive"
    assert result["reason"] == "dns_unresolvable"


def test_check_dns_empty_domain():
    result = check_dns("  ")
    assert result["layer"]["status"] == "error"
    assert result["layer"]["reason"] == "dns_invalid"


def test_check_dns_ip_literal():
    result = check_dns("192.0.2.1")
    assert result["system"]["source"] == "literal"
    assert result["transport_ips"] == ["192.0.2.1"]


def test_check_dns_timeout(monkeypatch):
    def fail(*args, **kwargs):
        raise OperationTimeoutError

    monkeypatch.setattr(dns_module, "_query_system", fail)
    result = check_dns("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["layer"]["status"] == "error"
    assert result["layer"]["reason"] == "dns_timeout"


def test_check_dns_normal(monkeypatch):
    monkeypatch.setattr(dns_module, "_query_system", lambda *args: probe(records=["1.1.1.1"]))
    monkeypatch.setattr(dns_module, "_query_udp", lambda *args: probe("udp", ["1.1.1.1"]))
    monkeypatch.setattr(dns_module, "_query_doh", lambda *args: probe("doh", ["1.1.1.1"]))
    result = check_dns("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["layer"]["status"] == "ok"
    assert result["transport_ips"] == ["1.1.1.1"]
    assert result["shared_ips"] == ["1.1.1.1"]


def test_check_dns_without_doh(monkeypatch):
    monkeypatch.setattr(dns_module, "_query_system", lambda *args: probe(status="nxdomain", error="nxdomain"))
    monkeypatch.setattr(dns_module, "_query_udp", lambda *args: probe("udp", ["1.1.1.1"]))
    result = check_dns("example.com", timeout_config=TimeoutConfig(lifetime=1), use_doh=False)
    assert result["doh"]["source"] == "doh:disabled"
    assert result["layer"]["reason"] == "dns_blocked"
    assert result["transport_ips"] == ["1.1.1.1"]


def test_check_dns_does_not_call_doh(monkeypatch):
    called = False

    def fake_doh(*args):
        nonlocal called
        called = True
        return probe("doh", ["192.0.2.1"])

    monkeypatch.setattr(dns_module, "_query_system", lambda *args: probe(records=["192.0.2.1"]))
    monkeypatch.setattr(dns_module, "_query_udp", lambda *args: probe("udp", ["192.0.2.1"]))
    monkeypatch.setattr(dns_module, "_query_doh", fake_doh)
    check_dns("example.com", timeout_config=TimeoutConfig(lifetime=1), use_doh=False)
    assert called is False


def test_check_dns_sinkhole_transport_uses_control(monkeypatch):
    monkeypatch.setattr(dns_module, "_query_system", lambda *args: probe(records=["0.0.0.0"]))
    monkeypatch.setattr(dns_module, "_query_udp", lambda *args: probe("udp", ["1.1.1.1"]))
    monkeypatch.setattr(dns_module, "_query_doh", lambda *args: probe("doh", ["1.1.1.1"]))
    result = check_dns("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["sinkhole_ips"] == ["0.0.0.0"]
    assert result["transport_ips"] == ["1.1.1.1"]


def test_is_ip_address_helper_used():
    assert is_ip_address("192.0.2.1")
