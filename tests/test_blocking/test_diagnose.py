"""Tests for the layered diagnosis orchestrator."""

from __future__ import annotations

from importlib import import_module
from typing import Any

import pytest

diagnose_module = import_module("nadzoring.blocking.diagnose")
from nadzoring.blocking.diagnose import (
    _application_verdict,
    _combine_details,
    _core_verdict,
    _fallback_verdict,
    _find,
    _http_outcome,
    _skipped,
    _summary_status,
    _tls_outcome,
    _verdict,
    diagnose,
    diagnose_many,
    provider_row,
    report_to_rows,
)
from nadzoring.utils.timeout import TimeoutConfig


def layer(
    name: str,
    status: str,
    reason: str,
    *,
    detail: str = "detail",
    confidence: str = "high",
    duration_ms: float | None = 1.0,
) -> dict[str, Any]:
    return {
        "layer": name,
        "status": status,
        "reason": reason,
        "detail": detail,
        "error": detail if status in {"blocked", "error", "inconclusive"} else None,
        "confidence": confidence,
        "duration_ms": duration_ms,
    }


def dns_report(status: str, reason: str, transport: list[str] | None = None) -> dict[str, Any]:
    return {"layer": layer("dns", status, reason), "transport_ips": transport or []}


def tcp_report(status: str, reason: str, attempts: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {
        "layer": layer("tcp", status, reason),
        "target": "example.com",
        "port": 443,
        "addresses": ["192.0.2.1"],
        "attempts": attempts
        or [
            {
                "address": "192.0.2.1",
                "port": 443,
                "status": "connected" if status == "ok" else "timeout",
                "duration_ms": 1.0,
                "error": None,
            }
        ],
    }


def tls_report(status: str, reason: str, *, mismatch: bool = False) -> dict[str, Any]:
    return {
        "layer": layer("tls", status, reason),
        "target": "example.com",
        "port": 443,
        "with_sni": [],
        "without_sni": [],
        "certificate_mismatch": mismatch,
    }


def http_report(status: str, reason: str) -> dict[str, Any]:
    return {"layer": layer("http", status, reason), "target": "example.com", "https": {}, "http": {}}


def quic_report(status: str, reason: str) -> dict[str, Any]:
    return {"layer": layer("quic", status, reason), "target": "example.com", "port": 443, "attempts": []}


def registry_report(status: str, reason: str) -> dict[str, Any]:
    return {
        "layer": layer("registry", status, reason),
        "domain": "example.com",
        "listed": status == "listed",
        "dpi_listed": False,
        "matched": [],
        "source": "mirror",
        "official": False,
        "checked_domains": 1,
        "error": None,
    }


def test_skipped_and_find():
    skipped = _skipped("tls", "tls_skipped", "why")
    assert skipped["status"] == "skipped"
    layers = [skipped, layer("dns", "ok", "dns_ok")]
    assert _find(layers, "dns") is layers[1]
    assert _find(layers, "http") is None


@pytest.mark.parametrize(
    ("verdict", "expected"),
    [
        ("not_blocked", "ok"),
        ("registry_listed", "listed"),
        ("dns_divergent", "suspicious"),
        ("tls_intercepted", "suspicious"),
        ("partial_block", "suspicious"),
        ("inconclusive", "inconclusive"),
        ("error", "error"),
        ("network_down", "error"),
        ("dns_blocked", "blocked"),
        ("ip_blocked", "blocked"),
        ("tls_sni_blocked", "blocked"),
        ("tls_failed", "blocked"),
        ("http_blockpage", "blocked"),
        ("http_legal_block", "blocked"),
    ],
)
def test_summary_status(verdict, expected):
    assert _summary_status(verdict) == expected


def test_combine_details():
    primary = layer("tls", "blocked", "tls_sni_filter", detail="primary")
    details = _combine_details(
        primary,
        [
            primary,
            layer("dns", "ok", "dns_ok"),
            layer("http", "skipped", "http_skipped"),
        ],
    )
    assert details.startswith("primary")
    assert "dns: ok (dns_ok)" in details
    assert "http" not in details


def test_tls_outcome():
    assert _tls_outcome(layer("tls", "blocked", "tls_sni_filter"))[0] == "tls_sni_blocked"
    assert _tls_outcome(layer("tls", "blocked", "tls_handshake_failed"))[0] == "tls_failed"
    assert _tls_outcome(layer("tls", "suspicious", "tls_certificate_mismatch"))[0] == "tls_intercepted"
    assert _tls_outcome(layer("tls", "ok", "tls_ok")) is None


def test_http_outcome():
    assert _http_outcome(None) is None
    assert _http_outcome(layer("http", "ok", "http_ok")) is None
    legal = _http_outcome(layer("http", "blocked", "http_legal_block"))
    assert legal is not None and legal[0] == "http_legal_block"
    blocked = _http_outcome(layer("http", "blocked", "http_blockpage"))
    assert blocked is not None and blocked[0] == "http_blockpage"


def test_core_verdict_network():
    result = _core_verdict(
        [layer("network", "blocked", "network_unreachable"), layer("dns", "ok", "dns_ok")],
        dns_blocked=False,
    )
    assert result is not None
    assert result[0] == "network_down"


def test_core_verdict_tcp():
    result = _core_verdict([layer("tcp", "blocked", "tcp_filtered")], dns_blocked=True)
    assert result is not None
    assert result[0] == "ip_blocked"


def test_core_verdict_dns():
    result = _core_verdict([layer("dns", "blocked", "dns_blocked")], dns_blocked=True)
    assert result is not None
    assert result[0] == "dns_blocked"


def test_core_verdict_none():
    assert _core_verdict([layer("dns", "ok", "dns_ok")], dns_blocked=False) is None


def test_application_verdict_tls():
    result = _application_verdict([layer("tls", "blocked", "tls_sni_filter")], transport_ok=True)
    assert result is not None
    assert result[0] == "tls_sni_blocked"


def test_application_verdict_http():
    result = _application_verdict([layer("http", "blocked", "http_blockpage")], transport_ok=True)
    assert result is not None
    assert result[0] == "http_blockpage"


def test_application_verdict_quic():
    result = _application_verdict([layer("quic", "suspicious", "quic_timeout")], transport_ok=True)
    assert result is not None
    assert result[0] == "partial_block"


def test_application_verdict_dns_divergent():
    result = _application_verdict([layer("dns", "suspicious", "dns_divergent")], transport_ok=True)
    assert result is not None
    assert result[0] == "dns_divergent"


def test_application_verdict_registry():
    result = _application_verdict([layer("registry", "listed", "registry_listed")], transport_ok=True)
    assert result is not None
    assert result[0] == "registry_listed"


def test_application_verdict_none():
    assert _application_verdict([layer("dns", "ok", "dns_ok")], transport_ok=True) is None


def test_fallback_verdict_transport_ok():
    result = _fallback_verdict([layer("dns", "ok", "dns_ok")], transport_ok=True)
    assert result[0] == "not_blocked"


def test_fallback_verdict_http_ok():
    result = _fallback_verdict([layer("http", "ok", "http_ok")], transport_ok=False)
    assert result[0] == "not_blocked"


def test_fallback_verdict_suspicious():
    result = _fallback_verdict([layer("dns", "suspicious", "dns_divergent")], transport_ok=False)
    assert result[0] == "inconclusive"


def test_fallback_verdict_all_ok():
    result = _fallback_verdict([layer("dns", "ok", "dns_ok")], transport_ok=False)
    assert result[0] == "not_blocked"
    assert result[2] == "medium"


def test_fallback_verdict_other():
    result = _fallback_verdict([layer("dns", "error", "dns_error")], transport_ok=False)
    assert result[0] == "inconclusive"


def test_verdict_prefers_core():
    result = _verdict([layer("tcp", "blocked", "tcp_filtered")], dns_blocked=True, transport_ok=False)
    assert result[0] == "ip_blocked"


def test_verdict_prefers_application():
    result = _verdict(
        [layer("dns", "ok", "dns_ok"), layer("tls", "blocked", "tls_sni_filter")],
        dns_blocked=False,
        transport_ok=True,
    )
    assert result[0] == "tls_sni_blocked"


def test_verdict_falls_back():
    result = _verdict([layer("dns", "ok", "dns_ok")], dns_blocked=False, transport_ok=True)
    assert result[0] == "not_blocked"


def test_diagnose_invalid_target():
    result = diagnose("")
    assert result["verdict"] == "error"
    assert result["reason"] == "invalid_target"


def test_diagnose_full_flow(monkeypatch):
    monkeypatch.setattr(diagnose_module, "check_dns", lambda *args, **kwargs: dns_report("ok", "dns_ok", ["192.0.2.1"]))
    monkeypatch.setattr(diagnose_module, "check_tcp", lambda *args, **kwargs: tcp_report("ok", "tcp_connected"))
    monkeypatch.setattr(diagnose_module, "check_tls", lambda *args, **kwargs: tls_report("ok", "tls_ok"))
    monkeypatch.setattr(diagnose_module, "check_http", lambda *args, **kwargs: http_report("ok", "http_ok"))
    monkeypatch.setattr(diagnose_module, "check_quic", lambda *args, **kwargs: quic_report("ok", "quic_reachable"))
    monkeypatch.setattr(
        diagnose_module,
        "check_registry",
        lambda *args, **kwargs: registry_report("ok", "registry_not_listed"),
    )
    result = diagnose(
        "example.com",
        timeout_config=TimeoutConfig(lifetime=1),
        check_registry_layer=True,
    )
    assert result["verdict"] == "not_blocked"
    assert [item["layer"] for item in result["layers"]] == ["dns", "tcp", "tls", "http", "quic", "registry"]


def test_diagnose_dns_only_block(monkeypatch):
    monkeypatch.setattr(
        diagnose_module,
        "check_dns",
        lambda *args, **kwargs: dns_report("blocked", "dns_blocked", ["198.51.100.1"]),
    )
    monkeypatch.setattr(diagnose_module, "check_tcp", lambda *args, **kwargs: tcp_report("ok", "tcp_connected"))
    monkeypatch.setattr(diagnose_module, "check_tls", lambda *args, **kwargs: tls_report("ok", "tls_ok"))
    monkeypatch.setattr(diagnose_module, "check_http", lambda *args, **kwargs: http_report("ok", "http_ok"))
    monkeypatch.setattr(diagnose_module, "check_quic", lambda *args, **kwargs: quic_report("ok", "quic_reachable"))
    result = diagnose("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["verdict"] == "dns_blocked"


def test_diagnose_ip_block(monkeypatch):
    monkeypatch.setattr(diagnose_module, "check_dns", lambda *args, **kwargs: dns_report("ok", "dns_ok", ["192.0.2.1"]))
    monkeypatch.setattr(
        diagnose_module,
        "check_tcp",
        lambda *args, **kwargs: tcp_report("blocked", "tcp_filtered"),
    )
    result = diagnose("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["verdict"] == "ip_blocked"
    assert any(item["status"] == "skipped" for item in result["layers"])


def test_diagnose_tls_sni_block(monkeypatch):
    monkeypatch.setattr(diagnose_module, "check_dns", lambda *args, **kwargs: dns_report("ok", "dns_ok", ["192.0.2.1"]))
    monkeypatch.setattr(diagnose_module, "check_tcp", lambda *args, **kwargs: tcp_report("ok", "tcp_connected"))
    monkeypatch.setattr(
        diagnose_module,
        "check_tls",
        lambda *args, **kwargs: tls_report("blocked", "tls_sni_filter"),
    )
    monkeypatch.setattr(diagnose_module, "check_http", lambda *args, **kwargs: http_report("ok", "http_ok"))
    monkeypatch.setattr(diagnose_module, "check_quic", lambda *args, **kwargs: quic_report("ok", "quic_reachable"))
    result = diagnose("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["verdict"] == "tls_sni_blocked"


def test_diagnose_http_blockpage(monkeypatch):
    monkeypatch.setattr(diagnose_module, "check_dns", lambda *args, **kwargs: dns_report("ok", "dns_ok", ["192.0.2.1"]))
    monkeypatch.setattr(diagnose_module, "check_tcp", lambda *args, **kwargs: tcp_report("ok", "tcp_connected"))
    monkeypatch.setattr(diagnose_module, "check_tls", lambda *args, **kwargs: tls_report("ok", "tls_ok"))
    monkeypatch.setattr(
        diagnose_module,
        "check_http",
        lambda *args, **kwargs: http_report("blocked", "http_blockpage"),
    )
    monkeypatch.setattr(diagnose_module, "check_quic", lambda *args, **kwargs: quic_report("ok", "quic_reachable"))
    result = diagnose("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["verdict"] == "http_blockpage"


def test_diagnose_http_legal_block(monkeypatch):
    monkeypatch.setattr(diagnose_module, "check_dns", lambda *args, **kwargs: dns_report("ok", "dns_ok", ["192.0.2.1"]))
    monkeypatch.setattr(diagnose_module, "check_tcp", lambda *args, **kwargs: tcp_report("ok", "tcp_connected"))
    monkeypatch.setattr(diagnose_module, "check_tls", lambda *args, **kwargs: tls_report("ok", "tls_ok"))
    monkeypatch.setattr(
        diagnose_module,
        "check_http",
        lambda *args, **kwargs: http_report("blocked", "http_legal_block"),
    )
    monkeypatch.setattr(diagnose_module, "check_quic", lambda *args, **kwargs: quic_report("ok", "quic_reachable"))
    result = diagnose("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["verdict"] == "http_legal_block"


def test_diagnose_quic_partial_block(monkeypatch):
    monkeypatch.setattr(diagnose_module, "check_dns", lambda *args, **kwargs: dns_report("ok", "dns_ok", ["192.0.2.1"]))
    monkeypatch.setattr(diagnose_module, "check_tcp", lambda *args, **kwargs: tcp_report("ok", "tcp_connected"))
    monkeypatch.setattr(diagnose_module, "check_tls", lambda *args, **kwargs: tls_report("ok", "tls_ok"))
    monkeypatch.setattr(diagnose_module, "check_http", lambda *args, **kwargs: http_report("ok", "http_ok"))
    monkeypatch.setattr(diagnose_module, "check_quic", lambda *args, **kwargs: quic_report("suspicious", "quic_timeout"))
    result = diagnose("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["verdict"] == "partial_block"


def test_diagnose_registry_listed(monkeypatch):
    monkeypatch.setattr(diagnose_module, "check_dns", lambda *args, **kwargs: dns_report("ok", "dns_ok", ["192.0.2.1"]))
    monkeypatch.setattr(diagnose_module, "check_tcp", lambda *args, **kwargs: tcp_report("ok", "tcp_connected"))
    monkeypatch.setattr(diagnose_module, "check_tls", lambda *args, **kwargs: tls_report("ok", "tls_ok"))
    monkeypatch.setattr(diagnose_module, "check_http", lambda *args, **kwargs: http_report("ok", "http_ok"))
    monkeypatch.setattr(diagnose_module, "check_quic", lambda *args, **kwargs: quic_report("ok", "quic_reachable"))
    monkeypatch.setattr(
        diagnose_module,
        "check_registry",
        lambda *args, **kwargs: registry_report("listed", "registry_listed"),
    )
    result = diagnose(
        "example.com",
        timeout_config=TimeoutConfig(lifetime=1),
        check_registry_layer=True,
    )
    assert result["verdict"] == "registry_listed"


def test_diagnose_no_addresses_network_ok(monkeypatch):
    monkeypatch.setattr(diagnose_module, "check_dns", lambda *args, **kwargs: dns_report("blocked", "dns_blocked"))
    monkeypatch.setattr(diagnose_module, "resolve_addresses", lambda *args: [])

    def fake_tcp(target, port, **kwargs):
        if target == "1.1.1.1":
            return tcp_report("ok", "tcp_connected")
        return tcp_report("error", "tcp_no_addresses", [])

    monkeypatch.setattr(diagnose_module, "check_tcp", fake_tcp)
    result = diagnose("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["verdict"] == "dns_blocked"
    assert any(item["layer"] == "network" and item["status"] == "ok" for item in result["layers"])


def test_diagnose_no_addresses_network_blocked(monkeypatch):
    monkeypatch.setattr(diagnose_module, "check_dns", lambda *args, **kwargs: dns_report("blocked", "dns_blocked"))
    monkeypatch.setattr(diagnose_module, "resolve_addresses", lambda *args: [])
    monkeypatch.setattr(
        diagnose_module,
        "check_tcp",
        lambda *args, **kwargs: tcp_report("blocked", "tcp_filtered", []),
    )
    result = diagnose("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["verdict"] == "network_down"


def test_diagnose_no_addresses_network_error(monkeypatch):
    monkeypatch.setattr(diagnose_module, "check_dns", lambda *args, **kwargs: dns_report("blocked", "dns_blocked"))
    monkeypatch.setattr(diagnose_module, "resolve_addresses", lambda *args: [])
    monkeypatch.setattr(
        diagnose_module,
        "check_tcp",
        lambda *args, **kwargs: tcp_report("error", "tcp_error", []),
    )
    result = diagnose("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["verdict"] == "network_down"


def test_diagnose_skips_http_and_quic(monkeypatch):
    monkeypatch.setattr(diagnose_module, "check_dns", lambda *args, **kwargs: dns_report("ok", "dns_ok", ["192.0.2.1"]))
    monkeypatch.setattr(diagnose_module, "check_tcp", lambda *args, **kwargs: tcp_report("ok", "tcp_connected"))
    monkeypatch.setattr(diagnose_module, "check_tls", lambda *args, **kwargs: tls_report("ok", "tls_ok"))
    result = diagnose(
        "example.com",
        timeout_config=TimeoutConfig(lifetime=1),
        check_http_layer=False,
        check_quic_layer=False,
    )
    assert any(item["layer"] == "http" and item["status"] == "skipped" for item in result["layers"])
    assert any(item["layer"] == "quic" and item["status"] == "skipped" for item in result["layers"])


def test_diagnose_port_override_and_forwarding(monkeypatch):
    captured: dict[str, Any] = {}

    def fake_dns(*args, **kwargs):
        captured["dns"] = kwargs
        return dns_report("ok", "dns_ok", ["192.0.2.1"])

    def fake_tcp(*args, **kwargs):
        captured["tcp"] = (args, kwargs)
        return tcp_report("ok", "tcp_connected")

    def fake_tls(*args, **kwargs):
        captured["tls"] = (args, kwargs)
        return tls_report("ok", "tls_ok")

    monkeypatch.setattr(diagnose_module, "check_dns", fake_dns)
    monkeypatch.setattr(diagnose_module, "check_tcp", fake_tcp)
    monkeypatch.setattr(diagnose_module, "check_tls", fake_tls)
    monkeypatch.setattr(diagnose_module, "check_http", lambda *args, **kwargs: http_report("ok", "http_ok"))
    monkeypatch.setattr(diagnose_module, "check_quic", lambda *args, **kwargs: quic_report("ok", "quic_reachable"))
    result = diagnose(
        "example.com",
        port=8443,
        timeout_config=TimeoutConfig(lifetime=1),
        control_sni="control.example",
        control_resolvers=("9.9.9.9",),
        use_doh=False,
    )
    assert result["port"] == 8443
    assert captured["tcp"][0][1] == 8443
    assert captured["tls"][1]["control_sni"] == "control.example"
    assert captured["dns"]["control_resolvers"] == ("9.9.9.9",)
    assert captured["dns"]["use_doh"] is False


def test_report_to_rows_with_layers():
    report = {
        "target": "example.com",
        "host": "example.com",
        "port": 443,
        "verdict": "tls_sni_blocked",
        "reason": "tls_sni_filter",
        "detail": "blocked",
        "confidence": "high",
        "layers": [layer("dns", "ok", "dns_ok"), layer("tls", "blocked", "tls_sni_filter")],
    }
    rows = report_to_rows(report)
    assert rows[0]["layer"] == "summary"
    assert rows[0]["status"] == "blocked"
    assert len(rows) == 3


def test_report_to_rows_summary_only():
    report = {
        "target": "example.com",
        "host": "example.com",
        "port": 443,
        "verdict": "not_blocked",
        "reason": "tls_ok",
        "detail": "ok",
        "confidence": "high",
        "layers": [layer("dns", "ok", "dns_ok", duration_ms=None)],
    }
    rows = report_to_rows(report, include_layers=False)
    assert len(rows) == 1
    assert rows[0]["duration_ms"] == 0.0


def test_diagnose_many(monkeypatch):
    monkeypatch.setattr(diagnose_module, "diagnose", lambda target, **kwargs: {"target": target})
    assert diagnose_many(("a.com", "b.com")) == [{"target": "a.com"}, {"target": "b.com"}]


def test_provider_row(monkeypatch):
    monkeypatch.setattr(
        diagnose_module,
        "detect_provider",
        lambda: {
            "layer": layer("provider", "ok", "provider_detected", detail="AS1 Example", duration_ms=2.0),
            "public_ip": "203.0.113.5",
        },
    )
    row = provider_row()
    assert row["target"] == "203.0.113.5"
    assert row["layer"] == "provider"
