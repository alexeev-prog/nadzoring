"""Tests for the block/rkn CLI commands."""

from __future__ import annotations

from typing import Any
from unittest.mock import Mock

import click
import pytest

from nadzoring.commands import block_commands as block
from nadzoring.utils.timeout import TimeoutConfig


def layer(name: str, status: str = "ok", reason: str = "ok", detail: str = "detail") -> dict[str, Any]:
    return {
        "layer": name,
        "status": status,
        "reason": reason,
        "detail": detail,
        "error": None,
        "confidence": "high",
        "duration_ms": 1.0,
    }


def dns_report() -> dict[str, Any]:
    probe = {"source": "system", "records": ["192.0.2.1"], "status": "ok", "error": None, "duration_ms": 1.0}
    return {
        "layer": layer("dns"),
        "domain": "example.com",
        "system": probe,
        "control": {**probe, "source": "udp:1.1.1.1"},
        "doh": {**probe, "source": "doh"},
        "sinkhole_ips": [],
        "shared_ips": ["192.0.2.1"],
        "transport_ips": ["192.0.2.1"],
    }


def tcp_report(status: str = "ok", reason: str = "tcp_connected", attempt_status: str = "connected") -> dict[str, Any]:
    return {
        "layer": layer("tcp", status, reason),
        "target": "example.com",
        "port": 443,
        "addresses": ["192.0.2.1"],
        "attempts": [
            {
                "address": "192.0.2.1",
                "port": 443,
                "status": attempt_status,
                "duration_ms": 1.0,
                "error": None if attempt_status == "connected" else attempt_status,
            }
        ],
    }


def tls_report() -> dict[str, Any]:
    attempt = {
        "address": "192.0.2.1",
        "port": 443,
        "sni": "example.com",
        "status": "reset",
        "tls_version": None,
        "cipher": None,
        "certificate": None,
        "duration_ms": 1.0,
        "error": "reset",
    }
    control = {**attempt, "sni": None, "status": "ok", "error": None}
    return {
        "layer": layer("tls", "blocked", "tls_sni_filter"),
        "target": "example.com",
        "port": 443,
        "with_sni": [attempt],
        "without_sni": [control],
        "certificate_mismatch": False,
    }


def http_report() -> dict[str, Any]:
    attempt = {
        "url": "https://example.com/",
        "status": "blocked",
        "status_code": 403,
        "final_url": "https://blocked.rkn.gov.ru/",
        "block_page": True,
        "markers": ["доступ ограничен"],
        "server": "nginx",
        "content_type": "text/html",
        "body_preview": "",
        "duration_ms": 1.0,
        "error": None,
    }
    return {
        "layer": layer("http", "blocked", "http_blockpage"),
        "target": "example.com",
        "https": attempt,
        "http": {**attempt, "status": "error", "status_code": None, "error": "no http"},
    }


def quic_report() -> dict[str, Any]:
    return {
        "layer": layer("quic", "suspicious", "quic_timeout"),
        "target": "example.com",
        "port": 443,
        "attempts": [
            {
                "address": "192.0.2.1",
                "port": 443,
                "status": "timeout",
                "duration_ms": 1.0,
                "error": "timeout",
            }
        ],
    }


def registry_report() -> dict[str, Any]:
    return {
        "layer": layer("registry", "listed", "registry_listed"),
        "domain": "example.com",
        "listed": True,
        "dpi_listed": False,
        "matched": ["example.com"],
        "source": "mirror",
        "official": False,
        "checked_domains": 1,
        "error": None,
    }


def block_report() -> dict[str, Any]:
    return {
        "target": "example.com",
        "host": "example.com",
        "port": 443,
        "verdict": "tls_sni_blocked",
        "reason": "tls_sni_filter",
        "detail": "blocked",
        "confidence": "high",
        "layers": [layer("dns"), layer("tls", "blocked", "tls_sni_filter")],
    }


def test_parse_ports():
    assert block._parse_ports("80,443,80") == (80, 443)
    assert block._parse_ports(" 80, ,443 ") == (80, 443)


@pytest.mark.parametrize("value", ["", "abc", "0", "70000"])
def test_parse_ports_invalid(value):
    with pytest.raises(click.BadParameter):
        block._parse_ports(value)


def test_row_and_progress():
    row = block._row("example.com", "dns", "ok", "dns_ok", "detail", "high", 1.0)
    assert row["target"] == "example.com"
    assert block._progress(1, "x", "y", quiet=True) is None


def test_progress_creates_bar(monkeypatch):
    bar = Mock()
    monkeypatch.setattr(block, "tqdm", Mock(return_value=bar))
    assert block._progress(1, "x", "y", quiet=False) is bar


def test_detail_helpers():
    assert "System: 192.0.2.1" in block._dns_detail(dns_report())
    assert "192.0.2.1:443 connected" in block._tcp_detail(tcp_report())
    assert "Real SNI" in block._tls_detail(tls_report())
    assert "markers: доступ ограничен" in block._http_detail(http_report())
    assert "timeout" in block._quic_detail(quic_report())
    assert "example.com" in block._registry_detail(registry_report())


def test_check_command(monkeypatch):
    monkeypatch.setattr(block, "diagnose", lambda *args, **kwargs: block_report())
    rows = block.check_command.callback.__wrapped__(
        ("example.com",),
        443,
        TimeoutConfig(),
        no_http=False,
        no_quic=False,
        check_registry_layer=False,
        control_resolvers=(),
        no_doh=False,
        sni_control=None,
        summary_only=False,
        quiet=True,
    )
    assert rows[0]["layer"] == "summary"
    assert rows[0]["status"] == "blocked"


def test_check_command_summary_only(monkeypatch):
    monkeypatch.setattr(block, "diagnose", lambda *args, **kwargs: block_report())
    rows = block.check_command.callback.__wrapped__(
        ("example.com",),
        None,
        TimeoutConfig(),
        no_http=False,
        no_quic=False,
        check_registry_layer=False,
        control_resolvers=(),
        no_doh=False,
        sni_control=None,
        summary_only=True,
        quiet=True,
    )
    assert len(rows) == 1


def test_check_command_handles_exception(monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(block, "diagnose", fail)
    rows = block.check_command.callback.__wrapped__(
        ("example.com",),
        None,
        TimeoutConfig(),
        no_http=False,
        no_quic=False,
        check_registry_layer=False,
        control_resolvers=(),
        no_doh=False,
        sni_control=None,
        summary_only=False,
        quiet=True,
    )
    assert rows[0]["status"] == "error"
    assert rows[0]["reason"] == "unexpected_error"


def test_check_command_progress(monkeypatch):
    bar = Mock()
    monkeypatch.setattr(block, "tqdm", Mock(return_value=bar))
    monkeypatch.setattr(block, "diagnose", lambda *args, **kwargs: block_report())
    block.check_command.callback.__wrapped__(
        ("example.com",),
        None,
        TimeoutConfig(),
        no_http=False,
        no_quic=False,
        check_registry_layer=False,
        control_resolvers=("1.1.1.1",),
        no_doh=False,
        sni_control=None,
        summary_only=True,
        quiet=False,
    )
    bar.set_description.assert_called()
    bar.update.assert_called_once_with(1)
    bar.close.assert_called_once()


def test_dns_command(monkeypatch):
    monkeypatch.setattr(block, "check_dns", lambda *args, **kwargs: dns_report())
    rows = block.dns_command.callback.__wrapped__(
        ("example.com",),
        TimeoutConfig(),
        control_resolvers=(),
        no_doh=False,
        quiet=True,
    )
    assert rows[0]["layer"] == "dns"


def test_tcp_command(monkeypatch):
    monkeypatch.setattr(block, "check_tcp", lambda *args, **kwargs: tcp_report())
    rows = block.tcp_command.callback.__wrapped__(
        ("example.com",),
        443,
        4,
        TimeoutConfig(),
        quiet=True,
    )
    assert rows[0]["reason"] == "tcp_connected"


def test_tls_command(monkeypatch):
    monkeypatch.setattr(block, "check_tls", lambda *args, **kwargs: tls_report())
    rows = block.tls_command.callback.__wrapped__(
        ("example.com",),
        443,
        "control.example",
        4,
        TimeoutConfig(),
        quiet=True,
    )
    assert rows[0]["status"] == "blocked"


def test_http_command(monkeypatch):
    monkeypatch.setattr(block, "check_http", lambda *args, **kwargs: http_report())
    rows = block.http_command.callback.__wrapped__(
        ("example.com",),
        TimeoutConfig(),
        no_plain_http=False,
        quiet=True,
    )
    assert rows[0]["reason"] == "http_blockpage"


def test_quic_command(monkeypatch):
    monkeypatch.setattr(block, "check_quic", lambda *args, **kwargs: quic_report())
    rows = block.quic_command.callback.__wrapped__(
        ("example.com",),
        443,
        4,
        TimeoutConfig(),
        quiet=True,
    )
    assert rows[0]["reason"] == "quic_timeout"


def test_provider_command(monkeypatch):
    monkeypatch.setattr(
        block,
        "detect_provider",
        lambda **kwargs: {
            "layer": layer("provider"),
            "public_ip": "203.0.113.5",
            "asn": "AS1",
            "organization": "Example",
            "city": "Moscow",
            "region": "Moscow",
            "country": "RU",
            "local_ip": "192.0.2.10",
            "gateway": "192.168.1.1",
            "source": "ipinfo.io",
            "error": None,
        },
    )
    rows = block.provider_command.callback.__wrapped__(TimeoutConfig(), quiet=True)
    assert rows[0]["target"] == "203.0.113.5"
    assert "gateway" in rows[0]["detail"]


def test_registry_command(monkeypatch):
    monkeypatch.setattr(block, "check_registry", lambda *args, **kwargs: registry_report())
    rows = block.registry_command.callback.__wrapped__(
        ("example.com",),
        TimeoutConfig(),
        no_dpi=True,
        quiet=True,
    )
    assert rows[0]["status"] == "listed"


def test_protocols_command(monkeypatch):
    reports = {
        80: tcp_report("ok", "tcp_connected", "connected"),
        443: tcp_report("ok", "tcp_refused", "refused"),
        22: tcp_report("blocked", "tcp_filtered", "timeout"),
        25: tcp_report("inconclusive", "tcp_unreachable", "unreachable"),
    }
    monkeypatch.setattr(block, "resolve_addresses", lambda *args: ["192.0.2.1"])
    monkeypatch.setattr(block, "check_tcp", lambda target, port, **kwargs: reports[port])
    monkeypatch.setattr(block, "check_quic", lambda *args, **kwargs: quic_report())
    rows = block.protocols_command.callback.__wrapped__(
        "example.com",
        "80,443,22,25",
        4,
        TimeoutConfig(),
        quiet=True,
    )
    statuses = {(row["layer"], row["status"], row["reason"]) for row in rows}
    assert ("tcp/80", "ok", "port_open") in statuses
    assert ("tcp/443", "ok", "port_closed") in statuses
    assert ("tcp/22", "blocked", "port_filtered") in statuses
    assert ("tcp/25", "inconclusive", "tcp_unreachable") in statuses
    assert any(row["layer"] == "quic/443" for row in rows)


def test_protocols_command_without_443(monkeypatch):
    monkeypatch.setattr(block, "resolve_addresses", lambda *args: ["192.0.2.1"])
    monkeypatch.setattr(block, "check_tcp", lambda *args, **kwargs: tcp_report())
    rows = block.protocols_command.callback.__wrapped__(
        "example.com",
        "80",
        4,
        TimeoutConfig(),
        quiet=True,
    )
    assert all(row["layer"] != "quic/443" for row in rows)


def test_protocols_command_invalid_ports():
    with pytest.raises(click.BadParameter):
        block.protocols_command.callback.__wrapped__("example.com", "bad", 4, TimeoutConfig(), quiet=True)


def test_methods_command():
    rows = block.methods_command.callback.__wrapped__("tls", quiet=True)
    assert rows
    assert all(row["layer"] == "tls" for row in rows)


def test_methods_command_all():
    rows = block.methods_command.callback.__wrapped__(None, quiet=True)
    assert len(rows) > 5


def test_methods_command_unknown():
    with pytest.raises(click.ClickException):
        block.methods_command.callback.__wrapped__("unknown", quiet=True)


def test_dns_command_progress(monkeypatch):
    bar = Mock()
    monkeypatch.setattr(block, "tqdm", Mock(return_value=bar))
    monkeypatch.setattr(block, "check_dns", lambda *args, **kwargs: dns_report())
    block.dns_command.callback.__wrapped__(
        ("example.com",),
        TimeoutConfig(),
        control_resolvers=(),
        no_doh=False,
        quiet=False,
    )
    bar.set_description.assert_called()
    bar.update.assert_called_once_with(1)
    bar.close.assert_called_once()


def test_tcp_command_progress(monkeypatch):
    bar = Mock()
    monkeypatch.setattr(block, "tqdm", Mock(return_value=bar))
    monkeypatch.setattr(block, "check_tcp", lambda *args, **kwargs: tcp_report())
    block.tcp_command.callback.__wrapped__(("example.com",), 443, 4, TimeoutConfig(), quiet=False)
    bar.set_description.assert_called()
    bar.update.assert_called_once_with(1)
    bar.close.assert_called_once()


def test_tls_command_progress(monkeypatch):
    bar = Mock()
    monkeypatch.setattr(block, "tqdm", Mock(return_value=bar))
    monkeypatch.setattr(block, "check_tls", lambda *args, **kwargs: tls_report())
    block.tls_command.callback.__wrapped__(
        ("example.com",),
        443,
        None,
        4,
        TimeoutConfig(),
        quiet=False,
    )
    bar.set_description.assert_called()
    bar.update.assert_called_once_with(1)
    bar.close.assert_called_once()


def test_http_command_progress(monkeypatch):
    bar = Mock()
    monkeypatch.setattr(block, "tqdm", Mock(return_value=bar))
    monkeypatch.setattr(block, "check_http", lambda *args, **kwargs: http_report())
    block.http_command.callback.__wrapped__(
        ("example.com",),
        TimeoutConfig(),
        no_plain_http=False,
        quiet=False,
    )
    bar.set_description.assert_called()
    bar.update.assert_called_once_with(1)
    bar.close.assert_called_once()


def test_quic_command_progress(monkeypatch):
    bar = Mock()
    monkeypatch.setattr(block, "tqdm", Mock(return_value=bar))
    monkeypatch.setattr(block, "check_quic", lambda *args, **kwargs: quic_report())
    block.quic_command.callback.__wrapped__(
        ("example.com",),
        443,
        4,
        TimeoutConfig(),
        quiet=False,
    )
    bar.set_description.assert_called()
    bar.update.assert_called_once_with(1)
    bar.close.assert_called_once()


def test_registry_command_progress(monkeypatch):
    bar = Mock()
    monkeypatch.setattr(block, "tqdm", Mock(return_value=bar))
    monkeypatch.setattr(block, "check_registry", lambda *args, **kwargs: registry_report())
    block.registry_command.callback.__wrapped__(
        ("example.com",),
        TimeoutConfig(),
        no_dpi=True,
        quiet=False,
    )
    bar.set_description.assert_called()
    bar.update.assert_called_once_with(1)
    bar.close.assert_called_once()
