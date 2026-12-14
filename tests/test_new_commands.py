"""Tests for new command groups, block status/report and shared helpers."""

from types import SimpleNamespace
from unittest.mock import Mock

import click
import pytest
from click.testing import CliRunner

from nadzoring.commands import (
    asn_commands,
    block_commands,
    http_commands,
    isitup_commands,
    trace_commands,
)
from nadzoring.utils import decorators, formatters
from nadzoring.utils.decorators import WatchOptions
from nadzoring.utils.timeout import TimeoutConfig


def test_http_commands(monkeypatch):
    """HTTP commands format statuses, headers, methods and sitemap rows."""
    monkeypatch.setattr(
        http_commands,
        "http_status",
        Mock(
            return_value={
                "url": "https://example.com",
                "method": "GET",
                "status_code": 200,
                "final_url": "https://example.com",
                "redirects": [],
                "size_bytes": 10,
                "elapsed_ms": 1.0,
                "error": None,
            }
        ),
    )
    rows = http_commands.http_status_command.callback.__wrapped__(
        ("example.com",), "GET", TimeoutConfig(), no_redirects=True, no_verify=True
    )
    assert rows[0]["status_code"] == 200

    monkeypatch.setattr(
        http_commands,
        "http_headers",
        Mock(
            return_value={
                "url": "u",
                "final_url": "https://example.com",
                "status_code": 200,
                "headers": {"A": "1"},
                "error": None,
            }
        ),
    )
    headers = http_commands.http_headers_command.callback.__wrapped__(
        ("example.com",), TimeoutConfig(), security=False, no_verify=False
    )
    assert headers[1]["header"] == "A"

    monkeypatch.setattr(
        http_commands,
        "http_headers",
        Mock(return_value={"url": "u", "final_url": None, "status_code": None, "headers": {}, "error": "boom"}),
    )
    failed = http_commands.http_headers_command.callback.__wrapped__(
        ("example.com",), TimeoutConfig(), security=False, no_verify=False
    )
    assert failed[0]["value"] == "boom"

    monkeypatch.setattr(
        http_commands,
        "check_http_security_headers",
        Mock(
            return_value={
                "url": "u",
                "status_code": 200,
                "score": 50,
                "missing": ["x"],
                "deprecated": [],
                "error": None,
            }
        ),
    )
    security = http_commands.http_headers_command.callback.__wrapped__(
        ("example.com",), TimeoutConfig(), security=True, no_verify=False
    )
    assert security[0]["score"] == 50

    monkeypatch.setattr(
        http_commands,
        "http_methods",
        Mock(
            return_value={
                "url": "u",
                "allow": ["GET"],
                "probed": {"OPTIONS": 204, "HEAD": 200, "GET": 200},
                "error": None,
            }
        ),
    )
    methods = http_commands.http_methods_command.callback.__wrapped__(
        ("example.com",), TimeoutConfig(), no_verify=False
    )
    assert methods[0]["allow"] == "GET"

    monkeypatch.setattr(http_commands, "http_sitemap", Mock(return_value=[{"url": "u"}]))
    assert http_commands.http_sitemap_command.callback.__wrapped__(
        ("example.com",), 10, TimeoutConfig(), no_verify=False
    ) == [{"url": "u"}]


def test_trace_and_asn_commands(monkeypatch):
    """Trace and ASN commands delegate to their domain functions."""
    monkeypatch.setattr(trace_commands, "trace_site", Mock(return_value=[{"stage": "dns"}]))
    rows = trace_commands.trace_site_command.callback.__wrapped__(
        ("example.com",), 5, 1.0, TimeoutConfig(), use_sudo=True
    )
    assert rows == [{"stage": "dns"}]

    monkeypatch.setattr(asn_commands, "asn_lookup", Mock(return_value={"asn": "1"}))
    assert asn_commands.asn_ip_command.callback.__wrapped__(("8.8.8.8",), TimeoutConfig()) == [{"asn": "1"}]
    monkeypatch.setattr(asn_commands, "route_announce", Mock(return_value={"asn": "1"}))
    assert asn_commands.asn_route_command.callback.__wrapped__(("8.8.8.0/24",), TimeoutConfig()) == [{"asn": "1"}]


def test_availability_command(monkeypatch, tmp_path):
    """Availability commands update history and format missing fields."""
    history_path = tmp_path / "history.jsonl"
    monkeypatch.setattr(
        isitup_commands,
        "check_availability",
        Mock(
            return_value={
                "target": "example.com",
                "status": "up",
                "status_code": 200,
                "latency_ms": 10.0,
                "resolved_ip": "192.0.2.1",
                "scheme": "https",
                "error": None,
            }
        ),
    )
    first = isitup_commands._run_is_down(
        ("example.com",),
        hours=24.0,
        history_file=str(history_path),
        no_history=False,
        timeout_config=TimeoutConfig(),
    )
    assert first[0]["status"] == "up"
    assert first[0]["observations"] == 1
    second = isitup_commands._run_is_down(
        ("example.com",),
        hours=24.0,
        history_file=str(history_path),
        no_history=False,
        timeout_config=TimeoutConfig(),
    )
    assert second[0]["observations"] == 2
    assert second[0]["uptime_pct"] == 100.0

    monkeypatch.setattr(
        isitup_commands,
        "check_availability",
        Mock(
            return_value={
                "target": "example.com",
                "status": "down",
                "status_code": None,
                "latency_ms": None,
                "resolved_ip": None,
                "scheme": None,
                "error": "boom",
            }
        ),
    )
    empty = isitup_commands._run_is_down(
        ("example.com",),
        hours=24.0,
        history_file=None,
        no_history=True,
        timeout_config=TimeoutConfig(),
    )
    assert empty[0]["status_code"] == "—"
    assert empty[0]["uptime_pct"] == "—"

    monkeypatch.setattr(isitup_commands, "_run_is_down", Mock(return_value=[{"ok": True}]))
    assert isitup_commands.is_down_command.callback.__wrapped__(
        ("example.com",), 24.0, None, TimeoutConfig(), no_history=True
    ) == [{"ok": True}]


def _block_report(verdict="blocked", status="blocked"):
    return {
        "target": "example.com",
        "host": "example.com",
        "port": 443,
        "verdict": verdict,
        "reason": "reason",
        "detail": "detail",
        "confidence": "high",
        "layers": [
            {
                "layer": "dns",
                "status": status,
                "reason": "dns_reason",
                "detail": "dns detail",
                "error": None,
                "confidence": "high",
                "duration_ms": 1.0,
            },
            {
                "layer": "tcp",
                "status": "ok",
                "reason": "tcp_ok",
                "detail": "tcp detail",
                "error": None,
                "confidence": "high",
                "duration_ms": 2.0,
            },
        ],
    }


def test_block_status_and_report(monkeypatch):
    """Status rows derive exit codes; reports add a next step."""
    monkeypatch.setattr(
        block_commands,
        "diagnose",
        Mock(side_effect=[_block_report("not_blocked", "ok"), _block_report("dns_blocked", "blocked")]),
    )
    rows = block_commands.status_command.callback.__wrapped__(
        ("a", "b"),
        None,
        TimeoutConfig(),
        check_registry_layer=True,
        control_resolvers=("8.8.8.8",),
        quiet=True,
    )
    assert rows[0]["blocked_layer"] == "none"
    assert rows[1]["blocked_layer"] == "dns"
    assert rows[1]["verdict"] == "dns_blocked"

    with pytest.raises(click.exceptions.Exit):
        block_commands._finish_status(rows)

    block_commands._finish_status([{"other": 1}])
    block_commands._finish_status("not-a-list")
    block_commands._finish_status([{"verdict": "not_blocked"}])

    monkeypatch.setattr(block_commands, "diagnose", Mock(return_value=_block_report("http_blockpage", "blocked")))
    report = block_commands.report_command.callback.__wrapped__(
        ("example.com",), None, TimeoutConfig(), check_registry_layer=False, quiet=True
    )
    assert report[0]["next_step"] == "Open the block page for the stated reason"


@pytest.mark.parametrize(
    "verdict,code",
    [
        ("not_blocked", 0),
        ("registry_listed", 1),
        ("dns_divergent", 1),
        ("tls_intercepted", 1),
        ("partial_block", 1),
        ("inconclusive", 3),
        ("error", 4),
        ("dns_blocked", 2),
        ("tls_sni_blocked", 2),
        ("ip_blocked", 2),
        ("dns_sinkholed", 2),
        ("tls_failed", 2),
        ("http_legal_block", 2),
        ("http_blockpage", 2),
    ],
)
def test_block_verdict_helpers(verdict, code):
    """Verdicts map to exit codes and recommendations."""
    assert block_commands._verdict_exit_code(verdict) == code
    assert block_commands._next_step(verdict)


def test_decorator_helpers(monkeypatch):
    """Watch and identity helpers cover their branches."""
    assert decorators._make_watch_options({"watch": True, "interval": 5, "cycles": 3}) == WatchOptions(
        enabled=True, interval=5.0, cycles=3
    )
    defaults = decorators._make_watch_options({})
    assert defaults.interval >= 0
    assert defaults.cycles == 0

    assert decorators._row_identity({"target": "a", "layer": "dns"}, 0) == "a|dns"
    assert decorators._row_identity({}, 2) == "row-2"

    assert decorators._annotate_cycle("scalar", {}, 1) == ["scalar"]
    previous = {}
    first = decorators._annotate_cycle([{"target": "a", "status": "ok"}], previous, 1)
    same = decorators._annotate_cycle([{"target": "a", "status": "ok"}], previous, 2)
    changed = decorators._annotate_cycle([{"target": "a", "status": "down"}], previous, 3)
    assert first[0]["change"] == "new"
    assert same[0]["change"] == "same"
    assert changed[0]["change"] == "changed"

    assert decorators._flag_explicit("output") is False
    monkeypatch.setattr(click, "get_current_context", lambda **_kwargs: SimpleNamespace())
    assert decorators._flag_explicit("output") is False

    def raising(_name):
        raise KeyError("missing")

    monkeypatch.setattr(click, "get_current_context", lambda **_kwargs: SimpleNamespace(get_parameter_source=raising))
    assert decorators._flag_explicit("output") is False
    monkeypatch.setattr(
        click,
        "get_current_context",
        lambda **_kwargs: SimpleNamespace(get_parameter_source=lambda _name: SimpleNamespace(name="COMMANDLINE")),
    )
    assert decorators._flag_explicit("output") is True
    monkeypatch.setattr(click, "get_current_context", lambda **_kwargs: SimpleNamespace())
    assert decorators._resolve_output("table", config_default="json") == "json"
    assert decorators._resolve_output("table", config_default="csv", allowed={"table"}) == "table"


def test_run_watch(monkeypatch):
    """Watch mode annotates cycles and handles interruption."""
    outputs = iter([[{"target": "a", "status": "ok"}], [{"target": "a", "status": "down"}]])
    rows = decorators._run_watch(
        lambda: next(outputs), (), {}, WatchOptions(enabled=True, interval=0.0, cycles=2), quiet=True
    )
    assert [row["cycle"] for row in rows] == [1, 2]
    assert rows[1]["change"] == "changed"

    def interrupt(_seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(decorators, "sleep", interrupt)
    rows = decorators._run_watch(
        lambda: [{"target": "a"}], (), {}, WatchOptions(enabled=True, interval=1.0, cycles=0), quiet=False
    )
    assert len(rows) == 1


def test_markdown_output_and_save(tmp_path):
    """Markdown rendering escapes cells and saves to a file."""
    formatters.print_markdown_table([])
    formatters.print_markdown_table([{"a": "x|y", "b": ""}, {"a": "line\nbreak", "b": None}])
    destination = tmp_path / "report.md"
    formatters.save_results([{"a": "x|y", "b": ""}], str(destination), "markdown")
    assert "x\\|y" in destination.read_text(encoding="utf-8")

    decorators._handle_output([{"a": "x"}], "markdown", no_color=False)


def test_cli_proxy_setup(monkeypatch):
    """The root CLI applies a configured proxy before dispatching."""
    from nadzoring import cli as cli_module

    setup = Mock()
    monkeypatch.setattr(cli_module, "_setup_global_proxy", setup)
    result = CliRunner().invoke(cli_module.cli, ["--proxy", "socks5://127.0.0.1:1080", "config", "path"])
    assert result.exit_code == 0
    setup.assert_called_once_with("socks5://127.0.0.1:1080")


def test_dns_leak_command_without_resolvers(monkeypatch):
    """A missing resolver list yields one placeholder row."""
    from nadzoring.commands import network_commands

    monkeypatch.setattr(
        network_commands,
        "dns_leak_test",
        Mock(
            return_value={
                "public_ip": None,
                "egress_asn": None,
                "country": None,
                "resolvers": [],
                "verdict": "unknown",
                "status": "error",
            }
        ),
    )
    row = network_commands.dns_leak_command.callback.__wrapped__(TimeoutConfig())[0]
    assert row["resolver"] == "—"
    assert row["verdict"] == "unknown"


def test_watch_mode_through_wrapper():
    """The decorator routes --watch through the watch runner."""
    from nadzoring.utils.decorators import common_cli_options

    @click.command()
    @common_cli_options(include_watch=True)
    def command() -> list[dict[str, str]]:
        return [{"target": "a", "status": "ok"}]

    result = CliRunner().invoke(command, ["--watch", "--cycles", "1", "--interval", "0"])
    assert result.exit_code == 0
    assert "watch cycle 1" in result.output
