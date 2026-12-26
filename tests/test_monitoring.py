"""Monitoring probes, loop and CLI command tests."""

import json
import socket
from types import SimpleNamespace
from unittest.mock import Mock

import click
import pytest

from nadzoring.commands import monitor_commands
from nadzoring.history import load_history
from nadzoring.monitoring import core, probes
from nadzoring.utils.timeout import TimeoutConfig


def test_parse_tcp_target():
    """Host:port splitting falls back to the default port."""
    assert probes.parse_tcp_target("example.com:8443") == ("example.com", 8443)
    assert probes.parse_tcp_target("example.com") == ("example.com", 443)
    assert probes.parse_tcp_target("example.com:bad") == ("example.com:bad", 443)


def test_probe_http(monkeypatch):
    """HTTP probes map status codes and transport errors."""
    monkeypatch.setattr(
        probes,
        "http_ping",
        Mock(return_value=SimpleNamespace(error=None, status_code=200, total_ms=10.0, final_url=None)),
    )
    assert probes.probe_http("https://example.com").status == "ok"
    monkeypatch.setattr(
        probes,
        "http_ping",
        Mock(return_value=SimpleNamespace(error=None, status_code=503, total_ms=10.0, final_url=None)),
    )
    assert probes.probe_http("https://example.com").status == "degraded"
    monkeypatch.setattr(
        probes,
        "http_ping",
        Mock(return_value=SimpleNamespace(error="down", status_code=None, total_ms=None, final_url=None)),
    )
    assert probes.probe_http("https://example.com").status == "down"


class _Connection:
    def __init__(self, banner=b"hello\nsecond"):
        self.banner = banner

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def settimeout(self, _timeout):
        """Accept a read timeout."""

    def recv(self, _size):
        """Return a configured banner."""
        if isinstance(self.banner, Exception):
            raise self.banner
        return self.banner


def test_probe_tcp(monkeypatch):
    """TCP probes report banners and connection failures."""
    monkeypatch.setattr(probes.socket, "create_connection", Mock(return_value=_Connection()))
    outcome = probes.probe_tcp("example.com:443")
    assert outcome.status == "ok"
    assert outcome.detail == "hello"

    monkeypatch.setattr(probes.socket, "create_connection", Mock(return_value=_Connection(socket.timeout("slow"))))
    assert probes.probe_tcp("example.com", port=443, read_banner=True).status == "ok"

    monkeypatch.setattr(probes.socket, "create_connection", Mock(side_effect=OSError("refused")))
    failed = probes.probe_tcp("example.com", port=443)
    assert failed.status == "down"
    assert failed.data["port"] == 443


def test_probe_cert(monkeypatch):
    """Certificate probes map validity states."""
    for state, expected in [("valid", "ok"), ("warning", "degraded"), ("expired", "down")]:
        monkeypatch.setattr(
            probes,
            "check_ssl_expiry_with_fallback",
            Mock(return_value={"status": state, "remaining_days": 10, "expiry_date": "x"}),
        )
        assert probes.probe_cert("example.com").status == expected
    monkeypatch.setattr(
        probes,
        "check_ssl_expiry_with_fallback",
        Mock(return_value={"status": "error", "remaining_days": None, "error": "boom"}),
    )
    assert probes.probe_cert("example.com").detail == "boom"


def test_write_log_and_send_webhook(monkeypatch, tmp_path):
    """Monitoring rows are appended and webhooks are delivered."""
    core._write_log(None, {"a": 1})
    path = tmp_path / "nested" / "log.jsonl"
    core._write_log(str(path), {"a": 1})
    assert json.loads(path.read_text(encoding="utf-8"))["a"] == 1

    monkeypatch.setattr(
        core,
        "WebhookConnector",
        Mock(
            return_value=SimpleNamespace(
                probe=Mock(return_value=SimpleNamespace(status="ok", details={"http_status": 200}, error=None))
            )
        ),
    )
    delivery = core.send_webhook("https://hook", {"x": 1})
    assert delivery["status"] == "ok"


def test_notify_and_record(monkeypatch, tmp_path):
    """Alerts reach callbacks and webhooks; history is persisted."""
    alerts = []
    webhook = Mock(return_value={"status": "degraded", "error": "slow"})
    monkeypatch.setattr(core, "send_webhook", webhook)
    options = core.MonitorOptions(
        history_file=str(tmp_path / "hist.jsonl"),
        webhook_url="https://hook",
        alert_callback=alerts.append,
    )
    outcome = probes.ProbeOutcome(kind="http", target="a", status="degraded", detail="slow")
    row = core._record(outcome, options, TimeoutConfig())
    assert row["status"] == "degraded"
    assert alerts[0]["target"] == "a"
    assert load_history(str(tmp_path / "hist.jsonl"))[0]["status"] == "degraded"

    ok = probes.ProbeOutcome(kind="http", target="a", status="ok")
    core._record(ok, options, TimeoutConfig())
    assert len(load_history(str(tmp_path / "hist.jsonl"))) == 2

    quiet = core.MonitorOptions(webhook_url="https://hook", quiet=True)
    core._record(outcome, quiet, TimeoutConfig())
    assert webhook.called


def test_run_batch_cycles_and_interrupt(monkeypatch):
    """Loops stop after the configured cycles or on Ctrl-C."""
    outcome = probes.ProbeOutcome(kind="tcp", target="a", status="ok")
    assert (
        len(
            core._run_batch(lambda: [outcome], core.MonitorOptions(cycles=2, interval=0.0, quiet=True), TimeoutConfig())
        )
        == 2
    )

    def interrupt(_seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(core, "sleep", interrupt)
    rows = core._run_batch(lambda: [outcome], core.MonitorOptions(cycles=0, interval=0.0, quiet=True), TimeoutConfig())
    assert len(rows) == 1


def test_run_monitor_default_timeout():
    """run_monitor supplies a default timeout configuration."""
    outcome = probes.ProbeOutcome(kind="http", target="a", status="ok")
    rows = core.run_monitor(lambda: outcome, core.MonitorOptions(cycles=1, quiet=True))
    assert len(rows) == 1


def test_build_probe_and_suite(monkeypatch):
    """Suite probes dispatch on kind and reject unknown kinds."""
    config = TimeoutConfig()
    monkeypatch.setattr(core, "probe_http", Mock(return_value=probes.ProbeOutcome("http", "a", "ok")))
    assert core.build_probe(core.MonitorTarget("http", "a", {"expected_status": 204}), config)().kind == "http"

    monkeypatch.setattr(core, "probe_tcp", Mock(return_value=probes.ProbeOutcome("tcp", "a", "ok")))
    assert (
        core.build_probe(core.MonitorTarget("tcp", "a:80", {"port": 80, "read_banner": False}), config)().kind == "tcp"
    )

    monkeypatch.setattr(core, "probe_cert", Mock(return_value=probes.ProbeOutcome("cert", "a", "ok")))
    assert core.build_probe(core.MonitorTarget("cert", "a", {"days_before": 5}), config)().kind == "cert"

    with pytest.raises(ValueError):
        core.build_probe(core.MonitorTarget("unknown", "a"), config)

    rows = core.run_suite(
        [core.MonitorTarget("http", "a")],
        core.MonitorOptions(cycles=1, quiet=True),
        config,
    )
    assert len(rows) == 1


def test_load_monitor_config(monkeypatch, tmp_path):
    """YAML and TOML suite files are parsed and validated."""
    yaml_file = tmp_path / "suite.yaml"
    yaml_file.write_text(
        """
interval: 5
cycles: 2
log_file: log.jsonl
targets:
  - kind: http
    target: https://example.com
    expected_status: 204
  - kind: tcp
    target: example.com
  - kind: cert
    target: example.com
    days_before: 3
""",
        encoding="utf-8",
    )
    targets, settings = core.load_monitor_config(yaml_file)
    assert len(targets) == 3
    assert settings["interval"] == 5
    assert targets[0].options["expected_status"] == 204

    toml_file = tmp_path / "suite.toml"
    toml_file.write_text(
        """
[[targets]]
kind = "http"
target = "https://example.com"
""",
        encoding="utf-8",
    )
    targets, _ = core.load_monitor_config(toml_file)
    assert targets[0].kind == "http"

    invalid_yaml = tmp_path / "bad.yaml"
    invalid_yaml.write_text("targets: [", encoding="utf-8")
    with pytest.raises(ValueError):
        core.load_monitor_config(invalid_yaml)

    scalar = tmp_path / "scalar.yaml"
    scalar.write_text("just-a-string", encoding="utf-8")
    with pytest.raises(TypeError):
        core.load_monitor_config(scalar)

    empty = tmp_path / "empty.yaml"
    empty.write_text("targets: []", encoding="utf-8")
    with pytest.raises(ValueError):
        core.load_monitor_config(empty)

    bad_kind = tmp_path / "kind.yaml"
    bad_kind.write_text("targets:\n  - kind: icmp\n    target: x\n", encoding="utf-8")
    with pytest.raises(ValueError):
        core.load_monitor_config(bad_kind)

    bad_target = tmp_path / "target.yaml"
    bad_target.write_text("targets:\n  - kind: http\n    target: ''\n", encoding="utf-8")
    with pytest.raises(ValueError):
        core.load_monitor_config(bad_target)

    bad_row = tmp_path / "row.yaml"
    bad_row.write_text("targets:\n  - just-a-string\n", encoding="utf-8")
    with pytest.raises(TypeError):
        core.load_monitor_config(bad_row)


def test_monitor_helpers(monkeypatch, tmp_path):
    """Monitor option helpers resolve configuration defaults."""
    assert monitor_commands._history_path(None, no_history=True) is None
    assert monitor_commands._history_path(str(tmp_path / "h"), no_history=False) == str(tmp_path / "h")
    default = monitor_commands._history_path(None, no_history=False)
    assert default.endswith("history.jsonl")

    ok = probes.ProbeOutcome("http", "a", "ok", latency_ms=10.0)
    assert monitor_commands._apply_latency_threshold(ok, None) is ok
    assert monitor_commands._apply_latency_threshold(ok, 20.0) is ok
    slower = monitor_commands._apply_latency_threshold(ok, 5.0)
    assert slower.status == "degraded"
    down = probes.ProbeOutcome("http", "a", "down", latency_ms=10.0)
    assert monitor_commands._apply_latency_threshold(down, 5.0) is down

    options = monitor_commands._common_monitor_options(None, None, None, None, None, quiet=True)
    assert options.cycles == 0
    assert options.quiet is True


def test_monitor_commands(monkeypatch, tmp_path):
    """Monitor commands build probes and pass options to the runner."""
    captured = {}

    def fake_run(probe, options, timeout_config):
        captured["probe"] = probe()
        captured["options"] = options
        return [{"ok": True}]

    monkeypatch.setattr(monitor_commands, "run_monitor", fake_run)
    monkeypatch.setattr(
        monitor_commands,
        "probe_http",
        Mock(return_value=probes.ProbeOutcome("http", "a", "ok", latency_ms=1.0)),
    )
    rows = monitor_commands.monitor_http.callback.__wrapped__(
        "https://example.com",
        200,
        100.0,
        1.0,
        1,
        str(tmp_path / "log.jsonl"),
        str(tmp_path / "hist.jsonl"),
        None,
        quiet=True,
        timeout_config=TimeoutConfig(),
    )
    assert rows == [{"ok": True}]
    assert captured["probe"].status == "ok"

    monkeypatch.setattr(
        monitor_commands,
        "probe_tcp",
        Mock(return_value=probes.ProbeOutcome("tcp", "a", "ok")),
    )
    monitor_commands.monitor_tcp.callback.__wrapped__(
        "example.com:443", None, 1.0, 1, None, None, None, quiet=True, timeout_config=TimeoutConfig()
    )
    assert captured["probe"].kind == "tcp"

    monkeypatch.setattr(
        monitor_commands,
        "probe_cert",
        Mock(return_value=probes.ProbeOutcome("cert", "a", "ok")),
    )
    monitor_commands.monitor_cert.callback.__wrapped__(
        "example.com", 7, 1.0, 1, None, None, None, quiet=True, timeout_config=TimeoutConfig()
    )
    assert captured["probe"].kind == "cert"


def test_monitor_run_and_report(monkeypatch, tmp_path):
    """Suite runs, reports and webhook tests are wired to their helpers."""
    monkeypatch.setattr(
        monitor_commands,
        "load_monitor_config",
        Mock(return_value=([core.MonitorTarget("http", "a")], {"interval": 5, "cycles": 1, "log_file": "l"})),
    )
    monkeypatch.setattr(monitor_commands, "run_suite", Mock(return_value=[{"row": 1}]))
    assert monitor_commands.monitor_run.callback.__wrapped__(
        str(tmp_path / "suite.yaml"), None, None, None, None, None, quiet=True, timeout_config=TimeoutConfig()
    ) == [{"row": 1}]

    monkeypatch.setattr(monitor_commands, "load_monitor_config", Mock(side_effect=ValueError("bad")))
    with pytest.raises(click.ClickException):
        monitor_commands.monitor_run.callback.__wrapped__(
            str(tmp_path / "suite.yaml"), None, None, None, None, None, quiet=True, timeout_config=TimeoutConfig()
        )

    log = tmp_path / "log.jsonl"
    log.write_text(
        '{"timestamp": "2026-01-01T00:00:00+00:00", "kind": "http", "target": "a", "status": "ok", "latency_ms": 1}\n',
        encoding="utf-8",
    )
    report = monitor_commands.monitor_report.callback(str(log), None, None, None)
    assert report[0]["target"] == "a"

    empty = tmp_path / "empty.jsonl"
    empty.write_text("", encoding="utf-8")
    with pytest.raises(click.ClickException):
        monitor_commands.monitor_report.callback(str(empty), None, None, None)

    monkeypatch.setattr(monitor_commands, "send_webhook", Mock(return_value={"status": "ok"}))
    assert monitor_commands.monitor_alert_webhook.callback.__wrapped__("https://hook", "msg", TimeoutConfig()) == [
        {"status": "ok"}
    ]
