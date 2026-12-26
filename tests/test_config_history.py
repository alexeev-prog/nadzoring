"""Configuration and history persistence tests."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import click
import pytest

from nadzoring import config, history
from nadzoring.commands import config_commands, history_commands


def test_default_paths_use_xdg(monkeypatch, tmp_path):
    """XDG overrides drive both configuration and history locations."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    assert config.default_config_path() == tmp_path / "cfg" / "nadzoring" / "nadzoring.toml"
    assert config.default_history_path() == tmp_path / "state" / "nadzoring" / "history.jsonl"


def test_default_paths_without_xdg(monkeypatch):
    """Home-directory fallbacks apply when XDG variables are absent."""
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    assert config.default_config_path().name == "nadzoring.toml"
    assert config.default_history_path().name == "history.jsonl"


def test_resolve_config_path_precedence(monkeypatch, tmp_path):
    """Explicit path wins over the environment and the default."""
    explicit = tmp_path / "explicit.toml"
    env_path = tmp_path / "env.toml"
    monkeypatch.setenv(config.CONFIG_ENV_VAR, str(env_path))
    assert config.resolve_config_path(explicit) == explicit
    assert config.resolve_config_path() == env_path
    monkeypatch.delenv(config.CONFIG_ENV_VAR)
    assert config.resolve_config_path().name == "nadzoring.toml"


def test_load_config_missing_file(tmp_path):
    """A missing file yields defaults without a source."""
    loaded = config.load_config(tmp_path / "absent.toml")
    assert loaded.output == "table"
    assert loaded.source is None


def test_load_config_full(tmp_path):
    """Every documented key is parsed from the TOML file."""
    path = tmp_path / "nadzoring.toml"
    path.write_text(
        """
[cli]
output = "json"
no_color = true
proxy = "socks5://127.0.0.1:1080"

[timeouts]
timeout = 12
connect = 3
read = 7

[dns]
nameservers = ["9.9.9.9", " 1.1.1.1 "]

[monitor]
interval = 15
webhook_url = "https://example.com/hook"
history_file = "~/hist.jsonl"
""",
        encoding="utf-8",
    )
    loaded = config.load_config(path)
    assert loaded.output == "json"
    assert loaded.no_color is True
    assert loaded.proxy == "socks5://127.0.0.1:1080"
    assert loaded.timeout == 12.0
    assert loaded.nameservers == ("9.9.9.9", "1.1.1.1")
    assert loaded.monitor_interval == 15.0
    assert loaded.webhook_url == "https://example.com/hook"
    assert loaded.history_file == "~/hist.jsonl"
    assert loaded.source == path


def test_load_config_invalid_toml(tmp_path):
    """Malformed TOML is ignored with defaults."""
    path = tmp_path / "bad.toml"
    path.write_text("[cli", encoding="utf-8")
    loaded = config.load_config(path)
    assert loaded.output == "table"
    assert loaded.source == path


def test_load_config_unreadable(tmp_path, monkeypatch):
    """OS errors while reading are handled gracefully."""
    path = tmp_path / "conf.toml"
    path.write_text("[cli]\noutput='json'\n", encoding="utf-8")
    monkeypatch.setattr(Path, "open", lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("boom")))
    loaded = config.load_config(path)
    assert loaded.output == "table"


def test_read_toml_non_mapping(monkeypatch, tmp_path):
    """Non-mapping TOML results are discarded."""
    monkeypatch.setattr(config.tomllib, "load", lambda _handle: ["not", "a", "mapping"])
    assert config._read_toml(tmp_path / "x.toml") == {}


def test_mapping_validation_and_defaults():
    """Invalid section types and values fall back to defaults."""
    loaded = config.config_from_mapping({
        "cli": "broken",
        "timeouts": {"timeout": -1, "connect": True, "read": "fast"},
        "dns": {"nameservers": ["", 42, "1.1.1.1"]},
        "monitor": {"interval": 0},
    })
    assert loaded.output == "table"
    assert loaded.timeout == config.DEFAULT_LIFETIME_TIMEOUT
    assert loaded.connect_timeout == config.DEFAULT_CONNECT_TIMEOUT
    assert loaded.read_timeout == config.DEFAULT_READ_TIMEOUT
    assert loaded.nameservers == ("1.1.1.1",)
    assert config.config_from_mapping({"dns": {"nameservers": []}}).nameservers == config.DEFAULT_RESOLVERS
    assert loaded.monitor_interval == config.DEFAULT_MONITOR_INTERVAL

    empty = config.config_from_mapping({"cli": {"output": "   "}, "dns": {"nameservers": "nope"}})
    assert empty.output == "table"
    assert empty.nameservers == config.DEFAULT_RESOLVERS


def test_active_config_context_lookup():
    """The nearest Click context with a config object wins."""
    expected = config.NadzoringConfig(output="yaml")
    root = click.Context(click.Command("root"))
    root.obj = {"config": expected}
    child = click.Context(click.Command("child"), parent=root)
    with child:
        assert config.active_config() is expected

    orphan = click.Context(click.Command("orphan"))
    orphan.obj = {"config": "not-a-config"}
    with orphan:
        assert config.active_config().output == "table"
    assert config.active_config().output == "table"


def test_write_default_config(tmp_path):
    """The template is written once and protected from overwrite."""
    path = tmp_path / "nested" / "nadzoring.toml"
    written = config.write_default_config(path)
    assert written == path
    assert written.read_text(encoding="utf-8")
    with pytest.raises(FileExistsError):
        config.write_default_config(path)
    assert config.write_default_config(path, overwrite=True) == path


def test_config_as_dict_source():
    """Flattened configuration reports its source and defaults."""
    source = Path("/tmp/nadzoring.toml")
    config_obj = config.NadzoringConfig(
        proxy="socks5://proxy:1080",
        webhook_url="https://hook",
        history_file="/tmp/hist",
        source=source,
    )
    flat = config.config_as_dict(config_obj)
    assert flat["source"] == str(source)
    assert flat["proxy"] == "socks5://proxy:1080"
    assert flat["history_file"] == "/tmp/hist"
    assert config.config_as_dict(config.NadzoringConfig())["source"] == "defaults"


def test_config_commands(monkeypatch, tmp_path):
    """Config commands show, resolve and create files."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    shown = config_commands.show_config.callback.__call__()
    assert shown[0]["source"] == "defaults"
    path_row = config_commands.config_path.callback.__call__()
    assert path_row[0]["exists"] is False
    target = tmp_path / "custom.toml"
    written = config_commands.init_config.callback(target_path=str(target), force=False)
    assert written[0]["status"] == "written"
    with pytest.raises(click.ClickException):
        config_commands.init_config.callback(target_path=str(target), force=False)
    assert config_commands.init_config.callback(target_path=str(target), force=True)[0]["status"] == "written"
    monkeypatch.setattr(
        config_commands,
        "write_default_config",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("denied")),
    )
    with pytest.raises(click.ClickException):
        config_commands.init_config.callback(target_path=str(target), force=True)


def test_history_persistence(tmp_path):
    """Observations round-trip through the JSONL file."""
    path = tmp_path / "nested" / "history.jsonl"
    observation = history.Observation(
        timestamp=history.utc_now(),
        kind="http",
        target="https://example.com",
        status="ok",
        latency_ms=12.5,
        details={"code": 200},
    )
    assert history.append_observation(observation, path) == path
    loaded = history.load_history(path)
    assert loaded[0]["target"] == "https://example.com"

    stored = history.record_probe(
        kind="tcp",
        target="example.com:443",
        status="down",
        latency_ms=None,
        details={"port": 443},
        path=path,
    )
    assert stored.kind == "tcp"


def test_load_history_skips_invalid_lines(tmp_path, monkeypatch):
    """Blank, invalid and non-object lines are ignored."""
    path = tmp_path / "history.jsonl"
    path.write_text('{"kind": "http"}\nnot-json\n[1,2]\n\n', encoding="utf-8")
    assert history.load_history(path) == [{"kind": "http"}]
    assert history.load_history(tmp_path / "absent.jsonl") == []

    monkeypatch.setattr(Path, "read_text", lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("boom")))
    assert history.load_history(path) == []


def test_filter_history_window_kind_and_target():
    """Age, kind and target filters combine."""
    now = datetime.now(UTC)
    records = [
        {"timestamp": (now - timedelta(hours=1)).isoformat(), "kind": "http", "target": "a"},
        {"timestamp": (now - timedelta(hours=30)).isoformat(), "kind": "http", "target": "a"},
        {"timestamp": "invalid", "kind": "tcp", "target": "b"},
        {"timestamp": (now - timedelta(hours=1)).replace(tzinfo=None).isoformat(), "kind": "tcp", "target": "b"},
    ]
    assert len(history.filter_history(records, hours=2)) == 2
    assert len(history.filter_history(records, kind="http")) == 2
    assert len(history.filter_history(records, target="b")) == 2
    assert history.filter_history(records, hours=2, target="missing") == []
    assert history.filter_history([{"timestamp": 123}], hours=2) == []


def test_percentile_validation_and_interpolation():
    """Percentiles validate input and interpolate between samples."""
    with pytest.raises(ValueError, match="at least one"):
        history.percentile([], 0.5)
    with pytest.raises(ValueError, match="between"):
        history.percentile([1.0], 1.5)
    assert history.percentile([1.0], 0.5) == 1.0
    assert history.percentile([0.0, 10.0], 0.25) == 2.5


def test_latency_summary_and_success_rate():
    """Latency summaries and success rates handle empty and mixed inputs."""
    assert history.summarize_latency([]) is None
    summary = history.summarize_latency([10.0, 20.0, 30.0])
    assert summary is not None
    assert summary.count == 3
    assert summary.p95 >= summary.median
    assert summary.as_dict()["avg_ms"] == 20.0
    assert history.success_rate([]) == 0.0
    assert history.success_rate([{"status": "ok"}, {"status": "down"}]) == 50.0


def test_history_summary_and_trends():
    """Aggregation and trends cover latency and success metrics."""
    records = [
        {"timestamp": "t1", "kind": "http", "target": "a", "status": "ok", "latency_ms": 100.0},
        {"timestamp": "t2", "kind": "http", "target": "a", "status": "ok", "latency_ms": 120.0},
        {"timestamp": "t3", "kind": "tcp", "target": "b", "status": "down"},
        {"timestamp": "t4", "kind": "tcp", "target": "b", "status": "ok"},
    ]
    summary = history.history_summary(records)
    assert len(summary) == 2
    assert summary[0]["samples"] == 2
    assert "avg_ms" not in summary[1]

    latency_rows = history.history_trend(records)
    assert latency_rows[0]["direction"] == "degrading"
    success_rows = history.history_trend(records, metric="success")
    assert success_rows[1]["direction"] == "improving"
    assert history.history_trend([records[0]]) == []


def test_trend_direction_thresholds():
    """Direction thresholds respect whether lower is better."""
    assert history.trend_direction(1.0) == "stable"
    assert history.trend_direction(-20.0) == "improving"
    assert history.trend_direction(20.0) == "degrading"
    assert history.trend_direction(20.0, lower_is_better=False) == "improving"
    assert history.trend_direction(-20.0, lower_is_better=False) == "degrading"


def test_history_trend_zero_baseline():
    """Zero baselines do not divide by zero."""
    records = [
        {"kind": "x", "target": "t", "status": "down", "latency_ms": 0.0},
        {"kind": "x", "target": "t", "status": "ok", "latency_ms": 0.0},
    ]
    assert history.history_trend(records)[0]["delta_pct"] == 0.0
    records[1]["latency_ms"] = 5.0
    assert history.history_trend(records)[0]["delta_pct"] == 100.0


def test_history_commands(monkeypatch, tmp_path):
    """History commands read, aggregate and locate the store."""
    path = tmp_path / "history.jsonl"
    history.record_probe(kind="http", target="a", status="ok", latency_ms=10.0, path=path)
    history.record_probe(kind="http", target="a", status="ok", latency_ms=20.0, path=path)
    shown = history_commands.show_history.callback(file=str(path), hours=24.0, kind="http", target="a", limit=10)
    assert len(shown) == 2
    summary = history_commands.summarize_history.callback(file=str(path), hours=None, kind=None, target=None)
    assert summary[0]["samples"] == 2
    trend = history_commands.trend_history.callback(
        file=str(path), hours=None, kind=None, target=None, metric="latency"
    )
    assert trend[0]["samples"] == 2


def test_history_commands_path_and_filters(tmp_path):
    """Path command reports the default and filters are optional."""
    row = history_commands.history_path.callback()
    assert row[0]["path"].endswith("history.jsonl")
    path = tmp_path / "history.jsonl"
    assert history_commands.show_history.callback(file=str(path), hours=None, kind=None, target=None, limit=5) == []


def test_load_config_metrics_token_env_and_file(tmp_path, monkeypatch):
    """Environment token and token-file settings override TOML safely."""
    path = tmp_path / "nadzoring.toml"
    path.write_text('[web]\nmetrics_token = "config-token"\n', encoding="utf-8")
    monkeypatch.delenv(config.METRICS_TOKEN_ENV_VAR, raising=False)
    monkeypatch.delenv(config.METRICS_TOKEN_FILE_ENV_VAR, raising=False)
    assert config.load_config(path).web_metrics_token == "config-token"

    monkeypatch.setenv(config.METRICS_TOKEN_ENV_VAR, "env-token")
    assert config.load_config(path).web_metrics_token == "env-token"

    monkeypatch.delenv(config.METRICS_TOKEN_ENV_VAR)
    token_file = tmp_path / "token"
    token_file.write_text(" file-token\n", encoding="utf-8")
    monkeypatch.setenv(config.METRICS_TOKEN_FILE_ENV_VAR, str(token_file))
    assert config.load_config(path).web_metrics_token == "file-token"

    monkeypatch.setenv(config.METRICS_TOKEN_FILE_ENV_VAR, str(tmp_path / "missing-token"))
    assert config.load_config(path).web_metrics_token == "config-token"
