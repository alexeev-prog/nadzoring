"""Broad quality tests covering every CLI command and shared contracts."""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner

from nadzoring import history
from nadzoring.cli import cli
from nadzoring.web import analytics, catalog, export, runner


def _sample_value(param: dict) -> object:
    """Build a minimal valid value for a catalog parameter."""
    if param.get("is_flag"):
        return False
    kind = param.get("type", {}).get("kind", "str")
    spec = param.get("type", {})
    if kind == "choice":
        return str(spec["choices"][0])
    if kind == "int":
        if spec.get("min") is not None:
            return int(spec["min"])
        if spec.get("max") is not None:
            return int(spec["max"])
        return 1
    if kind == "float":
        if spec.get("min") is not None:
            return float(spec["min"])
        if spec.get("max") is not None:
            return float(spec["max"])
        return 1.0
    if kind == "bool":
        return True
    if kind == "path":
        return "/tmp/nadzoring-placeholder"
    return "example.com"


def _sample_values(entry: dict) -> dict[str, object]:
    """Build minimal values for every visible catalog parameter."""
    values: dict[str, object] = {}
    for param in entry["params"]:
        name = param["name"]
        if param.get("hidden") or name in runner._IGNORED_PARAMS:
            continue
        sample = _sample_value(param)
        if param.get("multiple"):
            if param["kind"] == "option" and param["type"].get("kind") == "choice":
                sample = [sample]
            elif param["kind"] == "argument":
                sample = [sample]
            else:
                sample = [sample]
        elif param["kind"] == "argument" and param.get("nargs") == -1:
            sample = [sample]
        values[name] = sample
    return values


def test_every_cli_group_and_command_help_exits_cleanly():
    """Every Click group and leaf command exposes working --help output."""
    entries = catalog.build_catalog()
    paths = {tuple(entry["path"]) for entry in entries}
    group_paths = {
        path[:index]
        for path in paths
        for index in range(1, len(path))
    }
    runner_cli = CliRunner()
    for path in sorted(paths | group_paths):
        result = runner_cli.invoke(cli, [*path, "--help"])
        assert result.exit_code == 0, (path, result.output, result.exception)
        assert "Usage:" in result.output or "Commands:" in result.output
    assert len(entries) > 50


def test_every_catalog_command_builds_valid_argv_with_minimal_values():
    """All catalog entries accept generated values and produce safe argv lists."""
    entries = catalog.build_catalog()
    ids = [entry["id"] for entry in entries]
    assert len(ids) == len(set(ids))
    for entry in entries:
        assert entry["id"] == " ".join(entry["path"])
        assert entry["id"]
        assert entry["help"] or entry["short_help"]
        json.dumps(entry["params"])
        values = _sample_values(entry)
        normalised = runner.validate_values(entry, values)
        argv = runner.build_argv(entry, normalised, python_executable="python")
        assert argv[:3] == ["python", "-m", "nadzoring"]
        assert argv[3 : 3 + len(entry["path"])] == entry["path"]
        assert all(isinstance(item, str) and "\x00" not in item for item in argv[3:])
        if entry["supports_output"]:
            assert argv[-2:] == ["--output", "json"] or "--output" in argv
        if entry["supports_reports"]:
            assert entry["report_formats"]
    assert len(entries) == len(catalog.build_catalog())


def test_history_analytics_and_export_public_contracts():
    """History filtering, analytics bounds and Prometheus export helpers agree."""
    assert history.percentile([1.0], 0.5) == 1.0
    assert history.percentile([1.0, 2.0, 3.0], 0.5) == 2.0
    with pytest.raises(ValueError):
        history.percentile([], 0.5)
    with pytest.raises(ValueError):
        history.percentile([1.0], 1.5)

    records = [
        {"timestamp": "2020-01-01T00:00:00+00:00", "kind": "http", "target": "a", "status": "ok", "latency_ms": 10},
        {"timestamp": "bad", "kind": "http", "target": "a", "status": "down"},
        {"timestamp": "2020-01-01T00:00:00+00:00", "kind": "tcp", "target": "b", "status": "unknown", "latency_ms": 5},
        {"timestamp": "2020-01-01T00:01:00+00:00", "kind": "http", "target": "a", "status": "ok", "latency_ms": 20},
    ]
    filtered = history.filter_history(records, kind="http")
    assert len(filtered) == 3
    assert history.filter_history(records, target="b")[0]["kind"] == "tcp"
    assert history.filter_history(records, hours=1) == []
    summary = history.history_summary(records)
    assert {row["target"] for row in summary} == {"a", "b"}
    assert history.success_rate([]) == 0.0
    assert history.success_rate(records) == 50.0
    trend = history.history_trend(records)
    assert trend and all("direction" in row for row in trend)

    series = analytics.history_series(records, max_points=2)
    assert all(len(item["points"]) <= 2 for item in series)
    assert analytics.history_series(records, max_points=0)[0]["points"]
    run_points = analytics.run_series([{"timestamp": "t2", "duration_ms": 2.0, "ok": True, "command": "b"}, {"timestamp": "t1", "duration_ms": 1.0, "ok": False, "command": "a"}])
    assert [point["command"] for point in run_points] == ["a", "b"]
    assert analytics.status_counts([{"status": "OK"}, {"status": None}, {"status": "custom"}])["ok"] == 1
    assert analytics.status_counts([]) == {"ok": 0, "degraded": 0, "down": 0, "error": 0}

    result = {
        "command": "dns idn",
        "ok": True,
        "exit_code": 0,
        "duration_ms": 12.5,
        "data": [{"a": 1}],
        "timed_out": False,
        "error": None,
    }
    assert export.escape_label('a"b\\c\nd') == 'a\\"b\\\\c\\nd'
    assert export._label_value('a"b') == export.escape_label('a"b')
    assert export.format_number(5) == "5"
    assert export.format_number(5.5) == "5.5"
    assert export._format_number(5.5) == export.format_number(5.5)
    assert export.export_result("prometheus", result)["filename"] == "nadzoring-dns-idn.prom"
    assert export.export_result("grafana", result)["filename"] == "nadzoring-dns-idn.grafana.json"
    assert json.loads(export.export_result("json", result)["content"])["command"] == "dns idn"
