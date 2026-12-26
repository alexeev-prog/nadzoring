"""Tests for result export formats and dashboard preferences."""

from __future__ import annotations

import json
import stat
from typing import Any

import pytest

from nadzoring.web import export, preferences


def _result(data: Any = None, **overrides: Any) -> dict[str, Any]:
    """Build a minimal dashboard result."""
    base: dict[str, Any] = {
        "command": "dns idn",
        "ok": True,
        "exit_code": 0,
        "duration_ms": 12.5,
        "data": data,
        "timed_out": False,
        "error": None,
    }
    base.update(overrides)
    return base


def test_export_helpers_and_names():
    """Name sanitisation, number handling, escaping and cell formatting."""
    assert export._sanitize_name("DNS IDN! 123") == "dns_idn_123"
    assert export._sanitize_name("!!!") == "value"
    assert export._sanitize_name("123 command") == "_123_command"
    assert len(export._sanitize_name("a" * 200)) == 80
    assert export._is_number(1) is True
    assert export._is_number(1.5) is True
    assert export._is_number(True) is False
    assert export._is_number("1") is False
    assert export._is_number(float("inf")) is False
    assert export._label_value('a"b\\c\nd') == 'a\\"b\\\\c\\nd'
    assert len(export._label_value("x" * 300)) == 200
    assert export._format_number(5) == "5"
    assert export._format_number(5.0) == "5"
    assert export._format_number(1.25) == "1.25"
    assert export._cell_text(None) == ""
    assert export._cell_text(True) == "true"
    assert export._cell_text(False) == "false"
    assert export._cell_text("text") == "text"
    assert export._cell_text(4) == "4"
    assert export._cell_text({"a": 1}) == '{"a": 1}'

    row = {"kind": "http", "target": "example.com", "empty": "", "none": None, "nested": {"x": 1}, "port": 443}
    assert export._collect_labels(row) == {"kind": "http", "target": "example.com", "port": "443"}
    info_row: dict[str, Any] = {"none": None, "deep": {"x": 1}, "empty": " "}
    info_row.update({f"k{index}": f"v{index}" for index in range(12)})
    info = export._info_labels(info_row)
    assert len(info) == 8
    assert info["k0"] == "v0"
    assert "empty" not in info

    nested = {
        "a": {"b": {"c": 1, "deep": {"d": {"e": {"f": 9}}}}},
        "flag": True,
        "text": "x",
        "n": 2,
    }
    flattened = export._flatten_row(nested)
    assert flattened["n"] == 2
    assert flattened["flag"] is True
    assert flattened["a_b_c"] == 1
    assert not any(key.startswith("a_b_deep") for key in flattened)
    assert export._flatten_row({"a": {"b": 1}}, depth=5) == {}


def test_rows_and_text_formats():
    """JSON, CSV, Markdown and YAML exports cover all data shapes."""
    assert export._rows_from_data([]) == ([], [])
    assert export._rows_from_data(None) == ([], [])
    assert export._rows_from_data({"a": 1, "b": {"x": 2}}) == (["key", "value"], [["a", "1"], ["b", '{"x": 2}']])
    assert export._rows_from_data([1, {"a": 2}]) == (["value"], [["1"], ['{"a": 2}']])
    assert export._rows_from_data([1, 2]) == (["value"], [["1"], ["2"]])
    assert export._rows_from_data(7) == (["value"], [["7"]])
    headers, rows = export._rows_from_data([{"a": 1, "b": "x|y"}, {"a": 2, "b": "line\nbreak"}])
    assert headers == ["a", "b"]
    assert rows[1][1] == "line\nbreak"

    result = _result([{"a": 1, "b": "x|y"}, {"a": 2, "b": "line\nbreak"}])
    markdown = export._export_markdown(result)
    assert "| a | b |" in markdown
    assert "x\\|y" in markdown
    assert "line break" in markdown
    assert export._export_markdown(_result([])) == "_No data._\n"
    many = _result([{"a": index} for index in range(1001)])
    assert "_Showing 1000 of 1001 rows._" in export._export_markdown(many)

    csv_text = export._export_csv(result)
    assert csv_text.splitlines()[0] == "a,b"
    assert "1,x|y" in csv_text
    assert export._export_csv(_result([])) == ""

    json_text = export.export_result("json", result)["content"]
    assert json.loads(json_text)["command"] == "dns idn"
    yaml_text = export.export_result("yaml", _result([{"a": 1}]))["content"]
    assert "a: 1" in yaml_text
    markdown_export = export.export_result("markdown", result)
    assert markdown_export["filename"] == "nadzoring-dns-idn.md"
    assert markdown_export["content_type"].startswith("text/markdown")


def test_prometheus_metrics_for_all_shapes():
    """Prometheus export handles probes, nested rows, info metrics and meta."""
    observation = _result([
        {"kind": "http", "target": "https://example.com", "status": "ok", "latency_ms": 12.5, "data": {"status_code": 200}},
        {"kind": "tcp", "target": "example.com:443", "status": "down", "latency_ms": None},
        {"kind": "cert", "target": "example.com", "status": "", "latency_ms": 5},
        {"domain": "example.com", "records": 3, "nested": {"ttl": 60, "label": "x"}},
        {"message": "no numeric fields"},
        {},
    ])
    text = export.render_prometheus(observation)
    assert "# TYPE nadzoring_command_success gauge" in text
    assert 'nadzoring_command_success{command="dns idn"} 1' in text
    assert "nadzoring_command_duration_milliseconds" in text
    assert "nadzoring_command_exit_code" in text
    assert "nadzoring_command_timed_out" in text
    assert 'nadzoring_probe_latency_milliseconds{command="dns idn",kind="http",status="ok",target="https://example.com"} 12.5' in text
    assert 'nadzoring_probe_success{command="dns idn",kind="http",status="ok",target="https://example.com"} 1' in text
    assert 'nadzoring_probe_success{command="dns idn",kind="tcp",status="down",target="example.com:443"} 0' in text
    assert 'nadzoring_probe_latency_milliseconds{command="dns idn",kind="cert",target="example.com"} 5' in text
    assert 'nadzoring_dns_idn_records{command="dns idn",domain="example.com"}' in text
    assert 'nadzoring_dns_idn_nested_ttl{command="dns idn",domain="example.com"} 60' in text
    assert 'nadzoring_dns_idn_info{command="dns idn",message="no numeric fields"} 1' in text
    assert 'nadzoring_dns_idn_info{command="dns idn",row="5"} 1' in text
    assert 'nadzoring_dns_idn_data_status_code{command="dns idn",kind="http",status="ok",target="https://example.com"} 200' in text

    scalar = export.render_prometheus(_result("plain", command="", ok=False, exit_code=True, duration_ms="bad", timed_out=True))
    assert 'nadzoring_command_success{command="result"} 0' in scalar
    assert "nadzoring_command_exit_code" not in scalar
    assert "nadzoring_command_duration_milliseconds" not in scalar
    assert 'nadzoring_command_timed_out{command="result"} 1' in scalar
    assert 'nadzoring_result_info{command="result",value="plain"} 1' in scalar
    assert 'nadzoring_result_value{command="result",row="0"} 7' in export.render_prometheus(_result([7], command="result"))

    mapping = export.render_prometheus(_result({"count": 2, "flag": True, "kind": "x", "target": "y", "status": "ok", "latency_ms": 3}))
    assert 'nadzoring_probe_latency_milliseconds{command="dns idn",kind="x",status="ok",target="y"} 3' in mapping
    assert export.render_prometheus(_result(None)) .startswith("# HELP nadzoring_command_duration_milliseconds")

    builder = export._PrometheusBuilder("demo command")
    builder.add("nadzoring_test", {}, value=float("inf"))
    builder.add("nadzoring_test", {"flag": "yes"}, value=True)
    builder.add("nadzoring_test", {"flag": "no"}, value=2.5)
    rendered = builder.render(_result(None))
    assert 'nadzoring_test{command="demo command",flag="yes"} 1' in rendered
    assert 'nadzoring_test{command="demo command",flag="no"} 2.5' in rendered
    assert "inf" not in rendered


def test_grafana_export_and_validation():
    """Grafana export builds an importable dashboard model; inputs validate."""
    payload = export.export_result("grafana", _result([{"kind": "http", "target": "a", "status": "ok", "latency_ms": 4}]))
    dashboard = json.loads(payload["content"])
    assert dashboard["title"] == "Nadzoring — dns idn"
    assert dashboard["uid"] == "nadzoring-dns_idn"
    assert dashboard["schemaVersion"] == 39
    assert [panel["type"] for panel in dashboard["panels"]] == ["stat", "stat", "stat", "timeseries", "text"]
    assert dashboard["panels"][0]["targets"][0]["expr"] == 'nadzoring_command_success{command="dns idn"}'
    assert dashboard["templating"]["list"][0]["name"] == "DS_PROMETHEUS"
    assert "| kind | target | status | latency_ms |" in dashboard["panels"][4]["options"]["content"]
    assert payload["filename"] == "nadzoring-dns-idn.grafana.json"
    assert payload["content_type"].startswith("application/json")
    no_command = json.loads(export.render_grafana({"ok": True, "data": None}))["title"]
    assert "result" in no_command

    for fmt in export.EXPORT_FORMATS:
        exported = export.export_result(fmt, _result([{"x": 1}]))
        assert exported["format"] == fmt
        assert exported["filename"].startswith("nadzoring-dns-idn.")
        assert exported["content"]
    with pytest.raises(TypeError, match="'result'"):
        export.export_result("json", [])  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="Unsupported"):
        export.export_result("pdf", _result())
    with pytest.raises(ValueError, match="command"):
        export.export_result("json", {"ok": True})
    with pytest.raises(ValueError, match="command"):
        export.export_result("json", {"command": " "})
    assert export.export_result("json", _result(command="!!!"))["filename"] == "nadzoring-result.json"


def test_preferences_defaults_and_paths(tmp_path):
    """Defaults, paths and empty updates behave predictably."""
    assert preferences.preferences_path(tmp_path / "events.jsonl") == tmp_path / "preferences.json"
    defaults = preferences.default_preferences(run_timeout=7)
    assert defaults.run_timeout == 7.0
    assert defaults.to_dict()["theme"] == "dark"
    assert defaults.to_dict()["accent"] == "default"
    assert preferences.update_preferences(defaults, {}) == defaults


def test_preferences_update_valid_and_invalid(tmp_path):
    """Exercise every preference field and invalid payload branches."""
    defaults = preferences.default_preferences(run_timeout=30)
    imported = preferences.update_preferences(defaults, {"run_timeout": 12})
    assert imported.run_timeout == 12.0
    full = preferences.update_preferences(
        defaults,
        {
            "theme": "light",
            "accent": "violet",
            "default_view": "monitoring",
            "run_timeout": 15,
            "auto_refresh_seconds": 15,
            "table_rows": 500,
            "compact": True,
            "show_charts": False,
            "default_export_format": "prometheus",
            "monitoring_history_hours": 48,
            "monitoring_refresh_seconds": 15,
            "history_default_hours": 72,
            "logs_default_limit": 100,
            "default_report_format": "markdown",
            "confirm_destructive": False,
            "chart_points": 240,
            "reduce_motion": True,
        },
    )
    assert full.to_dict() == {
        "theme": "light",
        "accent": "violet",
        "language": "en",
        "default_view": "monitoring",
        "run_timeout": 15.0,
        "auto_refresh_seconds": 15,
        "table_rows": 500,
        "compact": True,
        "show_charts": False,
        "default_export_format": "prometheus",
        "monitoring_history_hours": 48,
        "monitoring_refresh_seconds": 15,
        "history_default_hours": 72,
        "logs_default_limit": 100,
        "default_report_format": "markdown",
        "confirm_destructive": False,
        "chart_points": 240,
        "reduce_motion": True,
        "retention_days": 0,
        "max_pipeline_runs": 100,
        "max_artifact_mb": 100,
        "crypto_mode": False,
        "crypto_symmetric_cipher": "aes-256-gcm",
        "crypto_key_algorithm": "rsa",
        "crypto_rsa_bits": 2048,
        "crypto_ec_curve": "secp256r1",
        "crypto_hash_algorithm": "sha256",
        "crypto_cert_days": 365,
        "crypto_tls_min_version": "1.2",
        "crypto_require_pfs": True,
        "crypto_min_key_bits": 2048,
        "crypto_allowed_hashes": ["sha256", "sha384", "sha512"],
        "crypto_ssh_algorithm": "ed25519",
        "ui_scale": 100,
        "corner_style": "default",
        "sidebar_collapsed": False,
        "ui_animations": True,
        "show_header_tabs": True,
        "encrypt_pipelines": False,
        "encrypt_results": False,
        "ui_state": {},
    }
    for accent in preferences.ACCENT_CHOICES:
        assert preferences.update_preferences(defaults, {"accent": accent}).accent == accent
    assert preferences.update_preferences(defaults, {"monitoring_history_hours": 1}).monitoring_history_hours == 1
    assert preferences.update_preferences(defaults, {"monitoring_history_hours": 168}).monitoring_history_hours == 168
    assert preferences.update_preferences(defaults, {"monitoring_refresh_seconds": 0}).monitoring_refresh_seconds == 0
    assert preferences.update_preferences(defaults, {"monitoring_refresh_seconds": 300}).monitoring_refresh_seconds == 300
    for hours in (1, 6, 24, 72, 168):
        assert preferences.update_preferences(defaults, {"history_default_hours": hours}).history_default_hours == hours
    for limit in (50, 100, 200, 500):
        assert preferences.update_preferences(defaults, {"logs_default_limit": limit}).logs_default_limit == limit
    for points in (60, 120, 240, 480):
        assert preferences.update_preferences(defaults, {"chart_points": points}).chart_points == points
    assert preferences.update_preferences(defaults, {"confirm_destructive": False}).confirm_destructive is False
    assert preferences.update_preferences(defaults, {"reduce_motion": True}).reduce_motion is True
    assert preferences.update_preferences(defaults, {"auto_refresh_seconds": 0}).auto_refresh_seconds == 0
    assert preferences.update_preferences(defaults, {"auto_refresh_seconds": 5}).auto_refresh_seconds == 5
    assert preferences.update_preferences(defaults, {"auto_refresh_seconds": 300}).auto_refresh_seconds == 300
    for row_choice in (50, 100, 250):
        assert preferences.update_preferences(defaults, {"table_rows": row_choice}).table_rows == row_choice

    invalid_cases: list[tuple[Any, type[Exception], str]] = [
        ([], TypeError, "'settings'"),
        ({"unknown": 1}, ValueError, "Unknown setting"),
        ({"theme": "blue"}, ValueError, "theme"),
        ({"theme": 1}, ValueError, "theme"),
        ({"accent": "purple"}, ValueError, "accent"),
        ({"accent": 3}, ValueError, "accent"),
        ({"default_view": "nope"}, ValueError, "default_view"),
        ({"run_timeout": True}, ValueError, "run_timeout"),
        ({"run_timeout": "10"}, ValueError, "run_timeout"),
        ({"run_timeout": 0}, ValueError, "run_timeout"),
        ({"run_timeout": 601}, ValueError, "run_timeout"),
        ({"auto_refresh_seconds": True}, ValueError, "auto_refresh_seconds"),
        ({"auto_refresh_seconds": "5"}, ValueError, "auto_refresh_seconds"),
        ({"auto_refresh_seconds": 4}, ValueError, "auto_refresh_seconds"),
        ({"auto_refresh_seconds": 301}, ValueError, "auto_refresh_seconds"),
        ({"table_rows": True}, ValueError, "table_rows"),
        ({"table_rows": "50"}, ValueError, "table_rows"),
        ({"table_rows": 123}, ValueError, "table_rows"),
        ({"compact": "yes"}, TypeError, "compact"),
        ({"show_charts": 1}, TypeError, "show_charts"),
        ({"default_export_format": "xml"}, ValueError, "default_export_format"),
        ({"monitoring_history_hours": True}, ValueError, "monitoring_history_hours"),
        ({"monitoring_history_hours": "24"}, ValueError, "monitoring_history_hours"),
        ({"monitoring_history_hours": 0}, ValueError, "monitoring_history_hours"),
        ({"monitoring_history_hours": 169}, ValueError, "monitoring_history_hours"),
        ({"monitoring_refresh_seconds": True}, ValueError, "monitoring_refresh_seconds"),
        ({"monitoring_refresh_seconds": "5"}, ValueError, "monitoring_refresh_seconds"),
        ({"monitoring_refresh_seconds": 4}, ValueError, "monitoring_refresh_seconds"),
        ({"monitoring_refresh_seconds": 301}, ValueError, "monitoring_refresh_seconds"),
        ({"history_default_hours": True}, ValueError, "history_default_hours"),
        ({"history_default_hours": 2}, ValueError, "history_default_hours"),
        ({"logs_default_limit": 51}, ValueError, "logs_default_limit"),
        ({"default_report_format": "pdf"}, ValueError, "default_report_format"),
        ({"confirm_destructive": "yes"}, TypeError, "confirm_destructive"),
        ({"chart_points": 121}, ValueError, "chart_points"),
        ({"reduce_motion": 1}, TypeError, "reduce_motion"),
    ]
    for payload, error_type, message in invalid_cases:
        with pytest.raises(error_type, match=message):
            preferences.update_preferences(defaults, payload)

    path = tmp_path / "preferences.json"
    assert preferences.load_preferences(path, default_run_timeout=7) == preferences.default_preferences(run_timeout=7)
    preferences.save_preferences(full, path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert preferences.load_preferences(path, default_run_timeout=7) == full
    path.write_text("{", encoding="utf-8")
    assert preferences.load_preferences(path, default_run_timeout=7).run_timeout == 7.0
    path.write_text("[]", encoding="utf-8")
    assert preferences.load_preferences(path, default_run_timeout=7).theme == "dark"
    path.write_text('{"theme": "bad"}', encoding="utf-8")
    assert preferences.load_preferences(path, default_run_timeout=7).theme == "dark"
    directory = tmp_path / "dir"
    directory.mkdir()
    assert preferences.load_preferences(directory).theme == "dark"
