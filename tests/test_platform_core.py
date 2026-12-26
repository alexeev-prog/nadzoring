"""Tests for platform modules: preferences, retention, alerts, tokens, backup and pipeline extensions."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from nadzoring.pipeline import engine, library, schema, store, versions
from nadzoring.thirdparty.models import ToolDefinition
from nadzoring.utils.storage import atomic_write_json
from nadzoring.web import alerts, backup, notifications, preferences, reports, retention, thirdparty_editor, tokens, widgets
from nadzoring.web.catalog import catalog_index
from nadzoring.web.runner import CommandResult


def _run(coro):
    return asyncio.run(coro)


def test_preferences_platform_fields_and_validation():
    """Language, accent hex, retention and ui_state validate exact boundaries."""
    defaults = preferences.default_preferences(run_timeout=7)
    assert defaults.language == "en"
    assert defaults.retention_days == 0
    assert defaults.max_pipeline_runs == 100
    assert defaults.max_artifact_mb == 100
    assert defaults.ui_state == {}
    updated = preferences.update_preferences(defaults, {
        "language": "ru",
        "accent": "#3B82F6",
        "retention_days": 3650,
        "max_pipeline_runs": 1000,
        "max_artifact_mb": 10240,
        "ui_state": {"favorites": ["dns idn"], "widths": {"console": 320}},
    })
    assert updated.accent == "#3b82f6"
    assert updated.language == "ru"
    assert updated.retention_days == 3650
    assert updated.max_pipeline_runs == 1000
    assert updated.max_artifact_mb == 10240
    assert updated.ui_state == {"favorites": ["dns idn"], "widths": {"console": 320}}
    assert updated.to_dict()["ui_state"] == updated.ui_state
    assert preferences.update_preferences(updated, {}).ui_state == updated.ui_state
    assert preferences.update_preferences(defaults, {"accent": "BLUE"}).accent == "blue"

    invalid = [
        ({"accent": "purple"}, ValueError),
        ({"accent": 1}, ValueError),
        ({"accent": "#12345"}, ValueError),
        ({"language": "de"}, ValueError),
        ({"language": 1}, ValueError),
        ({"retention_days": True}, TypeError),
        ({"retention_days": "7"}, TypeError),
        ({"retention_days": -1}, ValueError),
        ({"retention_days": 3651}, ValueError),
        ({"max_pipeline_runs": True}, TypeError),
        ({"max_pipeline_runs": 0}, ValueError),
        ({"max_pipeline_runs": 1001}, ValueError),
        ({"max_artifact_mb": True}, TypeError),
        ({"max_artifact_mb": 0}, ValueError),
        ({"max_artifact_mb": 10241}, ValueError),
        ({"ui_state": []}, TypeError),
        ({"ui_state": {"bad": object()}}, TypeError),
        ({"ui_state": {"bad": float("nan")}}, ValueError),
        ({"ui_state": {f"k{i}": i for i in range(201)}}, ValueError),
        ({"ui_state": {"blob": "x" * 70000}}, ValueError),
    ]
    for payload, error in invalid:
        with pytest.raises(error):
            preferences.update_preferences(defaults, payload)


def test_retention_pruning_and_apply(tmp_path, monkeypatch):
    """Retention prunes runs, artifacts, reports, history and event logs."""
    store_path = tmp_path / "pipelines.json"
    artifacts = retention.artifacts_dir(store_path)
    (artifacts / "old1").mkdir(parents=True)
    (artifacts / "old1" / "a.txt").write_text("x", encoding="utf-8")
    (artifacts / "old2").mkdir(parents=True)
    (artifacts / "old2" / "b.txt").write_text("y", encoding="utf-8")
    store.save_runs([
        {"run_id": "old1", "finished_at": "2020-01-01T00:00:00+00:00"},
        {"run_id": "old2", "started_at": "2024-01-01T00:00:00"},
        {"run_id": "keep", "finished_at": "2030-01-01T00:00:00+00:00"},
        {"run_id": "keep2", "finished_at": "2031-01-01T00:00:00+00:00"},
    ], store_path)
    removed, removed_ids = retention.prune_pipeline_runs(
        store_path,
        cutoff=datetime(2025, 1, 1, tzinfo=UTC),
        max_runs=2,
    )
    assert removed == 2
    assert set(removed_ids) == {"old1", "old2"}
    assert not (artifacts / "old1").exists()
    assert [item["run_id"] for item in store.load_runs(store_path)] == ["keep", "keep2"]
    assert retention.prune_pipeline_runs(store_path, cutoff=None, max_runs=10) == (0, [])

    reports_dir = tmp_path / "reports"
    reports.save_reports([
        {
            "id": "a" * 12, "title": "Old", "command": "dns idn", "format": "json",
            "filename": "a.json", "created": "2020-01-01T00:00:00+00:00", "size": 2,
        },
        {
            "id": "b" * 12, "title": "New", "command": "dns idn", "format": "json",
            "filename": "b.json", "created": "2030-01-01T00:00:00+00:00", "size": 2,
        },
    ], reports_dir)
    assert retention.prune_reports(reports_dir, cutoff=None) == 0
    assert retention.prune_reports(reports_dir, cutoff=datetime(2025, 1, 1, tzinfo=UTC)) == 1
    assert [item["id"] for item in reports.load_reports(reports_dir)] == ["b" * 12]

    jsonl = tmp_path / "history.jsonl"
    assert retention.prune_jsonl(jsonl, cutoff=datetime(2025, 1, 1, tzinfo=UTC)) == 0
    jsonl.write_text(
        "not json\n"
        + json.dumps({"timestamp": "2020-01-01T00:00:00+00:00"}) + "\n"
        + json.dumps({"timestamp": "2030-01-01T00:00:00Z"}) + "\n"
        + json.dumps(["list"]) + "\n\n",
        encoding="utf-8",
    )
    cutoff = datetime(2025, 1, 1, tzinfo=UTC)
    assert retention.prune_jsonl(jsonl, cutoff=None) == 0
    assert retention.prune_jsonl(jsonl, cutoff=cutoff) == 1
    kept = jsonl.read_text(encoding="utf-8").splitlines()
    assert kept[0] == "not json" and len(kept) == 3

    assert retention.prune_artifacts(tmp_path / "missing.json", cutoff=None, max_mb=1) == 0
    art_root = retention.artifacts_dir(store_path)
    small = art_root / "old1"
    small.mkdir(parents=True)
    first = small / "first.txt"
    second = small / "second.txt"
    first.write_text("123456", encoding="utf-8")
    second.write_text("abcdef", encoding="utf-8")
    now_ts = datetime(2026, 1, 1, tzinfo=UTC).timestamp()
    os.utime(first, (now_ts - 1000, now_ts - 1000))
    os.utime(second, (now_ts - 500, now_ts - 500))
    monkeypatch.setattr(retention, "_BYTES_PER_MB", 10)
    assert retention.prune_artifacts(store_path, cutoff=None, max_mb=1) == 1
    assert not first.exists() and second.exists()
    assert retention.prune_artifacts(store_path, cutoff=cutoff, max_mb=1) == 0
    old_stamp = datetime(2019, 1, 1, tzinfo=UTC).timestamp()
    os.utime(second, (old_stamp, old_stamp))
    assert retention.prune_artifacts(store_path, cutoff=cutoff, max_mb=1) == 1
    assert not second.exists()

    jsonl.write_text(
        json.dumps({"timestamp": "bad"}) + "\n" + json.dumps({"timestamp": ""}) + "\n",
        encoding="utf-8",
    )
    assert retention.prune_jsonl(jsonl, cutoff=cutoff) == 0
    assert retention._artifact_size(tmp_path / "missing-file") == 0

    class BrokenItem:
        def is_file(self):
            return True

        def stat(self):
            raise OSError("gone")

    class BrokenRoot:
        def rglob(self, _pattern):
            return [BrokenItem()]

    assert retention._prune_artifact_files(BrokenRoot(), cutoff=None) == ([], 0)

    settings = SimpleNamespace(
        pipelines_file=store_path,
        reports_dir=reports_dir,
        history_file=jsonl,
        log_file=tmp_path / "events.jsonl",
    )
    (tmp_path / "events.jsonl").write_text(json.dumps({"timestamp": "2020-01-01T00:00:00+00:00"}) + "\n", encoding="utf-8")
    prefs = preferences.update_preferences(
        preferences.default_preferences(),
        {"retention_days": 1, "max_pipeline_runs": 1, "max_artifact_mb": 100},
    )
    report = retention.apply_retention(settings, prefs, now=datetime(2026, 12, 18, tzinfo=UTC))
    assert report["history"] == 0
    assert report["events"] == 1
    assert report["reports"] == 0
    assert set(report) == {"runs", "reports", "history", "events", "artifacts"}


def test_notifications_config_and_delivery(tmp_path, monkeypatch):
    """Telegram config validation, persistence and delivery paths are covered."""
    defaults = notifications.NotificationConfig()
    assert defaults.telegram_enabled is False
    assert defaults.public_dict()["telegram_bot_token_configured"] is False
    path = notifications.notifications_path(tmp_path / "events.jsonl")
    assert path == tmp_path / "notifications.json"
    updated = notifications.update_notification_config(defaults, {
        "telegram_bot_token": " token ",
        "telegram_chat_id": "-100123",
        "events": ["alert", "alert", "pipeline_failure"],
    })
    assert updated.telegram_bot_token == "token"
    assert updated.events == ["alert", "pipeline_failure"]
    enabled = notifications.update_notification_config(updated, {"telegram_enabled": True})
    assert enabled.telegram_enabled is True
    with pytest.raises(ValueError):
        notifications.update_notification_config(enabled, {"clear_telegram_token": True})
    cleared = notifications.update_notification_config(updated, {"clear_telegram_token": True})
    assert cleared.telegram_bot_token == ""
    preserved = notifications.update_notification_config(updated, {"telegram_bot_token": ""})
    assert preserved.telegram_bot_token == "token"

    for payload, error in [
        ([], TypeError),
        ({"unknown": 1}, ValueError),
        ({"telegram_enabled": "yes"}, TypeError),
        ({"telegram_bot_token": 5}, TypeError),
        ({"telegram_bot_token": "x" * 300}, ValueError),
        ({"telegram_chat_id": 5}, TypeError),
        ({"telegram_chat_id": "abc"}, ValueError),
        ({"events": "alert"}, TypeError),
        ({"events": ["bad"]}, ValueError),
        ({"telegram_enabled": True, "clear_telegram_token": True}, ValueError),
    ]:
        with pytest.raises(error):
            notifications.update_notification_config(updated, payload)
    notifications.save_notification_config(enabled, path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert notifications.load_notification_config(path) == enabled
    assert notifications.load_notification_config(tmp_path / "missing.json") == defaults
    path.write_text("{", encoding="utf-8")
    assert notifications.load_notification_config(path) == defaults
    path.write_text("[]", encoding="utf-8")
    assert notifications.load_notification_config(path) == defaults
    path.write_text(json.dumps({"telegram_enabled": "bad"}), encoding="utf-8")
    assert notifications.load_notification_config(path) == defaults

    class Response:
        status = 200

        def __init__(self, body: bytes = b'{"ok":true}'):
            self.body = body

        def read(self):
            return self.body

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(notifications.urllib_request, "urlopen", lambda *_a, **_k: Response())
    assert notifications._post_telegram("https://example.test", {"a": "b"}, 1.0) == (True, '{"ok":true}')
    class BadResponse(Response):
        status = 500
    monkeypatch.setattr(notifications.urllib_request, "urlopen", lambda *_a, **_k: BadResponse())
    assert notifications._post_telegram("https://example.test", {"a": "b"}, 1.0)[0] is False
    def failing(*_args, **_kwargs):
        raise OSError("down")
    monkeypatch.setattr(notifications.urllib_request, "urlopen", failing)
    assert notifications._post_telegram("https://example.test", {"a": "b"}, 1.0) == (False, "down")

    assert _run(notifications.send_telegram_message("", "1", "x")) == (False, "Telegram is not configured")
    calls = []
    def fake_post(url, payload, timeout):
        calls.append((url, payload, timeout))
        return True, "ok"
    assert _run(notifications.send_telegram_message("123:abc", "42", "hello", post=fake_post)) == (True, "ok")
    assert calls[0][0] == "https://api.telegram.org/bot123:abc/sendMessage"
    assert calls[0][1]["chat_id"] == "42"
    assert _run(notifications.send_telegram_message("123:abc", "42", "x" * 5000, post=fake_post)) == (True, "ok")
    assert len(calls[-1][1]["text"]) == 4096
    assert _run(notifications.send_telegram_message("123:abc", "42", "x", post=notifications._post_telegram)) == (False, "down")
    assert _run(notifications.notify_event(defaults, "alert", "x")) == (False, "Telegram notifications are disabled")
    assert _run(notifications.notify_event(enabled, "command_failure", "x")) == (False, "Event is not subscribed: command_failure")
    assert _run(notifications.notify_event(enabled, "alert", "x", post=fake_post)) == (True, "ok")


def test_tokens_lifecycle_authentication_and_roles(tmp_path, caplog):
    """API tokens validate, hash, expire, authenticate and enforce roles."""
    path = tokens.tokens_path(tmp_path / "events.jsonl")
    assert path == tmp_path / "api_tokens.json"
    assert tokens.load_tokens(tmp_path / "missing.json") == []
    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{", encoding="utf-8")
    assert tokens.load_tokens(corrupt) == []
    corrupt.write_text("[]", encoding="utf-8")
    assert tokens.load_tokens(corrupt) == []
    corrupt.write_text(json.dumps({"tokens": ["bad", {"id": "bad"}]}), encoding="utf-8")
    assert tokens.load_tokens(corrupt) == []

    existing: list[dict[str, Any]] = []
    record, plaintext = tokens.create_token({"name": "CI", "role": "operator", "expires_days": 30}, existing)
    assert plaintext.startswith("nz_")
    assert record["prefix"] == plaintext[:12]
    assert "token_hash" not in tokens.public_token(record)
    assert tokens.parse_token_record(record) == record
    assert tokens.parse_token_record({**record, "expires_at": 5}) is None
    assert tokens.parse_token_record({**record, "name": ""}) is None
    assert tokens.parse_token_record({**record, "role": "root"}) is None
    assert tokens.parse_token_record({**record, "prefix": ""}) is None
    existing.append(record)
    assert tokens.create_token({"name": "viewer ne", "role": "viewer"}, existing)[0]["expires_at"] is None
    for payload, error in [
        ([], TypeError),
        ({"name": "a", "unknown": 1}, ValueError),
        ({"name": 1, "role": "admin"}, TypeError),
        ({"name": "", "role": "admin"}, ValueError),
        ({"name": "x" * 70, "role": "admin"}, ValueError),
        ({"name": "bad\x01", "role": "admin"}, ValueError),
        ({"name": "ok", "role": "root"}, ValueError),
        ({"name": "ok", "role": "admin", "expires_days": True}, TypeError),
        ({"name": "ok", "role": "admin", "expires_days": 0}, ValueError),
        ({"name": "ok", "role": "admin", "expires_days": 3651}, ValueError),
    ]:
        with pytest.raises(error):
            tokens.create_token(payload, existing)
    with pytest.raises(ValueError):
        tokens.create_token({"name": "full", "role": "admin"}, [record] * 100)

    updated = tokens.update_token(record, {"role": "admin", "enabled": False})
    assert updated["role"] == "admin" and updated["enabled"] is False
    assert tokens.update_token(updated, {"name": "Renamed"})["name"] == "Renamed"
    with pytest.raises(TypeError):
        tokens.update_token(record, [])
    with pytest.raises(ValueError):
        tokens.update_token(record, {"unknown": 1})
    with pytest.raises(TypeError):
        tokens.update_token(record, {"enabled": "yes"})

    tokens.save_tokens(existing, path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    loaded = tokens.load_tokens(path)
    assert len(loaded) == 1 and loaded[0]["name"] == "CI"
    assert tokens.authenticate_token(path, "bad-prefix") is None
    assert tokens.authenticate_token(path, "nz_unknown") is None
    assert tokens.authenticate_token(path, "nx_" + plaintext[3:]) is None
    assert tokens.authenticate_token(path, plaintext) is not None
    expired = {**loaded[0], "expires_at": "2020-01-01T00:00:00+00:00"}
    disabled = {**loaded[0], "enabled": False}
    tokens.save_tokens([expired], path)
    assert tokens.authenticate_token(path, plaintext) is None
    tokens.save_tokens([disabled], path)
    assert tokens.authenticate_token(path, plaintext) is None
    tokens.save_tokens([{**loaded[0], "expires_at": "bad-date"}], path)
    assert tokens.authenticate_token(path, plaintext) is None
    tokens.save_tokens(loaded, path)
    assert tokens.authenticate_token(path, plaintext, now=datetime.now(UTC) + timedelta(days=1)) is not None
    assert tokens.delete_token([record], "missing") is False
    copy = [dict(record)]
    assert tokens.delete_token(copy, record["id"]) is True and copy == []
    assert tokens.role_allows("admin", "DELETE", "/api/tokens/x") is True
    assert tokens.role_allows("viewer", "GET", "/api/anything") is True
    assert tokens.role_allows("viewer", "POST", "/api/run") is False
    assert tokens.role_allows("operator", "POST", "/api/run") is True
    assert tokens.role_allows("operator", "PUT", "/api/settings") is False
    assert tokens.role_allows("operator", "POST", "/api/tokens") is False
    assert tokens.role_allows("other", "POST", "/api/run") is False


def test_alerts_rules_loading_and_evaluation(tmp_path):
    """Alert validation, storage, cooldowns and all evaluators are covered."""
    path = alerts.alerts_path(tmp_path / "events.jsonl")
    assert path == tmp_path / "alerts.json"
    assert alerts.load_alerts(tmp_path / "missing.json") == []
    path.write_text("{", encoding="utf-8")
    assert alerts.load_alerts(path) == []
    path.write_text(json.dumps({"alerts": "bad"}), encoding="utf-8")
    assert alerts.load_alerts(path) == []
    path.write_text(json.dumps({"alerts": [1]}), encoding="utf-8")
    assert alerts.load_alerts(path) == []
    assert alerts.create_alert({"name": "No target", "kind": "pipeline_failure", "target": None}, [])["target"] == ""

    rule = alerts.create_alert({
        "name": "Pipeline failed",
        "kind": "pipeline_failure",
        "target": "deploy",
        "enabled": True,
        "notify_telegram": True,
        "cooldown_seconds": 60,
    }, [])
    assert rule["last_triggered_at"] is None
    assert alerts.create_alert({"name": "Monitor", "kind": "monitoring_failure"}, [rule])["target"] == ""
    latency = alerts.create_alert({"name": "Latency", "kind": "latency_threshold", "target": "http", "threshold": 100}, [rule])
    assert latency["threshold"] == 100.0

    for payload, error in [
        ([], TypeError),
        ({"name": "x", "kind": "bad"}, ValueError),
        ({"name": 1, "kind": "pipeline_failure"}, TypeError),
        ({"name": "", "kind": "pipeline_failure"}, ValueError),
        ({"name": "x", "kind": "pipeline_failure", "target": 1}, TypeError),
        ({"name": "x", "kind": "pipeline_failure", "target": "x" * 200}, ValueError),
        ({"name": "x", "kind": "latency_threshold"}, ValueError),
        ({"name": "x", "kind": "latency_threshold", "threshold": "5"}, TypeError),
        ({"name": "x", "kind": "latency_threshold", "threshold": True}, TypeError),
        ({"name": "x", "kind": "latency_threshold", "threshold": 0}, ValueError),
        ({"name": "x", "kind": "pipeline_failure", "enabled": "yes"}, TypeError),
        ({"name": "x", "kind": "pipeline_failure", "notify_telegram": 1}, TypeError),
        ({"name": "x", "kind": "pipeline_failure", "cooldown_seconds": "5"}, TypeError),
        ({"name": "x", "kind": "pipeline_failure", "cooldown_seconds": -1}, ValueError),
        ({"name": "x", "kind": "pipeline_failure", "unknown": 1}, ValueError),
    ]:
        with pytest.raises(error):
            alerts.create_alert(payload, [])
    with pytest.raises(ValueError):
        alerts.create_alert({"name": "full", "kind": "pipeline_failure"}, [rule] * alerts.MAX_ALERTS)

    updated = alerts.update_alert(rule, {"enabled": False})
    assert updated["enabled"] is False
    assert alerts.update_alert(rule, {})["name"] == rule["name"]
    with pytest.raises(TypeError):
        alerts.update_alert(rule, [])

    alerts.save_alerts([rule, latency], path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    loaded = alerts.load_alerts(path)
    assert len(loaded) == 2
    path.write_text(json.dumps({"alerts": [rule, {"id": "bad"}, {"id": "bad2", "kind": "bad"}]}), encoding="utf-8")
    assert len(alerts.load_alerts(path)) == 1

    now = datetime(2026, 1, 1, tzinfo=UTC)
    assert alerts.evaluate_pipeline_alerts([rule], pipeline_id="deploy-id", pipeline_name="deploy", ok=True, now=now) == []
    triggered = alerts.evaluate_pipeline_alerts([rule], pipeline_id="deploy-id", pipeline_name="deploy", ok=False, now=now)
    assert len(triggered) == 1 and triggered[0]["kind"] == "pipeline_failure"
    assert alerts.evaluate_pipeline_alerts([rule], pipeline_id="deploy-id", pipeline_name="deploy", ok=False, now=now + timedelta(seconds=1)) == []
    assert len(alerts.evaluate_pipeline_alerts([rule], pipeline_id="deploy-id", pipeline_name="deploy", ok=False, now=now + timedelta(seconds=61))) == 1
    assert alerts.evaluate_pipeline_alerts([{**rule, "enabled": False}], pipeline_id="x", pipeline_name="x", ok=False, now=now) == []
    assert alerts.evaluate_pipeline_alerts([rule], pipeline_id="other", pipeline_name="other", ok=False, now=now) == []
    assert len(alerts.evaluate_pipeline_alerts(
        [{**rule, "target": "", "last_triggered_at": None}], pipeline_id="x", pipeline_name="x", ok=False, now=now
    )) == 1
    assert len(alerts.evaluate_pipeline_alerts(
        [{**rule, "last_triggered_at": "bad"}], pipeline_id="deploy-id", pipeline_name="deploy", ok=False, now=now
    )) == 1

    monitor = alerts.create_alert({"name": "Monitor", "kind": "monitoring_failure", "target": "widget1"}, [])
    assert alerts.evaluate_monitoring_alerts([monitor], widget_id="widget1", title="T", status="ok", ok=True, now=now) == []
    assert alerts.evaluate_monitoring_alerts([monitor], widget_id="other", title="T", status="error", ok=False, now=now) == []
    assert len(alerts.evaluate_monitoring_alerts([monitor], widget_id="widget1", title="T", status="degraded", ok=True, now=now)) == 1
    assert len(alerts.evaluate_monitoring_alerts(
        [{**monitor, "last_triggered_at": None}], widget_id="other", title="widget1", status="error", ok=False, now=now
    )) == 1
    assert alerts.evaluate_monitoring_alerts([{**monitor, "enabled": False}], widget_id="widget1", title="T", status="error", ok=False, now=now) == []

    records = [
        {"kind": "http", "target": "a", "latency_ms": 50},
        {"kind": "http", "target": "b", "latency_ms": 150},
        {"kind": "tcp", "target": "c", "latency_ms": None},
        "bad",
    ]
    assert alerts.evaluate_history_alerts([latency], records, now=now)
    assert alerts.evaluate_history_alerts([latency], records, now=now + timedelta(seconds=1)) == []
    assert alerts.evaluate_history_alerts([{**latency, "threshold": 500}], records, now=now) == []
    assert len(alerts.evaluate_history_alerts(
        [{**latency, "target": "", "last_triggered_at": None}], records, now=now
    )) == 1
    assert alerts.evaluate_history_alerts([latency], [], now=now) == []
    assert alerts.evaluate_history_alerts([latency], [{"kind": "http", "latency_ms": "bad"}], now=now) == []
    assert alerts.evaluate_history_alerts([rule], records, now=now) == []
    assert alerts.kind_label({"kind": "http", "target": "x"}) == "http x"
    assert alerts.kind_label({}) == "observation"


def test_thirdparty_editor_validation_render_and_save(tmp_path, monkeypatch):
    """Third-party editor payloads validate, render TOML and persist safely."""
    demo_binary = tmp_path / "demo-bin"
    demo_binary.write_text("#!/bin/sh\n", encoding="utf-8")
    demo_binary.chmod(0o755)
    builtin = ToolDefinition(
        name="demo",
        binary=str(demo_binary),
        description="Demo",
        enabled=True,
        default_args=("-x",),
        allowed_args=("-a",),
        blocked_args=("-b",),
        timeout=5.0,
        presets=(("fast", ("-f",)),),
    )
    payload = thirdparty_editor.editor_payload((builtin,), 12.0)
    assert payload["tools"][0]["available"] is True
    assert payload["tools"][0]["path"] == str(demo_binary)
    assert payload["tools"][0]["presets"] == {"fast": ["-f"]}
    missing = ToolDefinition(name="missing", binary=str(tmp_path / "missing-bin"))
    assert thirdparty_editor.editor_payload((missing,), 12.0)["tools"][0]["available"] is False
    assert thirdparty_editor.editor_payload(
        (ToolDefinition(name="demo", binary="demo-bin"),), 12.0, which=lambda _: str(demo_binary)
    )["tools"][0]["available"] is True
    valid_tool = {
        "name": "demo",
        "binary": " /bin/demo ",
        "description": " desc ",
        "enabled": True,
        "args": ["-x"],
        "allowed_args": ["-a"],
        "blocked_args": ["-b"],
        "timeout": 5,
        "presets": {"fast": ["-f"]},
        "available": True,
        "path": "/bin/demo",
    }
    clean, timeout = thirdparty_editor.validate_editor_payload({"tools": [valid_tool], "default_timeout": 5})
    assert clean[0]["binary"] == "/bin/demo" and clean[0]["timeout"] == 5.0 and clean[0]["presets"] == {"fast": ["-f"]}
    assert timeout == 5.0

    invalid = [
        ([], TypeError),
        ({"unknown": 1}, ValueError),
        ({"tools": "bad"}, TypeError),
        ({"tools": [None]}, TypeError),
        ({"tools": [{"name": "BAD", "binary": "x"}]}, ValueError),
        ({"tools": [{"name": "demo", "binary": " "}]}, ValueError),
        ({"tools": [{"name": "demo", "binary": "x" * 600}]}, ValueError),
        ({"tools": [{"name": "demo", "binary": "x", "description": 5}]}, TypeError),
        ({"tools": [{"name": "demo", "binary": "x", "description": "x" * 400}]}, ValueError),
        ({"tools": [{"name": "demo", "binary": "x", "description": "bad\x01"}]}, ValueError),
        ({"tools": [{"name": "demo", "binary": "x", "enabled": "yes"}]}, TypeError),
        ({"tools": [{"name": "demo", "binary": "x", "timeout": "5"}]}, TypeError),
        ({"tools": [{"name": "demo", "binary": "x", "timeout": 0}]}, ValueError),
        ({"tools": [{"name": "demo", "binary": "x", "presets": []}]}, TypeError),
        ({"tools": [{"name": "demo", "binary": "x", "presets": {"bad name": ["-x"]}}]}, ValueError),
        ({"tools": [{"name": "demo", "binary": "x", "presets": {"fast": "no"}}]}, TypeError),
        ({"tools": [{"name": "demo", "binary": "x", "args": ["-x"] * 129}]}, ValueError),
        ({"tools": [{"name": "demo", "binary": "x", "args": "no"}]}, TypeError),
        ({"tools": [{"name": "demo", "binary": "x", "args": [""]}]}, ValueError),
        ({"tools": [{"name": "demo", "binary": "x", "args": ["bad\x00"]}]}, ValueError),
        ({"tools": [{"name": "demo", "binary": "x", "args": ["a" * 5000]}]}, ValueError),
        ({"tools": [{"name": "demo", "binary": "x", "unknown": 1}]}, ValueError),
        ({"tools": [{"name": "demo", "binary": "x"}, {"name": "demo", "binary": "y"}]}, ValueError),
        ({"tools": [], "default_timeout": True}, TypeError),
        ({"tools": [], "default_timeout": 0}, ValueError),
        ({"tools": [], "default_timeout": 4000}, ValueError),
        ({"tools": [], "default_timeout": float("nan")}, ValueError),
    ]
    for raw, error in invalid:
        with pytest.raises(error):
            thirdparty_editor.validate_editor_payload(raw)
    with pytest.raises(ValueError):
        thirdparty_editor.validate_editor_payload({"tools": [{"name": f"t{i}", "binary": "x"} for i in range(101)]})

    section = thirdparty_editor.render_thirdparty_section(clean, 5.0)
    assert "[thirdparty.tools.demo]" in section and 'binary = "/bin/demo"' in section
    assert "presets" in section and "fast = [\"-f\"]" in section
    existing = "[web]\nport = 8765\n\n[thirdparty]\ndefault_timeout = 30\n\n[thirdparty.tools.old]\nbinary = \"old\"\n\n[other]\nx = 1\n"
    merged = thirdparty_editor.replace_thirdparty_section(existing, section)
    assert "[web]" in merged and "[other]" in merged and "demo" in merged and "old" not in merged
    assert "[thirdparty]" in thirdparty_editor.replace_thirdparty_section("", section)
    quoted = thirdparty_editor.render_thirdparty_section([{
        "name": "bad key",
        "binary": "/bin/demo",
        "description": "",
        "enabled": False,
        "args": [],
        "allowed_args": [],
        "blocked_args": [],
        "timeout": None,
        "presets": {"fast": ["-f"]},
    }], 30.0)
    assert '[thirdparty.tools."bad key"]' in quoted
    assert "enabled = false" in quoted and "\ntimeout =" not in quoted

    config_path = tmp_path / "nadzoring.toml"
    config_path.write_text("[web]\nport = 8765\n", encoding="utf-8")
    saved = thirdparty_editor.save_editor_payload({"tools": [valid_tool], "default_timeout": 9}, config_path=config_path)
    assert saved["config_file"] == str(config_path)
    assert stat.S_IMODE(config_path.stat().st_mode) == 0o600
    from nadzoring.config import load_config
    loaded = load_config(config_path)
    assert loaded.thirdparty_default_timeout == 9.0
    assert any(tool.name == "demo" and tool.binary == "/bin/demo" for tool in loaded.thirdparty_tools)


def test_backup_collect_validate_persist_roundtrip(tmp_path, monkeypatch):
    """Backups collect, validate and restore every dashboard store."""
    settings = SimpleNamespace(
        pipelines_file=tmp_path / "pipelines.json",
        history_file=tmp_path / "history.jsonl",
        reports_dir=tmp_path / "reports",
        log_file=tmp_path / "events.jsonl",
        run_timeout=30.0,
        config_file=tmp_path / "nadzoring.toml",
    )
    index = catalog_index()
    entries = list(index.values())
    pipeline = store.create_pipeline({"name": "backup", "steps": [{"command": "dns idn"}]}, index=index, path=settings.pipelines_file)
    versions.record_version(pipeline, settings.pipelines_file)
    store.append_run(settings.pipelines_file, {"run_id": "run1", "ok": True, "steps": [], "logs": [], "artifacts": []})
    store.save_run_artifacts(settings.pipelines_file, "run1", [{"name": "out.txt", "content": "hello"}])
    widget = widgets.create_widget({"command": "monitor http", "values": {"url": "https://example.com"}}, entries)
    alert = alerts.create_alert({"name": "a", "kind": "pipeline_failure"}, [])
    config = notifications.update_notification_config(notifications.NotificationConfig(), {"telegram_enabled": False})
    token, _plaintext = tokens.create_token({"name": "t", "role": "admin"}, [])
    tokens.save_tokens([token], tokens.tokens_path(settings.log_file))
    thirdparty = thirdparty_editor.editor_payload((ToolDefinition(name="demo", binary="demo-bin"),), 30.0)
    bundle = backup.collect_backup(
        settings,
        preferences=preferences.default_preferences(run_timeout=30.0),
        widgets=[widget],
        alerts=[alert],
        notifications=config,
        thirdparty=thirdparty,
    )
    assert bundle["format"] == backup.BACKUP_FORMAT
    assert len(bundle["pipelines"]) == 1
    assert bundle["pipeline_versions"][pipeline["id"]][0]["version"] == 1
    assert bundle["artifacts"]["run1/out.txt"] == base64.b64encode(b"hello").decode()
    assert bundle["tokens"][0]["id"] == token["id"]

    unchanged = backup.validate_backup(bundle, settings=settings, entries=entries)
    assert unchanged["pipelines"][0]["name"] == "backup"
    assert unchanged["pipeline_versions"][pipeline["id"]][0]["version"] == 1
    assert unchanged["artifacts"]["run1/out.txt"] == b"hello"
    backup.persist_backup(unchanged, settings=settings, config_file=settings.config_file)
    assert store.load_pipelines(settings.pipelines_file)[0]["name"] == "backup"
    assert versions.list_versions(pipeline["id"], settings.pipelines_file)[0]["version"] == 1
    assert store.load_runs(settings.pipelines_file)[0]["run_id"] == "run1"
    assert store.artifact_path(settings.pipelines_file, "run1", "out.txt").read_text(encoding="utf-8") == "hello"
    assert tokens.load_tokens(tokens.tokens_path(settings.log_file))[0]["name"] == "t"
    assert (tmp_path / "nadzoring.toml").is_file()

    # Empty tools does not overwrite config.
    no_tools = backup.validate_backup({
        **bundle,
        "pipelines": [], "pipeline_versions": {}, "pipeline_runs": [], "widgets": [], "alerts": [],
        "tokens": [], "artifacts": {},
        "thirdparty": {"tools": [], "default_timeout": 30.0},
    }, settings=settings, entries=[])
    backup.persist_backup(no_tools, settings=settings, config_file=None)
    assert store.load_pipelines(settings.pipelines_file) == []
    assert store.load_runs(settings.pipelines_file) == []

    reassigned = backup.validate_backup({
        **bundle,
        "pipelines": [
            {"id": "bad-id", "document": bundle["pipelines"][0]},
            {"id": bundle["pipelines"][0]["id"], "document": bundle["pipelines"][0]},
        ],
        "widgets": [{**bundle["widgets"][0], "id": "bad id!"}],
    }, settings=settings, entries=entries)
    assert reassigned["pipelines"][0]["id"] != "bad-id"
    assert reassigned["pipelines"][0]["id"] != reassigned["pipelines"][1]["id"]
    assert reassigned["widgets"][0].id != "bad id!"

    invalid_cases = [
        ([], TypeError),
        ({}, ValueError),
        ({"format": "other", "version": 1}, ValueError),
        ({"format": "nadzoring-backup", "version": 2}, ValueError),
        ({**bundle, "preferences": []}, TypeError),
        ({**bundle, "alerts": "bad"}, TypeError),
        ({**bundle, "alerts": [1]}, TypeError),
        ({**bundle, "alerts": [{"name": "x", "kind": "bad"}]}, ValueError),
        ({**bundle, "alerts": [{}] * (alerts.MAX_ALERTS + 1)}, ValueError),
        ({**bundle, "notifications": []}, TypeError),
        ({**bundle, "notifications": {"telegram_enabled": "yes"}}, TypeError),
        ({**bundle, "thirdparty": []}, TypeError),
        ({**bundle, "pipelines": "bad"}, TypeError),
        ({**bundle, "pipelines": [1]}, TypeError),
        ({**bundle, "pipelines": [{}] * 101}, ValueError),
        ({**bundle, "pipelines": [{"document": [], "name": "x"}]}, TypeError),
        ({**bundle, "pipeline_versions": []}, TypeError),
        ({**bundle, "pipeline_versions": {"unknown": []}}, ValueError),
        ({**bundle, "pipeline_versions": {pipeline["id"]: "bad"}}, TypeError),
        ({**bundle, "pipeline_versions": {pipeline["id"]: [1]}}, TypeError),
        ({**bundle, "pipeline_versions": {pipeline["id"]: [{"version": 0, "created_at": "t", "document": {}}]}}, ValueError),
        ({**bundle, "pipeline_versions": {pipeline["id"]: [{"version": True, "created_at": "t", "document": {}}]}}, ValueError),
        ({**bundle, "pipeline_versions": {pipeline["id"]: [{"version": 1, "created_at": "", "document": {}}]}}, ValueError),
        ({**bundle, "pipeline_versions": {pipeline["id"]: [{"version": 1, "created_at": "t", "document": []}]}}, TypeError),
        ({**bundle, "pipeline_versions": {pipeline["id"]: [{"version": 1, "created_at": "t", "document": bundle["pipelines"][0]}, {"version": 1, "created_at": "t", "document": bundle["pipelines"][0]}]}}, ValueError),
        ({**bundle, "pipeline_versions": {pipeline["id"]: [{"version": i + 1, "created_at": "t", "document": bundle["pipelines"][0]} for i in range(51)]}}, ValueError),
        ({**bundle, "widgets": "bad"}, TypeError),
        ({**bundle, "widgets": [1]}, TypeError),
        ({**bundle, "widgets": [{}] * 51}, ValueError),
        ({**bundle, "widgets": [{"command": "bad"}]}, ValueError),
        ({**bundle, "tokens": "bad"}, TypeError),
        ({**bundle, "tokens": [{"id": "bad"}]}, ValueError),
        ({**bundle, "tokens": [bundle["tokens"][0], bundle["tokens"][0]]}, ValueError),
        ({**bundle, "pipeline_runs": "bad"}, TypeError),
        ({**bundle, "pipeline_runs": [1]}, TypeError),
        ({**bundle, "pipeline_runs": [{"run_id": "bad/id"}]}, ValueError),
        ({**bundle, "artifacts": []}, TypeError),
        ({**bundle, "artifacts": {"run1/x": []}}, TypeError),
        ({**bundle, "artifacts": {"bad/path/x": "aGVsbG8="}}, ValueError),
        ({**bundle, "artifacts": {"run1/out.txt": "not base64!"}}, ValueError),
        ({**bundle, "artifacts": {"run1/out.txt": base64.b64encode(b"\xff").decode()}}, ValueError),
        ({**bundle, "artifacts": {"run1/out.txt": base64.b64encode(b"x" * 50).decode()}}, ValueError),
    ]
    monkeypatch.setattr(backup, "_MAX_BACKUP_ARTIFACT_BYTES", 20)
    for raw, error in invalid_cases:
        with pytest.raises(error):
            backup.validate_backup(raw, settings=settings, entries=entries)

    # Oversized artifact is skipped during collection.
    big = store.artifacts_dir(settings.pipelines_file) / "run1" / "big.txt"
    big.parent.mkdir(parents=True, exist_ok=True)
    big.write_text("x" * 50, encoding="utf-8")
    skipped = backup.collect_backup(
        settings, preferences=preferences.default_preferences(), widgets=[], alerts=[], notifications=config, thirdparty=thirdparty,
    )
    assert "run1/big.txt" not in skipped["artifacts"]


def test_pipeline_library_versions_and_diff(tmp_path):
    """Pipeline templates normalize; versions record, restore and diff."""
    index = catalog_index()
    summaries = library.list_templates()
    assert len(summaries) == len(library.PIPELINE_TEMPLATES)
    for summary in summaries:
        doc = library.get_template(summary["id"], name="Renamed")
        assert doc["name"] == "Renamed"
        schema.normalise_pipeline(doc, index)
    assert library.get_template("dns-audit", name=" ").get("name") == "DNS & IDN audit"
    with pytest.raises(ValueError):
        library.get_template("missing")
    with pytest.raises(TypeError):
        library.get_template("dns-audit", name=1)
    with pytest.raises(ValueError):
        versions.record_version({"name": "no-id"}, tmp_path / "pipelines.json")

    path = tmp_path / "pipelines.json"
    doc1 = {
        "id": "pipeline1",
        "name": "A",
        "description": "",
        "stop_on_error": True,
        "timeout": None,
        "inputs": {},
        "variables": {},
        "stages": [{"name": "S", "description": ""}],
        "steps": [{"id": "a", "stage": "S", "command": "dns idn", "values": {}, "condition": None, "artifacts": []}],
    }
    r1 = versions.record_version(doc1, path)
    doc2 = {**doc1, "name": "B", "timeout": 5, "stages": [{"name": "S", "description": "desc"}, {"name": "T", "description": ""}],
            "steps": [
                {**doc1["steps"][0], "stage": "T", "condition": "true", "matrix": {"x": [1]}},
                {"id": "b", "stage": "S", "command": "monitor http", "values": {}},
            ]}
    r2 = versions.record_version(doc2, path)
    assert r1["version"] == 1 and r2["version"] == 2
    listed = versions.list_versions("pipeline1", path)
    assert [item["version"] for item in listed] == [1, 2]
    assert versions.get_version("pipeline1", 1, path)["document"]["name"] == "A"
    assert versions.get_version("pipeline1", 99, path) is None
    diff = versions.diff_documents(r1["document"], r2["document"])
    paths = {change["path"] for change in diff["changes"]}
    assert "name" in paths and "steps.a.stage" in paths and "steps.a.condition" in paths
    assert "steps.b" in paths and "steps.a.matrix" in paths and "stages.T" in paths
    assert "version-a" in diff["unified"]
    removed = versions.diff_documents(r2["document"], r1["document"])
    assert any(change.get("kind") == "removed" for change in removed["changes"])
    assert versions.delete_versions("pipeline1", path) is True
    assert versions.delete_versions("pipeline1", path) is False
    assert versions.list_versions("pipeline1", path) == []

    versions_file = versions.versions_path(path)
    versions_file.write_text(json.dumps({"pipelines": {"x": "not-a-list"}}), encoding="utf-8")
    assert versions.list_versions("x", path) == []
    weird = versions.diff_documents(
        {"stages": ["bad", {"name": "S", "steps": ["bad", {"id": "a", "command": "dns idn"}]}]},
        {},
    )
    assert any(change["path"] == "steps.a" for change in weird["changes"])
    versions_file.write_text("{", encoding="utf-8")
    assert versions.list_versions("x", path) == []
    versions_file.write_text(json.dumps({"pipelines": {"x": [{"version": "bad"}, {"version": 1, "created_at": "t", "document": {"name": "ok"}}]}}), encoding="utf-8")
    assert len(versions.list_versions("x", path)) == 1
    versions_file.write_text(json.dumps({"pipelines": []}), encoding="utf-8")
    assert versions.list_versions("x", path) == []


def test_pipeline_matrix_validation_events_and_cancel(tmp_path):
    """Matrix axis validation, expansion, streaming events and cancellation."""

    def params_ok(**kwargs):
        return kwargs

    assert schema._normalise_matrix(None, 1) == {}
    assert schema._normalise_matrix({"host": ["a", 1, True, None, 1.5]}, 1) == {"host": ["a", 1, True, None, 1.5]}
    eight_axes = {f"a{i}": [1] for i in range(8)}
    assert schema._normalise_matrix(eight_axes, 1) == eight_axes
    assert len(schema._normalise_matrix({"host": list(range(50))}, 1)["host"]) == 50
    hundred = schema._normalise_matrix({"a": [1] * 10, "b": [1] * 10}, 1)
    assert len(hundred["a"]) == len(hundred["b"]) == 10
    with pytest.raises(ValueError, match="at most 50"):
        schema._normalise_matrix({"host": list(range(51))}, 1)
    with pytest.raises(ValueError, match="more than 100"):
        schema._normalise_matrix({"a": [1] * 10, "b": [1] * 11}, 1)
    with pytest.raises(ValueError, match="at most 8"):
        schema._normalise_matrix({f"a{i}": [1] for i in range(9)}, 1)
    with pytest.raises(TypeError, match="Step 2 matrix"):
        schema.normalise_pipeline({
            "name": "bad-matrix",
            "steps": [{"command": "dns idn"}, {"command": "dns idn", "matrix": []}],
        }, catalog_index())
    for raw, error in [
        ([], TypeError),
        ({f"a{i}": [1] for i in range(9)}, ValueError),
        ({"bad key": [1]}, ValueError),
        ({"host": "a"}, TypeError),
        ({"host": []}, ValueError),
        ({"host": list(range(51))}, ValueError),
        ({"host": [object()]}, TypeError),
        ({"host": [[1]]}, TypeError),
        ({"a": [1] * 11, "b": [1] * 10}, ValueError),
    ]:
        with pytest.raises(error):
            schema._normalise_matrix(raw, 2)
    pipeline = schema.normalise_pipeline({
        "name": "matrix",
        "steps": [{"id": "ping", "command": "dns idn", "matrix": {"host": ["a", "b"]}, "values": {"names": ["{{matrix.host}}"]}}],
    }, catalog_index())
    assert pipeline["steps"][0]["matrix"] == {"host": ["a", "b"]}
    exported = schema.export_pipeline_document(pipeline)
    assert exported["stages"][0]["steps"][0]["matrix"] == {"host": ["a", "b"]}

    assert engine._matrix_combinations({"matrix": {"a": "bad"}}) == [None]
    assert engine._matrix_combinations({"matrix": {"a": []}}) == [None]
    assert engine._matrix_combinations({"matrix": {}}) == [None]
    assert engine._matrix_combinations({"matrix": {"a": [1], "b": [2, 3]}}) == [{"a": 1, "b": 2}, {"a": 1, "b": 3}]
    finished_event = engine._step_finished_event("r", {"id": "s", "stage": "m", "status": "passed", "result": None})
    assert finished_event["ok"] is False
    assert finished_event["run_id"] == "r"

    calls = []
    async def runner(command, values, **kwargs):
        calls.append(values)
        ok = values.get("names") != ["skip"]
        return CommandResult(command, ok, 0 if ok else 1, 1.0, stdout="out", values=values)

    events = []
    result = _run(engine.execute_pipeline({
        "id": "p1",
        "name": "matrix",
        "stages": [{"name": "S", "description": ""}],
        "steps": [{
            "id": "ping",
            "stage": "S",
            "command": "dns idn",
            "values": {"names": ["{{matrix.host}}"]},
            "condition": "{{matrix.host}} != 'skip'",
            "matrix": {"host": ["a", "skip", "b"]},
            "artifacts": [{"name": "out.txt", "content": "{{matrix.host}}"}],
        }],
    }, runner=runner, on_event=lambda event: events.append(event)))
    assert result["ok"] is True
    assert [step["id"] for step in result["steps"]] == ["ping[host=a]", "ping[host=skip]", "ping[host=b]"]
    assert result["steps"][1]["skipped"] is True
    assert result["steps"][0]["matrix"] == {"host": "a"}
    assert [step["artifacts"][0]["content"] for step in result["steps"] if step["artifacts"]] == ["a", "b"]
    assert {event["type"] for event in events} >= {"started", "step_started", "step_finished", "log", "finished"}

    async def emit_async(event):
        await asyncio.sleep(0)

    assert _run(engine.execute_pipeline({"name": "empty", "steps": []}, runner=runner, on_event=emit_async))["ok"] is True

    cancel = asyncio.Event()
    cancel.set()
    cancelled = _run(engine.execute_pipeline({"name": "c", "steps": [{"command": "dns idn"}]}, runner=runner, cancel_event=cancel))
    assert cancelled["cancelled"] is True and cancelled["ok"] is False and cancelled["steps"] == []
    assert any(log["message"] == "Pipeline cancelled" for log in cancelled["logs"])

    cancel2 = asyncio.Event()
    async def runner_cancel(command, values, **kwargs):
        cancel2.set()
        return CommandResult(command, True, 0, 1.0, values=values)
    partial = _run(engine.execute_pipeline({
        "name": "c2",
        "steps": [{"id": "a", "command": "dns idn"}, {"id": "b", "command": "dns idn"}],
    }, runner=runner_cancel, cancel_event=cancel2))
    assert partial["cancelled"] is True and len(partial["steps"]) == 1

    # Stopping inside a matrix variant.
    fail_runner = lambda command, values, **kwargs: _async_result(command, values, ok=False)
    stopped = _run(engine.execute_pipeline({
        "name": "stop",
        "steps": [{
            "id": "m",
            "command": "dns idn",
            "values": {"names": ["{{matrix.x}}"]},
            "matrix": {"x": ["a", "b"]},
        }],
    }, runner=fail_runner))
    assert stopped["stopped_early"] is True and len(stopped["steps"]) == 1

    cancel3 = asyncio.Event()
    async def runner_matrix_cancel(command, values, **kwargs):
        cancel3.set()
        return CommandResult(command, True, 0, 1.0, values=values)
    partial_matrix = _run(engine.execute_pipeline({
        "name": "m-cancel",
        "steps": [{"id": "m", "command": "dns idn", "matrix": {"x": ["a", "b"]}}],
    }, runner=runner_matrix_cancel, cancel_event=cancel3))
    assert partial_matrix["cancelled"] is True and len(partial_matrix["steps"]) == 1

    invalid_matrix = _run(engine.execute_pipeline({
        "name": "bad-cond",
        "steps": [{"id": "m", "command": "dns idn", "matrix": {"x": [1]}, "condition": "true $"}],
    }, runner=runner))
    assert invalid_matrix["ok"] is False
    assert invalid_matrix["steps"][0]["matrix"] == {"x": 1}


async def _async_result(command, values, *, ok=True):
    return CommandResult(command, ok, 0 if ok else 1, 1.0, stdout="out", values=values)


def test_store_save_runs_and_remove_artifacts(tmp_path):
    """Run save/remove helpers persist and clean run artifacts."""
    path = tmp_path / "pipelines.json"
    store.save_runs([{"run_id": "r1"}], path)
    assert store.load_runs(path) == [{"run_id": "r1"}]
    assert store.remove_run_artifacts(path, "missing") is False
    store.save_run_artifacts(path, "r1", [{"name": "a.txt", "content": "x"}])
    assert store.remove_run_artifacts(path, "r1") is True
    assert store.remove_run_artifacts(path, "r1") is False


def test_pipeline_version_diff_reports_runtime_changes():
    """Version diff includes pipeline and step runtime fields."""
    left = {
        "name": "p",
        "runtime": "auto",
        "stages": [{"name": "main", "steps": [{"id": "s", "command": "dns idn", "runtime": "auto"}]}],
    }
    right = {
        "name": "p",
        "runtime": "native",
        "stages": [{"name": "main", "steps": [{"id": "s", "command": "dns idn", "runtime": "python"}]}],
    }
    changes = {item["path"]: item for item in versions.diff_documents(left, right)["changes"]}
    assert changes["runtime"] == {"path": "runtime", "before": "auto", "after": "native"}
    assert changes["steps.s.runtime"] == {"path": "steps.s.runtime", "before": "auto", "after": "python"}
