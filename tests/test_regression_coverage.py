"""Regression tests for storage, migration, redaction and coverage edge cases."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from click.testing import CliRunner

from nadzoring.commands import crypto_commands, network_commands, networking_commands, pipeline_commands
from nadzoring.network_base import http_ping
from nadzoring.pipeline import converters, engine, store, versions
from nadzoring.security import at_rest, password_strength
from nadzoring.utils import timeout as timeout_module
from nadzoring.utils.timeout import OperationTimeoutError, TimeoutConfig, timeout_context
from nadzoring.web import alerts, auth, backup, notifications, preferences, results, server, tokens, widgets
from nadzoring.web.catalog import catalog_index
from nadzoring.web.notifications import NotificationConfig
from nadzoring.web.preferences import DashboardPreferences
from nadzoring.web.runner import CommandResult


def _settings(tmp_path: Path) -> server.WebSettings:
    """Create isolated dashboard settings for a temporary directory."""
    return server.WebSettings(
        static_dir=tmp_path / "static",
        pipelines_file=tmp_path / "pipelines.json",
        history_file=tmp_path / "history.jsonl",
        reports_dir=tmp_path / "reports",
        log_file=tmp_path / "events.jsonl",
        auth_file=tmp_path / "auth.json",
    )


def test_https_audit_rejects_malformed_urls() -> None:
    """Malformed IPv6 brackets and ports become Click errors."""
    runner = CliRunner()
    for target in ("https://[::1", "https://example.com:abc"):
        result = runner.invoke(crypto_commands.https_audit_command, [target])
        assert result.exit_code != 0
        assert "Invalid URL" in result.output


def test_resolve_command_reports_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    """Unresolvable hostnames return an error field instead of echoing the input."""
    monkeypatch.setattr(networking_commands, "get_ip_from_host", lambda host: host)
    runner = CliRunner()
    result = runner.invoke(networking_commands.resolve_command, ["missing.invalid", "-o", "json"])
    assert result.exit_code == 0
    row = json.loads(result.output)[0]
    assert row["address"] is None
    assert "Cannot resolve hostname" in row["error"]


def test_restore_cli_handles_empty_version_list(monkeypatch: pytest.MonkeyPatch) -> None:
    """Restoring reports the requested version when no version list is available."""
    monkeypatch.setattr(pipeline_commands, "get_version", lambda *a, **k: {"document": {"name": "x"}})
    monkeypatch.setattr(pipeline_commands, "update_pipeline", lambda *a, **k: {"id": "p1", "name": "x"})
    monkeypatch.setattr(pipeline_commands, "list_versions", lambda *a, **k: [])
    runner = CliRunner()
    result = runner.invoke(pipeline_commands.restore_version_command, ["p1", "1", "-o", "json"])
    assert result.exit_code == 0
    assert json.loads(result.output)[0]["new_version"] == 1


def test_restore_cli_reports_missing_pipeline(monkeypatch: pytest.MonkeyPatch) -> None:
    """Restoring a stored version whose pipeline vanished fails cleanly."""
    monkeypatch.setattr(pipeline_commands, "get_version", lambda *a, **k: {"document": {"name": "x"}})
    monkeypatch.setattr(pipeline_commands, "update_pipeline", lambda *a, **k: None)
    runner = CliRunner()
    result = runner.invoke(pipeline_commands.restore_version_command, ["p1", "1"])
    assert result.exit_code != 0
    assert "Pipeline not found" in result.output


def test_http_ping_malformed_ipv6_url_returns_error() -> None:
    """Malformed bracketed hosts become error results instead of raising."""
    result = http_ping.http_ping("http://[::1")
    assert result.error == "Invalid URL: malformed URL"
    assert result.status_code is None


def test_mtr_command_reports_lifetime_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    """MTR lifetime timeouts surface as CLI errors instead of tracebacks."""
    def fail(*_args: Any, **_kwargs: Any) -> Any:
        raise OperationTimeoutError("Operation exceeded lifetime timeout")

    monkeypatch.setattr(network_commands, "mtr", fail)
    runner = CliRunner()
    result = runner.invoke(network_commands.mtr_command, ["example.com"])
    assert result.exit_code != 0
    assert "Operation exceeded lifetime timeout" in result.output


def test_converter_slug_prefixes_leading_digit() -> None:
    """Generated job identifiers cannot start with a digit."""
    assert converters._slug("1. First Stage") == "stage-1-first-stage"
    assert converters._slug("123") == "stage-123"


def test_store_load_for_write_handles_bad_roots_and_io_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Object-rooted and unreadable stores are treated as empty only when reading."""
    path = tmp_path / "pipelines.json"
    path.write_text("{}", encoding="utf-8")
    assert store._load_json_for_write(path) == []

    def fail(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError("boom")

    monkeypatch.setattr(store, "load_storage_json_auto", fail)
    assert store._load_json_for_write(path) == []


def test_store_mutation_fails_closed_on_corrupt_store(tmp_path: Path) -> None:
    """Mutating a malformed store refuses to overwrite it."""
    path = tmp_path / "pipelines.json"
    path.write_text("{bad", encoding="utf-8")
    with pytest.raises(at_rest.StorageDataError):
        store.create_pipeline(
            {"name": "x", "steps": [{"command": "dns idn"}]},
            index=catalog_index(),
            path=path,
        )


def test_store_records_and_deletes_versions(tmp_path: Path) -> None:
    """Create, update and delete keep pipeline version history consistent."""
    path = tmp_path / "pipelines.json"
    index = catalog_index()
    created = store.create_pipeline(
        {"name": "v", "steps": [{"command": "dns idn"}]},
        index=index,
        path=path,
    )
    assert [item["version"] for item in versions.list_versions(created["id"], path)] == [1]
    updated = store.update_pipeline(
        created["id"],
        {"name": "v2", "steps": [{"command": "dns idn"}]},
        index=index,
        path=path,
    )
    assert updated is not None
    assert [item["version"] for item in versions.list_versions(created["id"], path)] == [1, 2]
    assert store.delete_pipeline(created["id"], path=path) is True
    assert versions.list_versions(created["id"], path) == []


def test_versions_migrates_legacy_store_and_handles_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Legacy list snapshots load, malformed entries are skipped and errors differ by mode."""
    path = tmp_path / "pipelines.json"
    store_path = tmp_path / "pipeline-versions.json"
    legacy = [
        "bad",
        {"pipeline_id": "", "version": 1, "snapshot": {"name": "x"}},
        {"pipeline_id": "p1", "version": True, "snapshot": {"name": "x"}},
        {"pipeline_id": "p1", "version": 1, "snapshot": []},
        {"pipeline_id": "p1", "version": 2, "snapshot": {"steps": 5}},
        {"pipeline_id": "p1", "version": 1, "snapshot": {"name": "One", "steps": []}, "created": "t1"},
        {"pipeline_id": "p1", "version": 2, "snapshot": {"name": "Two", "steps": []}, "created": 123},
    ]
    store_path.write_text(json.dumps(legacy), encoding="utf-8")
    loaded = versions.load_version_store(path)
    assert [item["version"] for item in loaded["p1"]] == [1, 2]
    assert loaded["p1"][0]["created_at"] == "t1"
    assert loaded["p1"][1]["created_at"] == ""
    assert loaded["p1"][0]["document"]["name"] == "One"

    store_path.write_text(
        json.dumps({
            "pipelines": {
                "empty": [{}],
                "valid": [{"version": 1, "created_at": "t", "document": {"name": "V"}}],
            },
        }),
        encoding="utf-8",
    )
    current = versions.load_version_store(path)
    assert "empty" not in current
    assert current["valid"][0]["version"] == 1

    store_path.write_text("{bad", encoding="utf-8")
    assert versions.load_version_store(path) == {}
    with pytest.raises(at_rest.StorageDataError):
        versions.record_version({"id": "p1", "name": "x"}, path)

    def fail(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError("boom")

    monkeypatch.setattr(versions, "load_storage_json_auto", fail)
    assert versions.load_version_store(path) == {}


def test_storage_path_is_encrypted_reports_unreadable_path(tmp_path: Path) -> None:
    """Unreadable paths fail with a storage encryption error."""
    with pytest.raises(at_rest.StorageEncryptionError):
        at_rest.storage_path_is_encrypted(tmp_path)


def test_estimate_seconds_handles_zero_length() -> None:
    """Zero-length inputs have zero brute-force time."""
    assert password_strength._estimate_seconds(10, 0) == 0.0


def test_timeout_signal_fallback_branches(monkeypatch: pytest.MonkeyPatch) -> None:
    """Timeout helpers tolerate missing or failing signal primitives."""
    class NoAlarm:
        SIGALRM = 14

    monkeypatch.setattr(timeout_module, "signal", NoAlarm)
    assert timeout_module._alarm_call(1) == 0

    class RaisingAlarm:
        SIGALRM = 14

        @staticmethod
        def alarm(_seconds: int) -> int:
            raise OSError("boom")

    monkeypatch.setattr(timeout_module, "signal", RaisingAlarm)
    assert timeout_module._alarm_call(1) == 0

    class RaisingGetSignal:
        SIGALRM = 14

        @staticmethod
        def getsignal(_signum: int) -> Any:
            raise OSError("boom")

        @staticmethod
        def alarm(_seconds: int) -> int:
            return 0

    monkeypatch.setattr(timeout_module, "signal", RaisingGetSignal)
    assert timeout_module._previous_signal_state() == (None, 0.0)

    class RaisingSignal:
        SIGALRM = 14
        calls: list[int] = []

        @staticmethod
        def getsignal(_signum: int) -> Any:
            return object()

        @staticmethod
        def signal(_signum: int, _handler: Any) -> None:
            raise OSError("no signal")

        @staticmethod
        def alarm(seconds: int) -> int:
            RaisingSignal.calls.append(seconds)
            return 5 if len(RaisingSignal.calls) == 1 else 0

    monkeypatch.setattr(timeout_module, "signal", RaisingSignal)
    ran: list[bool] = []
    with timeout_context(TimeoutConfig(lifetime=2.0)):
        ran.append(True)
    assert ran == [True]
    assert RaisingSignal.calls[:2] == [0, 5]


def test_alerts_legacy_migration_and_edge_cases(tmp_path: Path) -> None:
    """Legacy metric rules migrate and malformed thresholds/kinds are ignored."""
    assert alerts.migrate_legacy_alert("bad") is None
    assert alerts.migrate_legacy_alert({"id": "x", "name": "n", "metric": "bogus"}) is None
    passthrough = {"id": "x", "name": "n", "kind": "pipeline_failure"}
    assert alerts.migrate_legacy_alert(passthrough) is passthrough

    latency = alerts.migrate_legacy_alert({
        "id": "a" * 12,
        "name": "Lat",
        "metric": "latency_ms",
        "threshold": 150,
        "operator": ">",
        "cooldown_minutes": 2,
        "severity": "info",
        "enabled": False,
        "target": "http",
        "description": "desc",
        "created": "c",
        "updated": "u",
        "last_triggered_at": "last",
    })
    assert latency is not None
    assert latency["kind"] == "latency_threshold"
    assert latency["threshold"] == 150.0
    assert latency["cooldown_seconds"] == 120
    assert latency["enabled"] is False
    assert latency["severity"] == "info"
    assert latency["operator"] == ">"
    assert latency["target"] == "http"
    assert latency["description"] == "desc"
    assert latency["created_at"] == "c"
    assert latency["updated_at"] == "u"
    assert latency["last_triggered_at"] == "last"

    runs = alerts.migrate_legacy_alert({
        "id": "b" * 12,
        "name": "R",
        "metric": "status",
        "source": "runs",
        "cooldown_minutes": "bad",
        "threshold": "ok",
    })
    assert runs is not None
    assert runs["kind"] == "pipeline_failure"
    assert runs["cooldown_seconds"] == 300
    assert runs["operator"] == ">="
    assert runs["threshold"] is None

    monitor = alerts.migrate_legacy_alert({
        "id": "c" * 12,
        "name": "M",
        "metric": "ok",
        "threshold": True,
        "target": 5,
    })
    assert monitor is not None
    assert monitor["kind"] == "monitoring_failure"
    assert monitor["target"] == ""

    path = tmp_path / "alerts.json"
    path.write_text(
        json.dumps([{"id": "d" * 12, "name": "Legacy", "metric": "latency_ms", "threshold": 5}]),
        encoding="utf-8",
    )
    loaded = alerts.load_alerts(path)
    assert len(loaded) == 1
    assert loaded[0]["kind"] == "latency_threshold"

    rule = alerts.create_alert(
        {"name": "L", "kind": "latency_threshold", "threshold": 10},
        [],
    )
    records = [{"kind": "http", "target": "x", "latency_ms": 100}]
    now = datetime(2026, 1, 1, tzinfo=UTC)
    assert alerts.evaluate_history_alerts([{**rule, "threshold": True}], records, now=now) == []
    assert alerts.evaluate_history_alerts([{**rule, "threshold": None}], records, now=now) == []
    assert alerts.evaluate_history_alerts([rule], [{"kind": "", "latency_ms": 100}], now=now) == []


def test_constant_time_compare_rejects_non_text() -> None:
    """Non-text inputs fail closed without raising."""
    assert auth._constant_time_text_equal(None, "x") is False  # type: ignore[arg-type]


def test_backup_artifact_total_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    """The combined artifact size limit is enforced."""
    monkeypatch.setattr(backup, "_MAX_BACKUP_ARTIFACTS_BYTES", 4)
    monkeypatch.setattr(backup, "_MAX_BACKUP_ARTIFACT_BYTES", 100)
    payload = {
        "run1/a.txt": base64.b64encode(b"abc").decode(),
        "run1/b.txt": base64.b64encode(b"def").decode(),
    }
    with pytest.raises(ValueError, match="total size limit"):
        backup._normalise_artifacts(payload)


def test_backup_masks_telegram_token_and_restores_with_current_secret(
    tmp_path: Path,
) -> None:
    """Backups omit the Telegram token and import preserves the live token."""
    settings = SimpleNamespace(
        pipelines_file=tmp_path / "pipelines.json",
        log_file=tmp_path / "events.jsonl",
        run_timeout=30.0,
        config_file=tmp_path / "nadzoring.toml",
    )
    config = notifications.update_notification_config(
        NotificationConfig(),
        {
            "telegram_enabled": True,
            "telegram_bot_token": "123:secret-token",
            "telegram_chat_id": "42",
            "events": ["alert"],
        },
    )
    bundle = backup.collect_backup(
        settings,
        preferences=DashboardPreferences(),
        widgets=[],
        alerts=[],
        notifications=config,
        thirdparty={"tools": [], "default_timeout": 30.0},
    )
    assert "secret-token" not in json.dumps(bundle["notifications"])
    assert bundle["notifications"]["telegram_bot_token_configured"] is True
    restored = backup._normalise_notifications(bundle["notifications"], config)
    assert restored.telegram_bot_token == "123:secret-token"
    assert restored.telegram_enabled is True
    with pytest.raises(ValueError):
        backup._normalise_notifications(bundle["notifications"], None)


def test_backup_imports_legacy_preferences_alerts_and_empty_tools(tmp_path: Path) -> None:
    """Legacy bundles are accepted and empty tool lists still rewrite config."""
    settings = SimpleNamespace(
        pipelines_file=tmp_path / "pipelines.json",
        log_file=tmp_path / "events.jsonl",
        run_timeout=30.0,
        config_file=tmp_path / "nadzoring.toml",
    )
    base = backup.collect_backup(
        settings,
        preferences=DashboardPreferences(),
        widgets=[],
        alerts=[],
        notifications=NotificationConfig(),
        thirdparty={"tools": [{"name": "demo", "binary": "demo"}], "default_timeout": 30.0},
    )
    legacy = {
        **base,
        "preferences": {
            "theme": "light",
            "retention_runs": 50,
            "telegram_enabled": True,
            "telegram_bot_token": "123:secret",
            "telegram_chat_id": "42",
            "telegram_events": ["alert_triggered"],
        },
        "alerts": [{
            "id": "a" * 12,
            "name": "Latency",
            "metric": "latency_ms",
            "threshold": 100,
            "operator": ">=",
            "cooldown_minutes": 1,
        }],
        "thirdparty": {"tools": [], "default_timeout": 45.0},
    }
    validated = backup.validate_backup(legacy, settings=settings, entries=[])
    assert validated["preferences"].theme == "light"
    assert validated["preferences"].max_pipeline_runs == 50
    assert validated["alerts"][0]["kind"] == "latency_threshold"
    backup.persist_backup(validated, settings=settings, config_file=settings.config_file)
    text = settings.config_file.read_text(encoding="utf-8")
    assert "default_timeout = 45" in text
    assert "demo" not in text


def test_preferences_legacy_migration_and_telegram_helpers(tmp_path: Path) -> None:
    """Legacy preferences and Telegram settings migrate without resetting values."""
    legacy = {
        "theme": "light",
        "default_view": "alerts",
        "retention_runs": 2000,
        "retention_artifact_days": 15,
        "retention_report_days": 5,
        "telegram_enabled": True,
        "telegram_bot_token": "123:abc",
        "telegram_chat_id": "42",
        "telegram_events": ["pipeline_failed", "unknown", 5],
    }
    migrated = preferences.migrate_preferences_payload(legacy)
    assert migrated["theme"] == "light"
    assert migrated["default_view"] == "automation"
    assert migrated["max_pipeline_runs"] == 1000
    assert migrated["retention_days"] == 15
    for key in (
        "retention_runs",
        "retention_artifact_days",
        "retention_report_days",
        "telegram_enabled",
        "telegram_bot_token",
        "telegram_chat_id",
        "telegram_events",
    ):
        assert key not in migrated
    assert preferences.migrate_preferences_payload([]) == []
    assert preferences.migrate_preferences_payload({"default_view": "thirdparty"})["default_view"] == "tools"

    prefs_path = tmp_path / "preferences.json"
    prefs_path.write_text(json.dumps(legacy), encoding="utf-8")
    loaded = preferences.load_preferences(prefs_path, default_run_timeout=30)
    assert loaded.theme == "light"
    assert loaded.default_view == "automation"
    assert loaded.max_pipeline_runs == 1000
    assert loaded.retention_days == 15

    payload = preferences.legacy_telegram_payload(prefs_path)
    assert payload == {
        "telegram_enabled": True,
        "telegram_bot_token": "123:abc",
        "telegram_chat_id": "42",
        "events": ["pipeline_failure"],
    }
    prefs_path.write_text(json.dumps({**legacy, "telegram_events": []}), encoding="utf-8")
    default_events = preferences.legacy_telegram_payload(prefs_path)
    assert default_events is not None
    assert default_events["events"] == ["pipeline_failure", "monitoring_failure", "alert"]

    assert preferences.legacy_telegram_payload(tmp_path / "missing.json") is None
    prefs_path.write_text("[]", encoding="utf-8")
    assert preferences.legacy_telegram_payload(prefs_path) is None
    prefs_path.write_text(json.dumps({"telegram_chat_id": "42"}), encoding="utf-8")
    assert preferences.legacy_telegram_payload(prefs_path) is None
    prefs_path.write_text(json.dumps({"telegram_bot_token": "t"}), encoding="utf-8")
    assert preferences.legacy_telegram_payload(prefs_path) is None


def test_dashboard_migrates_legacy_telegram_preferences(tmp_path: Path) -> None:
    """Dashboard startup seeds notifications from legacy preferences."""
    prefs = tmp_path / "preferences.json"
    prefs.write_text(
        json.dumps({
            "theme": "light",
            "telegram_enabled": True,
            "telegram_bot_token": "123:abc",
            "telegram_chat_id": "42",
            "telegram_events": ["pipeline_failed", "alert_triggered"],
        }),
        encoding="utf-8",
    )
    dashboard = server.Dashboard(_settings(tmp_path))
    assert dashboard.preferences.theme == "light"
    assert dashboard.notifications.telegram_enabled is True
    assert dashboard.notifications.telegram_bot_token == "123:abc"
    assert dashboard.notifications.events == ["pipeline_failure", "alert"]
    assert (tmp_path / "notifications.json").is_file()


def test_dashboard_ignores_invalid_legacy_telegram_preferences(tmp_path: Path) -> None:
    """Invalid legacy Telegram settings fall back to disabled notifications."""
    prefs = tmp_path / "preferences.json"
    prefs.write_text(
        json.dumps({
            "telegram_enabled": True,
            "telegram_bot_token": "123:abc",
            "telegram_chat_id": "not-a-chat",
        }),
        encoding="utf-8",
    )
    dashboard = server.Dashboard(_settings(tmp_path))
    assert dashboard.notifications.telegram_bot_token == ""
    assert not (tmp_path / "notifications.json").exists()


def test_results_error_branches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Corrupt and unreadable result stores recover on write and degrade on read."""
    log_file = tmp_path / "events.jsonl"
    results_path = tmp_path / "command-results.json"
    results_path.write_text("{bad", encoding="utf-8")
    saved = results.save_result({"command": "dns idn", "ok": True}, log_file)
    assert saved["command"] == "dns idn"
    assert results.result_metadata(saved)["encrypted"] is True

    def fail(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError("boom")

    monkeypatch.setattr(results, "load_storage_json_auto", fail)
    assert results.load_results(log_file) == []
    saved_again = results.save_result({"command": "dns idn", "ok": True}, log_file)
    assert saved_again["command"] == "dns idn"


def test_tokens_legacy_store_prefix_and_validation(tmp_path: Path) -> None:
    """Legacy token lists and ndz_ prefixes keep authenticating after upgrade."""
    path = tmp_path / "api_tokens.json"
    path.write_text("{}", encoding="utf-8")
    assert tokens.load_tokens(path) == []

    record, _plaintext = tokens.create_token({"name": "CI", "role": "viewer"}, [])
    assert tokens.parse_token_record({**record, "expires_at": ""})["expires_at"] is None
    assert tokens.parse_token_record({**record, "enabled": "false"}) is None

    legacy_plain = "ndz_legacy-token"
    legacy_record = {
        "id": "a" * 12,
        "name": "Legacy",
        "role": "viewer",
        "prefix": legacy_plain[:12],
        "token_hash": hashlib.sha256(legacy_plain.encode("utf-8")).hexdigest(),
        "created_at": "t",
        "last_used_at": None,
        "expires_at": None,
    }
    path.write_text(json.dumps([legacy_record]), encoding="utf-8")
    loaded = tokens.load_tokens(path)
    assert len(loaded) == 1
    assert loaded[0]["enabled"] is True
    matched = tokens.authenticate_token(path, legacy_plain)
    assert matched is not None
    assert matched["id"] == "a" * 12
    stored = json.loads(path.read_text(encoding="utf-8"))
    assert stored["version"] == 1
    assert stored["tokens"][0]["id"] == "a" * 12


def test_persist_backup_rolls_back_on_mid_write_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failure while writing artifacts restores every replaced store and file."""
    settings = SimpleNamespace(
        pipelines_file=tmp_path / "pipelines.json",
        log_file=tmp_path / "events.jsonl",
        run_timeout=30.0,
        config_file=tmp_path / "nadzoring.toml",
    )

    def write(path: Path, text: str) -> bytes:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path.read_bytes()

    paths = [
        preferences.preferences_path(settings.log_file),
        settings.pipelines_file,
        versions.versions_path(settings.pipelines_file),
        store.runs_path(settings.pipelines_file),
        at_rest.storage_key_path(settings.pipelines_file),
        widgets.monitoring_path(settings.log_file),
        alerts.alerts_path(settings.log_file),
        notifications.notifications_path(settings.log_file),
        settings.config_file,
    ]
    originals: dict[Path, bytes] = {}
    for index, path in enumerate(paths):
        if path == at_rest.storage_key_path(settings.pipelines_file):
            key_text = at_rest.encode_storage_key(at_rest.generate_storage_key())
            originals[path] = write(path, key_text)
        elif path == settings.config_file:
            originals[path] = write(path, "# old config\n")
        else:
            originals[path] = write(path, f"old-{index}")
    tokens_file = tokens.tokens_path(settings.log_file)
    if tokens_file.exists():
        tokens_file.unlink()
    root = store.artifacts_dir(settings.pipelines_file)
    write(root / "old-run" / "a.txt", "old-a")
    write(root / "old-run" / "b.txt", "old-b")

    bundle = backup.collect_backup(
        settings,
        preferences=DashboardPreferences(),
        widgets=[],
        alerts=[],
        notifications=NotificationConfig(),
        thirdparty={"tools": [], "default_timeout": 30.0},
    )
    validated = backup.validate_backup(bundle, settings=settings, entries=[])
    assert len(validated["artifacts"]) == 2

    calls = {"count": 0}
    real_encode = backup.encode_storage_bytes

    def fail_second(*args: Any, **kwargs: Any) -> bytes:
        calls["count"] += 1
        if calls["count"] >= 2:
            raise OSError("disk full")
        return real_encode(*args, **kwargs)

    monkeypatch.setattr(backup, "encode_storage_bytes", fail_second)
    with pytest.raises(OSError, match="disk full"):
        backup.persist_backup(validated, settings=settings, config_file=settings.config_file)

    for path, content in originals.items():
        assert path.read_bytes() == content
    assert not tokens_file.exists()
    assert (root / "old-run" / "a.txt").read_text(encoding="utf-8") == "old-a"
    assert (root / "old-run" / "b.txt").read_text(encoding="utf-8") == "old-b"


def test_persist_backup_removes_stale_artifacts(tmp_path: Path) -> None:
    """Restoring a bundle without artifacts clears previously stored artifacts."""
    settings = SimpleNamespace(
        pipelines_file=tmp_path / "pipelines.json",
        log_file=tmp_path / "events.jsonl",
        run_timeout=30.0,
        config_file=tmp_path / "nadzoring.toml",
    )
    root = store.artifacts_dir(settings.pipelines_file)
    stale = root / "old-run" / "old.txt"
    stale.parent.mkdir(parents=True, exist_ok=True)
    stale.write_text("stale", encoding="utf-8")
    bundle = backup.collect_backup(
        settings,
        preferences=DashboardPreferences(),
        widgets=[],
        alerts=[],
        notifications=NotificationConfig(),
        thirdparty={"tools": [], "default_timeout": 30.0},
    )
    validated = backup.validate_backup({**bundle, "artifacts": {}}, settings=settings, entries=[])
    backup.persist_backup(validated, settings=settings, config_file=settings.config_file)
    assert not stale.exists()
    assert not root.exists()


def test_pipeline_redacts_private_key_material() -> None:
    """Pipeline logs, results and artifacts never contain private key blocks."""
    async def fake_runner(command: str, values: dict[str, Any], **_kwargs: Any) -> CommandResult:
        stdout = (
            '{"private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\\nsecret\\n'
            '-----END OPENSSH PRIVATE KEY-----"}'
        )
        data = [{"private_key": "secret-key", "fingerprint": "SHA256:fingerprint"}]
        return CommandResult(command, True, 0, 1.0, stdout=stdout, data=data, values=values)

    pipeline = {
        "name": "redaction",
        "steps": [{
            "id": "ssh",
            "command": "crypto ssh-keygen",
            "artifacts": [{"name": "f.txt", "content": "{{steps.ssh.data.0.fingerprint}}"}],
        }],
    }
    result = asyncio.run(engine.execute_pipeline(pipeline, runner=fake_runner))
    rendered = json.dumps(result)
    assert "BEGIN OPENSSH PRIVATE KEY" not in rendered
    assert "secret-key" not in rendered
    assert result["artifacts"][0]["content"] == "SHA256:fingerprint"
    assert result["steps"][0]["result"]["data"][0]["private_key"] == "[redacted]"
