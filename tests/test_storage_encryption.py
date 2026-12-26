"""Encryption-at-rest, saved command results and encrypted API storage tests."""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer

from nadzoring.pipeline import store, versions
from nadzoring.security import at_rest
from nadzoring.security.at_rest import (
    ENCRYPTED_FORMAT,
    StorageEncryptionError,
    decode_storage_bytes,
    decode_storage_key,
    decrypt_bytes,
    decrypt_json_value,
    encode_storage_bytes,
    encode_storage_key,
    encrypt_bytes,
    encrypt_json_value,
    generate_storage_key,
    load_storage_json_auto,
    load_storage_key,
    read_storage_json,
    storage_key_path,
    storage_path_is_encrypted,
    write_storage_json,
    write_storage_json_auto,
)
from nadzoring.web import backup, results, server
from nadzoring.web.alerts import create_alert
from nadzoring.web.catalog import build_catalog, catalog_index
from nadzoring.web.notifications import NotificationConfig
from nadzoring.web.preferences import DashboardPreferences
from nadzoring.web.runner import CommandResult
from nadzoring.web.widgets import create_widget


def _run(coro):
    """Run one coroutine in a fresh event loop."""
    return asyncio.run(coro)


def _settings(tmp_path: Path) -> server.WebSettings:
    """Create isolated dashboard settings with a minimal static directory."""
    static = tmp_path / "static"
    static.mkdir(parents=True, exist_ok=True)
    (static / "index.html").write_text("<h1>dash</h1>", encoding="utf-8")
    (static / "styles.css").write_text("body{}", encoding="utf-8")
    return server.WebSettings(
        static_dir=static,
        pipelines_file=tmp_path / "pipelines.json",
        history_file=tmp_path / "history.jsonl",
        reports_dir=tmp_path / "reports",
        log_file=tmp_path / "events.jsonl",
        auth_file=tmp_path / "auth.json",
        run_timeout=5.0,
        config_file=tmp_path / "nadzoring.toml",
    )


def _valid_payload(name: str = "encrypted") -> dict[str, Any]:
    """Build a minimal valid pipeline payload."""
    return {"name": name, "steps": [{"command": "dns idn"}]}


def test_key_generation_encoding_and_loading(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Storage keys round-trip in base64/hex and key files are created securely."""
    key = generate_storage_key()
    assert len(key) == 32
    assert decode_storage_key(encode_storage_key(key)) == key
    assert decode_storage_key(key.hex()) == key
    with pytest.raises(TypeError):
        encode_storage_key("not-bytes")  # type: ignore[arg-type]
    with pytest.raises(StorageEncryptionError):
        encode_storage_key(b"short")
    with pytest.raises(TypeError):
        decode_storage_key(123)  # type: ignore[arg-type]
    with pytest.raises(StorageEncryptionError):
        decode_storage_key("!!!")
    with pytest.raises(StorageEncryptionError):
        decode_storage_key(base64.b64encode(b"short").decode("ascii"))

    key_path = tmp_path / "storage.key"
    with pytest.raises(StorageEncryptionError, match="not found"):
        load_storage_key(key_path)
    created = load_storage_key(key_path, create=True)
    assert len(created) == 32
    assert key_path.stat().st_mode & 0o077 == 0
    key_path.chmod(0o644)
    assert load_storage_key(key_path) == created
    assert key_path.stat().st_mode & 0o077 == 0

    symlink = tmp_path / "linked.key"
    symlink.symlink_to(key_path)
    with pytest.raises(StorageEncryptionError, match="symlink"):
        load_storage_key(symlink)
    with pytest.raises(StorageEncryptionError, match="regular file"):
        load_storage_key(tmp_path)
    bad_key = tmp_path / "bad.key"
    bad_key.write_text("!!!", encoding="utf-8")
    with pytest.raises(StorageEncryptionError):
        load_storage_key(bad_key)

    unreadable = tmp_path / "unreadable.key"
    original_read = Path.read_text

    def fail_read(self: Path, *args: Any, **kwargs: Any) -> str:
        if self == unreadable:
            raise OSError("denied")
        return original_read(self, *args, **kwargs)

    unreadable.write_text(encode_storage_key(key), encoding="utf-8")
    monkeypatch.setattr(Path, "read_text", fail_read)
    with pytest.raises(StorageEncryptionError, match="Cannot read"):
        load_storage_key(unreadable)
    monkeypatch.setattr(Path, "read_text", original_read)

    secure = tmp_path / "secure.key"
    secure.write_text(encode_storage_key(key), encoding="utf-8")
    secure.chmod(0o644)
    original_chmod = Path.chmod

    def fail_chmod(self: Path, *args: Any, **kwargs: Any) -> None:
        if self == secure:
            raise OSError("denied")
        original_chmod(self, *args, **kwargs)

    monkeypatch.setattr(Path, "chmod", fail_chmod)
    with pytest.raises(StorageEncryptionError, match="Cannot secure"):
        load_storage_key(secure)
    monkeypatch.setattr(Path, "chmod", original_chmod)

    monkeypatch.setattr(at_rest, "atomic_write_text", lambda *a, **k: (_ for _ in ()).throw(OSError("disk")))
    with pytest.raises(StorageEncryptionError, match="Cannot write"):
        load_storage_key(tmp_path / "new.key", create=True)


def test_encrypt_decrypt_bytes_and_json() -> None:
    """AES-256-GCM envelopes validate key, AAD, metadata and payload."""
    key = generate_storage_key()
    envelope = encrypt_bytes(b"secret", key, aad="purpose")
    assert envelope["format"] == ENCRYPTED_FORMAT
    assert decrypt_bytes(envelope, key, aad="purpose") == b"secret"
    with pytest.raises(StorageEncryptionError):
        decrypt_bytes(envelope, key, aad="other")
    with pytest.raises(StorageEncryptionError):
        decrypt_bytes(envelope, generate_storage_key(), aad="purpose")
    with pytest.raises(TypeError):
        encrypt_bytes("text", key)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        encrypt_bytes(b"x", "key")  # type: ignore[arg-type]
    with pytest.raises(StorageEncryptionError):
        encrypt_bytes(b"x", b"short")
    with pytest.raises(TypeError):
        encrypt_bytes(b"x", key, aad=12)  # type: ignore[arg-type]
    with pytest.raises(StorageEncryptionError):
        encrypt_bytes(b"x", key, aad="")

    valid_nonce = envelope["nonce"]
    valid_cipher = envelope["ciphertext"]
    malformed = [
        None,
        {},
        {**envelope, "format": "other"},
        {**envelope, "version": 2},
        {**envelope, "algorithm": "AES-128"},
        {**envelope, "nonce": 1},
        {**envelope, "nonce": "!!!"},
        {**envelope, "nonce": base64.b64encode(b"short").decode()},
        {**envelope, "ciphertext": ""},
        {
            "format": ENCRYPTED_FORMAT,
            "version": 1,
            "algorithm": "AES-256-GCM",
            "nonce": valid_nonce,
            "ciphertext": "!!!",
        },
    ]
    for item in malformed:
        with pytest.raises(StorageEncryptionError):
            decrypt_bytes(item, key, aad="purpose")
    assert valid_cipher

    encrypted_json = encrypt_json_value({"a": [1, 2]}, key, aad="json")
    assert decrypt_json_value(encrypted_json, key, aad="json") == {"a": [1, 2]}
    with pytest.raises(TypeError):
        encrypt_json_value({"bad": {1, 2}}, key, aad="json")
    with pytest.raises(StorageEncryptionError):
        decrypt_json_value(encrypt_bytes(b"{bad", key, aad="json"), key, aad="json")


def test_storage_json_and_auto_mode(tmp_path: Path) -> None:
    """JSON stores preserve plaintext compatibility and auto-encrypt with sibling keys."""
    key = generate_storage_key()
    path = tmp_path / "plain.json"
    write_storage_json(path, {"value": 1}, key=None, aad="store", encrypted=False)
    assert read_storage_json(path, key=None, aad="store") == {"value": 1}
    with pytest.raises(StorageEncryptionError, match="key is required"):
        write_storage_json(path, {"value": 1}, key=None, aad="store", encrypted=True)
    with pytest.raises(FileNotFoundError):
        read_storage_json(tmp_path / "missing.json", key=None, aad="store")
    malformed = tmp_path / "malformed.json"
    malformed.write_text("{bad", encoding="utf-8")
    with pytest.raises(StorageEncryptionError, match="malformed"):
        read_storage_json(malformed, key=None, aad="store")
    malformed.write_bytes(b"\xff\xfe")
    with pytest.raises(StorageEncryptionError, match="malformed"):
        read_storage_json(malformed, key=None, aad="store")

    encrypted_path = tmp_path / "encrypted.json"
    write_storage_json(encrypted_path, {"secret": True}, key=key, aad="store")
    assert read_storage_json(encrypted_path, key=key, aad="store") == {"secret": True}
    with pytest.raises(StorageEncryptionError, match="requires a key"):
        read_storage_json(encrypted_path, key=None, aad="store")

    raw = encode_storage_bytes(b"payload", key=key, aad="bytes", encrypted=True)
    assert decode_storage_bytes(raw, key=key, aad="bytes") == b"payload"
    assert decode_storage_bytes(b"plain", key=None, aad="bytes") == b"plain"
    assert decode_storage_bytes(b"{\xff", key=None, aad="bytes") == b"{\xff"
    assert decode_storage_bytes(b'{"plain": true}', key=None, aad="bytes") == b'{"plain": true}'
    with pytest.raises(StorageEncryptionError, match="key is required"):
        encode_storage_bytes(b"payload", key=None, aad="bytes", encrypted=True)
    assert encode_storage_bytes(b"payload", key=None, aad="bytes", encrypted=False) == b"payload"
    with pytest.raises(StorageEncryptionError, match="requires a key"):
        decode_storage_bytes(raw, key=None, aad="bytes")

    assert storage_path_is_encrypted(tmp_path / "missing.json") is False
    assert storage_path_is_encrypted(path) is False
    assert storage_path_is_encrypted(encrypted_path) is True

    auto = tmp_path / "auto" / "data.json"
    write_storage_json_auto(auto, {"plain": 1}, aad="auto")
    assert storage_path_is_encrypted(auto) is False
    assert load_storage_json_auto(auto, aad="auto") == {"plain": 1}
    with pytest.raises(TypeError):
        write_storage_json_auto(auto, {"plain": 1}, aad="auto", encrypt="yes")  # type: ignore[arg-type]

    write_storage_json_auto(auto, {"secret": 2}, aad="auto", encrypt=True)
    sibling = storage_key_path(auto)
    assert sibling.is_file()
    assert storage_path_is_encrypted(auto) is True
    assert "secret" not in auto.read_text(encoding="utf-8")
    assert load_storage_json_auto(auto, aad="auto") == {"secret": 2}
    auto_key = load_storage_key(sibling)
    assert load_storage_json_auto(auto, key=auto_key, aad="auto") == {"secret": 2}
    with pytest.raises(StorageEncryptionError):
        load_storage_json_auto(auto, key=generate_storage_key(), aad="auto")
    write_storage_json_auto(auto, {"secret": 3}, aad="auto")
    assert load_storage_json_auto(auto, aad="auto") == {"secret": 3}
    write_storage_json_auto(auto, {"plain": 4}, aad="auto", encrypt=False)
    assert storage_path_is_encrypted(auto) is False

    orphan = tmp_path / "orphan" / "data.json"
    orphan.parent.mkdir()
    write_storage_json(orphan, {"x": 1}, key=key, aad="auto")
    with pytest.raises(StorageEncryptionError, match="requires a key"):
        load_storage_json_auto(orphan, aad="auto")
    wrong_path = tmp_path / "wrong.json"
    write_storage_json(wrong_path, {"x": 1}, key=key, aad="auto")
    storage_key_path(wrong_path).write_text(encode_storage_key(generate_storage_key()), encoding="utf-8")
    with pytest.raises(StorageEncryptionError):
        load_storage_json_auto(wrong_path, aad="auto")


def test_results_validation_and_crud(tmp_path: Path) -> None:
    """Saved results validate payloads, encrypt at rest and support CRUD."""
    log_file = tmp_path / "events.jsonl"
    assert results.results_path(log_file) == tmp_path / "command-results.json"
    assert results.load_results(log_file) == []

    with pytest.raises(TypeError):
        results.load_results(log_file, limit=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="at least 1"):
        results.load_results(log_file, limit=0)
    with pytest.raises(TypeError):
        results.save_result({}, log_file, limit=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="at least 1"):
        results.save_result({}, log_file, limit=0)

    base = {
        "command": "dns idn",
        "ok": True,
        "exit_code": 0,
        "duration_ms": 1.5,
        "stdout": "hello",
        "stderr": "",
        "data": {"names": ["example.com"]},
        "error": None,
        "timed_out": False,
        "values": {"names": ["example.com"]},
    }
    saved = results.save_result(base, log_file)
    assert saved["id"]
    assert saved["timestamp"]
    raw = (tmp_path / "command-results.json").read_text(encoding="utf-8")
    assert json.loads(raw)["format"] == ENCRYPTED_FORMAT
    assert "example.com" not in raw
    assert results.load_results(log_file)[0]["id"] == saved["id"]
    assert results.load_results(log_file, command="dns idn")[0]["id"] == saved["id"]
    assert results.load_results(log_file, command="other") == []
    assert results.load_result_commands(log_file) == [{"command": "dns idn", "count": 1}]
    with pytest.raises(TypeError):
        results.load_results(log_file, command=1)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        results.load_results(log_file, command=" ")
    assert results.get_result(saved["id"], log_file)["data"] == {"names": ["example.com"]}
    assert results.get_result("bad", log_file) is None
    assert results.get_result("a" * 12, log_file) is None
    metadata = results.result_metadata(saved)
    assert metadata["encrypted"] is True
    assert metadata["size"] > 0
    assert results.result_metadata({"bad": {1, 2}})["size"] == 0

    limit_errors = [
        {"command": 1},
        {"command": " "},
        {"command": "x" * 200},
        {"command": "bad\ncommand"},
        {**base, "duration_ms": True},
        {**base, "duration_ms": "fast"},
        {**base, "duration_ms": float("nan")},
        {**base, "ok": "yes"},
        {**base, "exit_code": True},
        {**base, "exit_code": "0"},
        {**base, "stdout": 1},
        {**base, "stderr": None},
        {**base, "error": 1},
        {**base, "timed_out": "no"},
        {**base, "values": []},
    ]
    for payload in limit_errors:
        with pytest.raises((TypeError, ValueError)):
            results.save_result(payload, log_file)
    with pytest.raises(TypeError):
        results.save_result([], log_file)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="JSON"):
        results.save_result({**base, "data": {1, 2}}, log_file)
    with pytest.raises(ValueError, match="JSON"):
        results.save_result({**base, "data": {"nan": float("nan")}}, log_file)
    with pytest.raises(ValueError, match="exceeds"):
        results.save_result({**base, "stdout": "x" * (results.MAX_RESULT_BYTES + 10)}, log_file)

    second = results.save_result({**base, "command": "second"}, log_file, limit=2)
    third = results.save_result({**base, "command": "third"}, log_file, limit=2)
    loaded = results.load_results(log_file)
    assert [item["id"] for item in loaded] == [third["id"], second["id"]]
    assert results.load_results(log_file, limit=1)[0]["id"] == third["id"]
    assert results.load_results(log_file, command="second")[0]["id"] == second["id"]
    assert results.load_result_commands(log_file) == [
        {"command": "second", "count": 1},
        {"command": "third", "count": 1},
    ]
    assert results.load_result_commands(tmp_path / "no-results" / "events.jsonl") == []

    assert results.delete_result("bad", log_file) is False
    assert results.delete_result("a" * 12, log_file) is False
    assert results.delete_result(third["id"], log_file) is True
    assert [item["id"] for item in results.load_results(log_file)] == [second["id"]]

    explicit_key = generate_storage_key()
    explicit_log = tmp_path / "explicit" / "events.jsonl"
    stored = results.save_result(base, explicit_log, key=explicit_key)
    assert results.get_result(stored["id"], explicit_log, key=explicit_key)["command"] == "dns idn"
    with pytest.raises(StorageEncryptionError):
        results.load_results(explicit_log, key=generate_storage_key())

    corrupt_log = tmp_path / "corrupt" / "events.jsonl"
    corrupt_log.parent.mkdir()
    (corrupt_log.parent / "command-results.json").write_text("{bad", encoding="utf-8")
    assert results.load_results(corrupt_log) == []

    invalid_records_log = tmp_path / "invalid" / "events.jsonl"
    invalid_records_log.parent.mkdir()
    (invalid_records_log.parent / "command-results.json").write_text(
        json.dumps([
            "bad",
            {"id": "bad", "command": "x", "timestamp": "t"},
            {"id": "a" * 12, "command": 1, "timestamp": "t"},
            {"id": "b" * 12, "command": "x", "timestamp": 1},
            {"id": "c" * 12, "command": "x", "timestamp": "t"},
        ]),
        encoding="utf-8",
    )
    assert [item["id"] for item in results.load_results(invalid_records_log)] == ["c" * 12]
    (invalid_records_log.parent / "command-results.json").write_text("{}", encoding="utf-8")
    assert results.load_results(invalid_records_log) == []


def test_store_and_versions_encryption(tmp_path: Path) -> None:
    """Pipelines, runs, artifacts and versions encrypt at rest and preserve mode."""
    store_path = tmp_path / "pipelines.json"
    index = catalog_index()
    created = store.create_pipeline(_valid_payload("secret-pipeline"), index=index, path=store_path, encrypt=True)
    assert storage_key_path(store_path).is_file()
    assert storage_path_is_encrypted(store_path) is True
    assert "secret-pipeline" not in store_path.read_text(encoding="utf-8")
    assert store.load_pipelines(store_path)[0]["id"] == created["id"]
    updated = store.update_pipeline(
        created["id"], _valid_payload("renamed"), index=index, path=store_path, encrypt=None
    )
    assert updated is not None
    assert updated["name"] == "renamed"
    assert storage_path_is_encrypted(store_path) is True
    assert store.delete_pipeline(created["id"], path=store_path, encrypt=False) is True
    assert storage_path_is_encrypted(store_path) is False

    explicit_key = generate_storage_key()
    explicit_path = tmp_path / "explicit" / "pipelines.json"
    pipeline = store.create_pipeline(
        _valid_payload("explicit"), index=index, path=explicit_path, key=explicit_key, encrypt=True
    )
    assert store.load_pipelines(explicit_path, key=explicit_key)[0]["id"] == pipeline["id"]
    with pytest.raises(StorageEncryptionError):
        store.load_pipelines(explicit_path)

    run_file = tmp_path / "runs-pipelines.json"
    assert store.load_runs(run_file) == []
    store.append_run(run_file, {"run_id": "run1", "ok": True}, key=explicit_key, encrypt=True)
    assert storage_path_is_encrypted(tmp_path / "pipeline-runs.json") is True
    assert store.load_runs(run_file, key=explicit_key)[0]["run_id"] == "run1"

    artifact_path = tmp_path / "artifacts" / "artifact-pipelines.json"
    store.append_run(artifact_path, {"run_id": "run1", "ok": True}, encrypt=True)
    artifacts = [
        {"name": "report.txt", "step_id": "s1", "stage": "Stage", "content": "secret body"},
        {"name": "meta.json", "content": "{}", "content_type": "application/json"},
        "ignored",
    ]
    metadata = store.save_run_artifacts(artifact_path, "run1", artifacts, encrypt=None)
    assert [item["name"] for item in metadata] == ["report.txt", "meta.json"]
    raw_artifact = store.artifact_path(artifact_path, "run1", "report.txt").read_text(encoding="utf-8")
    assert storage_path_is_encrypted(store.artifact_path(artifact_path, "run1", "report.txt")) is True
    assert "secret body" not in raw_artifact
    assert store.read_artifact_bytes(artifact_path, "run1", "report.txt") == b"secret body"
    key = load_storage_key(storage_key_path(artifact_path))
    assert store.read_artifact_bytes(artifact_path, "run1", "report.txt", key=key) == b"secret body"
    with pytest.raises(StorageEncryptionError):
        store.read_artifact_bytes(artifact_path, "run1", "report.txt", key=generate_storage_key())

    plain_path = tmp_path / "plain" / "plain-pipelines.json"
    store.append_run(plain_path, {"run_id": "run2", "ok": True})
    store.save_run_artifacts(plain_path, "run2", [{"name": "plain.txt", "content": "plain"}])
    assert store.read_artifact_bytes(plain_path, "run2", "plain.txt") == b"plain"
    store.save_run_artifacts(plain_path, "run2", [{"name": "enc.txt", "content": "enc"}], key=key, encrypt=True)
    assert store.read_artifact_bytes(plain_path, "run2", "enc.txt", key=key) == b"enc"
    with pytest.raises(StorageEncryptionError, match="requires a key"):
        store.read_artifact_bytes(plain_path, "run2", "enc.txt")

    version_path = tmp_path / "versions-pipelines.json"
    record = versions.record_version(updated, version_path, key=explicit_key, encrypt=True)
    assert record["version"] == 1
    assert storage_path_is_encrypted(tmp_path / "pipeline-versions.json") is True
    assert versions.list_versions(updated["id"], version_path, key=explicit_key)[0]["version"] == 1
    assert versions.get_version(updated["id"], 1, version_path, key=explicit_key)["document"]["name"] == "renamed"
    assert versions.delete_versions(updated["id"], version_path, key=explicit_key, encrypt=False) is True
    assert versions.delete_versions(updated["id"], version_path, key=explicit_key) is False
    assert storage_path_is_encrypted(tmp_path / "pipeline-versions.json") is False


def test_backup_collects_and_restores_encrypted_state(tmp_path: Path) -> None:
    """Backup bundles decrypt artifacts and re-encrypt them on restore."""
    settings = _settings(tmp_path)
    prefs = DashboardPreferences(encrypt_pipelines=True, encrypt_results=True)
    index = catalog_index()
    settings.pipelines_file.parent.mkdir(parents=True, exist_ok=True)
    pipeline = store.create_pipeline(_valid_payload("backup"), index=index, path=settings.pipelines_file, encrypt=True)
    versions.record_version(pipeline, settings.pipelines_file, encrypt=True)
    store.append_run(settings.pipelines_file, {"run_id": "run1", "ok": True}, encrypt=True)
    store.save_run_artifacts(settings.pipelines_file, "run1", [{"name": "a.txt", "content": "artifact"}], encrypt=None)

    widgets = [
        create_widget(
            {"command": "monitor http", "values": {"url": "https://example.com"}},
            entries=build_catalog(),
        )
    ]
    alerts = [create_alert({"name": "Alert", "kind": "pipeline_failure"}, [])]
    notifications = NotificationConfig()
    bundle = backup.collect_backup(
        settings,
        preferences=prefs,
        widgets=widgets,
        alerts=alerts,
        notifications=notifications,
        thirdparty={"tools": []},
    )
    assert bundle["pipelines"][0]["id"] == pipeline["id"]
    assert bundle["pipeline_versions"][pipeline["id"]][0]["version"] == 1
    assert base64.b64decode(bundle["artifacts"]["run1/a.txt"]) == b"artifact"
    # Non-artifact file at the root is included as plain base64.
    (store.artifacts_dir(settings.pipelines_file) / "extra.bin").write_bytes(b"extra")
    assert base64.b64decode(backup.collect_backup(
        settings,
        preferences=prefs,
        widgets=widgets,
        alerts=alerts,
        notifications=notifications,
        thirdparty={"tools": []},
    )["artifacts"]["extra.bin"]) == b"extra"

    target = _settings(tmp_path / "restore")
    validated = backup.validate_backup(bundle, settings=settings, entries=build_catalog())
    backup.persist_backup(validated, settings=target)
    assert storage_path_is_encrypted(target.pipelines_file) is True
    assert store.load_pipelines(target.pipelines_file)[0]["id"] == pipeline["id"]
    assert store.read_artifact_bytes(target.pipelines_file, "run1", "a.txt") == b"artifact"


def test_results_api_and_encrypted_dashboard_storage(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Dashboard API exposes encrypted pipelines, results and decryption errors."""
    settings = _settings(tmp_path)
    captured: list[str] = []

    async def fake_run(command: str, values: dict[str, Any], **_kwargs: Any) -> CommandResult:
        await asyncio.sleep(0)
        captured.append(command)
        return CommandResult(
            command,
            ok=True,
            exit_code=0,
            duration_ms=2.5,
            stdout="secret output",
            data={"secret": 1},
            values=values or {},
        )

    monkeypatch.setattr(server, "run_command", fake_run)

    async def scenario(dash: server.Dashboard, client: TestClient[Any, Any]) -> None:
        updated = await client.put("/api/settings", json={"encrypt_pipelines": True, "encrypt_results": True})
        assert updated.status == 200
        prefs = (await updated.json())["preferences"]
        assert prefs["encrypt_pipelines"] is True
        assert prefs["encrypt_results"] is True
        assert (await client.put("/api/settings", json={"encrypt_results": "yes"})).status == 400

        created = await client.post("/api/pipelines", json={"name": "TopSecret", "steps": [{"command": "dns idn"}]})
        assert created.status == 201
        pipeline_id = (await created.json())["id"]
        assert storage_path_is_encrypted(settings.pipelines_file) is True
        assert "TopSecret" not in settings.pipelines_file.read_text(encoding="utf-8")
        listed = await client.get("/api/pipelines")
        assert (await listed.json())["pipelines"][0]["id"] == pipeline_id

        run = await client.post("/api/run", json={"command": "dns idn", "values": {"names": ["x"]}})
        assert run.status == 200
        run_body = await run.json()
        assert run_body["encrypted_result_id"]
        assert captured == ["dns idn"]
        stored_path = settings.log_file.parent / "command-results.json"
        assert storage_path_is_encrypted(stored_path) is True
        assert "secret output" not in stored_path.read_text(encoding="utf-8")

        original_save = server.save_result
        monkeypatch.setattr(
            server,
            "save_result",
            lambda *a, **k: (_ for _ in ()).throw(OSError("disk full")),
        )
        failed_save = await client.post("/api/run", json={"command": "dns idn", "values": {"names": ["x"]}})
        assert failed_save.status == 200
        monkeypatch.setattr(server, "save_result", original_save)
        captured.pop()

        listing = await client.get("/api/results?limit=5")
        assert listing.status == 200
        listing_body = await listing.json()
        assert listing_body["encrypted"] is True
        assert listing_body["encryption_enabled"] is True
        assert listing_body["key_present"] is True
        assert len(listing_body["results"]) == 1
        result_id = listing_body["results"][0]["id"]
        assert result_id == run_body["encrypted_result_id"]
        assert listing_body["commands"] == [{"command": "dns idn", "count": 1}]
        assert listing_body["command_filter"] is None
        filtered_listing = await (await client.get("/api/results?command=dns+idn")).json()
        assert len(filtered_listing["results"]) == 1
        assert filtered_listing["command_filter"] == "dns idn"
        assert (await (await client.get("/api/results?command=other")).json())["results"] == []
        assert (await client.get("/api/results?command=%20")).status == 400
        detail = await client.get(f"/api/results/{result_id}")
        assert detail.status == 200
        detail_body = await detail.json()
        assert detail_body["data"] == {"secret": 1}
        assert detail_body["encrypted"] is True
        assert (await client.get("/api/results/bad")).status == 404
        assert (await client.get("/api/results?limit=0")).status == 400
        assert (await client.get("/api/results?limit=abc")).status == 400

        manual = await client.post(
            "/api/results",
            json={"result": {"command": "manual", "ok": False, "exit_code": 2, "duration_ms": 1, "stdout": "x"}},
        )
        assert manual.status == 201
        manual_id = (await manual.json())["id"]
        after_manual = await (await client.get("/api/results")).json()
        assert after_manual["commands"] == [
            {"command": "dns idn", "count": 1},
            {"command": "manual", "count": 1},
        ]
        assert (await client.post("/api/results", json={"result": {"command": 1}})).status == 400
        assert (await client.delete(f"/api/results/{manual_id}")).status == 200
        assert (await client.delete(f"/api/results/{manual_id}")).status == 404
        assert (await client.delete("/api/results/bad")).status == 404

        key = load_storage_key(storage_key_path(settings.pipelines_file))
        store.append_run(
            settings.pipelines_file,
            {
                "run_id": "run123456789",
                "ok": True,
                "artifacts": [{"name": "secret.txt", "content_type": "text/plain; charset=utf-8"}],
            },
            key=key,
            encrypt=True,
        )
        store.save_run_artifacts(
            settings.pipelines_file,
            "run123456789",
            [{"name": "secret.txt", "content": "artifact secret"}],
            key=key,
            encrypt=True,
        )
        download = await client.get("/api/pipelines/runs/run123456789/artifacts/secret.txt")
        assert download.status == 200
        assert await download.text() == "artifact secret"

        original_read = server.read_artifact_bytes
        monkeypatch.setattr(
            server,
            "read_artifact_bytes",
            lambda *a, **k: (_ for _ in ()).throw(OSError("gone")),
        )
        missing_artifact = await client.get("/api/pipelines/runs/run123456789/artifacts/secret.txt")
        assert missing_artifact.status == 500
        monkeypatch.setattr(server, "read_artifact_bytes", original_read)

        store.append_run(
            settings.pipelines_file,
            {
                "run_id": "run123456789",
                "ok": True,
                "artifacts": [{"name": "secret.txt", "content_type": "text/plain; charset=utf-8"}],
            },
            encrypt=False,
        )
        storage_key_path(settings.pipelines_file).write_text(
            encode_storage_key(generate_storage_key()),
            encoding="utf-8",
        )
        broken = await client.get("/api/pipelines/runs/run123456789/artifacts/secret.txt")
        assert broken.status == 500
        assert (await broken.json())["error"] == "Storage decryption failed"

    _run(_scenario(settings, scenario))


async def _scenario(settings: server.WebSettings, callback: Any) -> Any:
    """Run an async scenario against a live dashboard client."""
    dash = server.Dashboard(settings)
    app = dash.build()
    client = TestClient(TestServer(app), cookie_jar=aiohttp.CookieJar(unsafe=True))
    await client.start_server()
    try:
        return await callback(dash, client)
    finally:
        await client.close()


def test_encrypted_result_ui_controls() -> None:
    """The console ships per-command encrypted result filters and encryption badges."""
    static = Path(server.__file__).parent / "static"
    core_js = (static / "core.js").read_text(encoding="utf-8")
    views_js = (static / "views.js").read_text(encoding="utf-8")
    forms_js = (static / "forms.js").read_text(encoding="utf-8")
    i18n_js = (static / "i18n.js").read_text(encoding="utf-8")
    css = (static / "styles.css").read_text(encoding="utf-8")
    for token in (
        "savedResultCommand",
        "savedResultCommands",
        "encrypted_result_id",
        "data-result-command-filter",
        "/api/results?",
        "results.commandFilter",
    ):
        assert token in (core_js + views_js + forms_js)
    for token in ("results.commandFilter", "results.allCommands", "results.encryptedBadge"):
        assert token in i18n_js
    assert ".saved-results-actions" in css


def test_run_encrypt_override_controls_result_storage(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The run API supports explicit per-request encryption on top of the saved preference."""
    settings = _settings(tmp_path)

    async def fake_run(command: str, values: dict[str, Any], **_kwargs: Any) -> CommandResult:
        return CommandResult(
            command=command,
            ok=True,
            exit_code=0,
            duration_ms=1.0,
            stdout="secret",
            data={"ok": True},
            values=values or {},
        )

    monkeypatch.setattr(server, "run_command", fake_run)

    async def scenario(dash: server.Dashboard, client: TestClient[Any, Any]) -> None:
        assert dash.preferences.encrypt_results is False
        off_response = await client.post("/api/run", json={"command": "dns idn", "values": {"names": ["x"]}})
        assert off_response.status == 200
        assert "encrypted_result_id" not in await off_response.json()

        on_response = await client.post(
            "/api/run",
            json={"command": "dns idn", "values": {"names": ["x"]}, "encrypt": True},
        )
        assert on_response.status == 200
        assert (await on_response.json())["encrypted_result_id"]
        assert storage_path_is_encrypted(tmp_path / "command-results.json") is True

        updated = await client.put("/api/settings", json={"encrypt_results": True})
        assert updated.status == 200
        forced_off = await client.post(
            "/api/run",
            json={"command": "dns idn", "values": {"names": ["x"]}, "encrypt": False},
        )
        assert "encrypted_result_id" not in await forced_off.json()
        automatic = await client.post("/api/run", json={"command": "dns idn", "values": {"names": ["x"]}})
        assert "encrypted_result_id" in await automatic.json()

        invalid = await client.post(
            "/api/run",
            json={"command": "dns idn", "values": {"names": ["x"]}, "encrypt": "yes"},
        )
        assert invalid.status == 400
        assert "boolean" in (await invalid.json())["error"]

    _run(_scenario(settings, scenario))
