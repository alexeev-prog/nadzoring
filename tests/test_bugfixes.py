"""Regression tests for bug and security fixes across core modules."""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from nadzoring.network_base import port_scanner
from nadzoring.network_base.port_scanner import ScanConfig
from nadzoring.pipeline import engine, schema, store, versions
from nadzoring.security import crypto, password_strength
from nadzoring.security.at_rest import StorageEncryptionError, generate_storage_key
from nadzoring.utils import validators
from nadzoring.utils.timeout import TimeoutConfig
from nadzoring.web import backup, results, server, tokens
from nadzoring.web.catalog import catalog_index
from nadzoring.web.notifications import NotificationConfig
from nadzoring.web.preferences import DashboardPreferences


def _pipeline_payload(name: str = "test") -> dict[str, Any]:
    """Build a minimal valid pipeline payload."""
    return {"name": name, "steps": [{"command": "dns idn"}]}


def test_artifact_truncation_respects_utf8_byte_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    """Multibyte artifact content is truncated on UTF-8 byte boundaries."""
    monkeypatch.setattr(engine, "MAX_ARTIFACT_BYTES", 10)
    content = "я" * 10
    text, content_type, size, truncated = engine._serialize_artifact(content)
    assert truncated is True
    assert content_type == "text/plain; charset=utf-8"
    assert text.endswith("\n... truncated ...")
    prefix = text[: -len("\n... truncated ...")]
    assert len(prefix.encode("utf-8")) <= 10
    assert prefix
    assert size == len(text.encode("utf-8"))
    short, _type, short_size, was_truncated = engine._serialize_artifact("ok")
    assert (short, was_truncated, short_size) == ("ok", False, 2)


def test_schema_stop_on_error_and_step_values_validation() -> None:
    """Pipeline schema rejects non-boolean flags and non-JSON step values."""
    index = catalog_index()
    with pytest.raises(TypeError, match="stop_on_error"):
        schema.normalise_pipeline(_pipeline_payload() | {"stop_on_error": "false"}, index)

    for bad_value, expected in (({1, 2}, TypeError), (float("nan"), ValueError)):
        payload = {
            "name": "bad-values",
            "steps": [{"command": "dns idn", "values": {"names": [bad_value]}}],
        }
        with pytest.raises(expected):
            schema.normalise_pipeline(payload, index)


def test_store_and_versions_refuse_writing_with_wrong_key(tmp_path: Path) -> None:
    """Mutating encrypted stores with a wrong key raises instead of wiping data."""
    index = catalog_index()
    store_path = tmp_path / "pipelines.json"
    created = store.create_pipeline(_pipeline_payload(), index=index, path=store_path, encrypt=True)
    original = store_path.read_bytes()
    wrong_key = generate_storage_key()
    with pytest.raises(StorageEncryptionError):
        store.create_pipeline(_pipeline_payload("other"), index=index, path=store_path, key=wrong_key)
    assert store_path.read_bytes() == original
    assert [item["id"] for item in store.load_pipelines(store_path)] == [created["id"]]

    store.append_run(store_path, {"run_id": "run1", "ok": True}, encrypt=True)
    runs_file = tmp_path / "pipeline-runs.json"
    original_runs = runs_file.read_bytes()
    with pytest.raises(StorageEncryptionError):
        store.append_run(store_path, {"run_id": "run2", "ok": True}, key=wrong_key)
    assert runs_file.read_bytes() == original_runs

    versions.record_version(created, store_path, encrypt=True)
    versions_file = tmp_path / "pipeline-versions.json"
    original_versions = versions_file.read_bytes()
    with pytest.raises(StorageEncryptionError):
        versions.record_version(created, store_path, key=wrong_key)
    assert versions_file.read_bytes() == original_versions


def test_save_result_refuses_encrypted_overwrite_with_wrong_key(tmp_path: Path) -> None:
    """Saving a command result with a wrong key does not clobber stored results."""
    log_file = tmp_path / "events.jsonl"
    payload = {"command": "dns idn", "ok": True, "exit_code": 0, "duration_ms": 1.0}
    results.save_result(payload, log_file)
    results_file = tmp_path / "command-results.json"
    original = results_file.read_bytes()
    with pytest.raises(StorageEncryptionError):
        results.save_result(payload, log_file, key=generate_storage_key())
    assert results_file.read_bytes() == original


def test_authenticate_token_accepts_naive_datetime_and_backup_role(tmp_path: Path) -> None:
    """Token auth handles naive clocks for expiry checks and denies backup export."""
    path = tmp_path / "api_tokens.json"
    record, plaintext = tokens.create_token({"name": "CI", "role": "viewer", "expires_days": 1}, [])
    tokens.save_tokens([record], path)
    naive_now = datetime.now(UTC).replace(tzinfo=None)
    matched = tokens.authenticate_token(path, plaintext, now=naive_now)
    assert matched is not None
    assert matched["id"] == record["id"]
    assert tokens.authenticate_token(path, plaintext, now=naive_now + timedelta(days=2)) is None
    assert tokens.authenticate_token(path, "nz_wrong") is None

    assert tokens.role_allows("admin", "GET", "/api/backup/export") is True
    assert tokens.role_allows("viewer", "GET", "/api/backup/export") is False
    assert tokens.role_allows("operator", "GET", "/api/backup/export") is False
    assert tokens.role_allows("viewer", "GET", "/api/settings") is True
    assert tokens.role_allows("unknown", "GET", "/api/commands") is False


def test_backup_validation_limits_and_symlink_skipping(tmp_path: Path) -> None:
    """Backup validation bounds tokens, runs and artifact sizes and skips symlinks."""
    valid_token = {
        "id": "a" * 12,
        "name": "token",
        "role": "viewer",
        "prefix": "nz_abc",
        "token_hash": "0" * 64,
        "enabled": True,
    }
    with pytest.raises(ValueError, match="API tokens"):
        backup._normalise_tokens([valid_token] * (backup._MAX_BACKUP_TOKENS + 1))
    with pytest.raises(ValueError, match="pipeline runs"):
        backup._normalise_runs([{"run_id": "r"}] * (backup._MAX_BACKUP_RUNS + 1))
    oversized = "A" * ((backup._MAX_BACKUP_ARTIFACT_BYTES * 4) // 3 + 128)
    with pytest.raises(ValueError, match="too large"):
        backup._normalise_artifacts({"run1/file.txt": oversized})

    pipelines_file = tmp_path / "pipelines.json"
    artifacts_root = store.artifacts_dir(pipelines_file)
    run_dir = artifacts_root / "run1"
    run_dir.mkdir(parents=True)
    (run_dir / "real.txt").write_text("real", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    (run_dir / "link.txt").symlink_to(outside)

    settings = SimpleNamespace(pipelines_file=pipelines_file, log_file=tmp_path / "events.jsonl")
    bundle = backup.collect_backup(
        settings,
        preferences=DashboardPreferences(),
        widgets=[],
        alerts=[],
        notifications=NotificationConfig(),
        thirdparty={"tools": []},
    )
    assert set(bundle["artifacts"]) == {"run1/real.txt"}


def test_server_rejects_non_finite_query_and_json_node_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    """Nan/inf query values and wide JSON objects are rejected."""
    with pytest.raises(ValueError):
        server._parse_hours("nan", 24.0)
    with pytest.raises(ValueError):
        server._parse_hours("inf", 24.0)
    assert server._parse_hours("all", 24.0) is None
    with pytest.raises(ValueError):
        server._requested_timeout({"timeout": float("nan")}, 5.0)
    with pytest.raises(ValueError):
        server._requested_timeout({"timeout": float("inf")}, 5.0)
    assert server._requested_timeout({"timeout": 3}, 5.0) == 3.0

    monkeypatch.setattr(server, "_MAX_JSON_NODES", 2)
    with pytest.raises(ValueError, match="too large"):
        server._validate_json_limits({"a": 1, "b": 2})


def test_validate_port_rejects_non_integers_and_bool() -> None:
    """Port validation only accepts genuine integers in range."""
    assert validators.validate_port(80) is True
    assert validators.validate_port(True) is False
    assert validators.validate_port(False) is False
    assert validators.validate_port("80") is False  # type: ignore[arg-type]
    assert validators.validate_port(80.0) is False  # type: ignore[arg-type]


def test_port_scanner_windows_refused_and_worker_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    """Windows connection-refused errors map to closed ports; bad worker counts fail."""
    class FakeSocket:
        def settimeout(self, _timeout: float) -> None:
            pass

        def connect_ex(self, _address: tuple[str, int]) -> int:
            return 10061

        def close(self) -> None:
            pass

    monkeypatch.setattr(port_scanner.socket, "socket", lambda *_a, **_k: FakeSocket())
    port, result = port_scanner._scan_tcp_port("127.0.0.1", 80, TimeoutConfig(), grab_banner=False)
    assert port == 80
    assert result.state == "closed"

    with pytest.raises(ValueError, match="max_workers"):
        port_scanner._scan_target_ports(
            "127.0.0.1",
            [80],
            ScanConfig(targets=["127.0.0.1"], max_workers=0),
            "127.0.0.1",
        )


def test_audit_tls_handles_invalid_certificate(monkeypatch: pytest.MonkeyPatch) -> None:
    """A malformed peer certificate is returned as an audit error, not an exception."""
    class FakeTLS:
        def __enter__(self) -> FakeTLS:
            return self

        def __exit__(self, *_args: object) -> bool:
            return False

        def version(self) -> str:
            return "TLSv1.3"

        def cipher(self) -> tuple[str, str, int]:
            return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

        def getpeercert(self, *, binary_form: bool = False) -> bytes:
            assert binary_form is True
            return b"broken-cert"

    class FakeRaw:
        def __enter__(self) -> FakeRaw:
            return self

        def __exit__(self, *_args: object) -> bool:
            return False

        def settimeout(self, _timeout: float) -> None:
            pass

    class FakeContext:
        def wrap_socket(self, _raw: object, *, server_hostname: str) -> FakeTLS:
            assert server_hostname == "example.com"
            return FakeTLS()

    monkeypatch.setattr(crypto.socket, "create_connection", lambda *_a, **_k: FakeRaw())
    monkeypatch.setattr(crypto, "build_ssl_context", lambda _policy: FakeContext())
    monkeypatch.setattr(
        crypto,
        "assess_certificate",
        lambda *_a, **_k: (_ for _ in ()).throw(ValueError("invalid DER")),
    )
    result = crypto.audit_tls(
        "example.com",
        443,
        policy=crypto.CryptoPolicy(require_forward_secrecy=False),
    )
    assert result["ok"] is False
    assert "invalid certificate" in result["certificate"]["error"]


def test_password_strength_long_input_is_bounded() -> None:
    """Very long passwords do not build enormous integer powers."""
    report = password_strength.analyze_secret("a1" * 5000)
    assert math.isfinite(report["estimated_seconds"])
    assert report["estimated_seconds"] > 0
    assert report["length"] == 10000
    assert password_strength.analyze_secret("")["input_type"] == "empty"
    assert password_strength.analyze_secret("a" * 64)["hash_type"] == "sha256"
