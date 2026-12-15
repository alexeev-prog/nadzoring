"""Tests for web authentication, TOTP, event logs and atomic storage."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from nadzoring.web import auth, logs, storage

_RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def test_password_hashing_and_verification():
    """Scrypt hashes round-trip and reject weak inputs and malformed hashes."""
    encoded = auth.hash_password("correct horse", salt=b"0123456789abcdef")
    assert encoded.startswith("scrypt$16384$8$1$")
    assert auth.verify_password("correct horse", encoded) is True
    assert auth.verify_password("wrong horse", encoded) is False
    with pytest.raises(ValueError, match="between"):
        auth.hash_password("short")
    with pytest.raises(ValueError, match="between"):
        auth.hash_password("x" * 1025)
    with pytest.raises(ValueError, match="between"):
        auth.hash_password(123)  # type: ignore[arg-type]

    assert auth.verify_password(123, encoded) is False  # type: ignore[arg-type]
    assert auth.verify_password("x" * 1025, encoded) is False
    salt = base64.b64encode(b"0123456789abcdef").decode()
    digest = base64.b64encode(b"x" * 32).decode()
    malformed = [
        "not-a-hash",
        f"other$16384$8$1${salt}${digest}",
        f"scrypt$nope$8$1${salt}${digest}",
        f"scrypt$1$8$1${salt}${digest}",
        f"scrypt$16384$99$1${salt}${digest}",
        f"scrypt$16384$8$9${salt}${digest}",
        f"scrypt$16384$8$1${base64.b64encode(b'short').decode()}${digest}",
        f"scrypt$16384$8$1${salt}${base64.b64encode(b'short').decode()}",
        "scrypt$16384$8$1$!!!$!!!",
    ]
    for item in malformed:
        assert auth.verify_password("password", item) is False
        with pytest.raises(ValueError):
            auth._parse_password_hash(item)


def test_totp_generation_and_verification(monkeypatch):
    """TOTP follows RFC 6238, validates inputs and supports a time window."""
    assert len(auth.generate_totp_secret()) == 32
    with pytest.raises(ValueError, match="at least 16"):
        auth.generate_totp_secret(8)
    assert auth._decode_secret("gezd gnbv-gy3t qojq gezd gnbv gy3t qojq") == base64.b32decode(_RFC_SECRET)
    with pytest.raises(ValueError, match="empty"):
        auth._decode_secret("   ")
    with pytest.raises(ValueError, match="Invalid"):
        auth._decode_secret("not base32!")

    assert auth.totp_code(_RFC_SECRET, timestamp=59, digits=8) == "94287082"
    assert auth.totp_code(_RFC_SECRET, timestamp=59) == "287082"
    with pytest.raises(ValueError, match="digits"):
        auth.totp_code(_RFC_SECRET, timestamp=59, digits=0)
    with pytest.raises(ValueError, match="period"):
        auth.totp_code(_RFC_SECRET, timestamp=59, period=0)
    with pytest.raises(ValueError, match="negative"):
        auth.totp_code(_RFC_SECRET, timestamp=-1)
    with pytest.raises(ValueError, match="Invalid"):
        auth.totp_code("!!!", timestamp=1)

    code = auth.totp_code(_RFC_SECRET, timestamp=120)
    assert auth.verify_totp(_RFC_SECRET, code, timestamp=120) is True
    assert auth.verify_totp(_RFC_SECRET, code, timestamp=150) is True
    assert auth.verify_totp(_RFC_SECRET, code, timestamp=210) is False
    assert auth.verify_totp(_RFC_SECRET, code, timestamp=120, window=0) is True
    assert auth.verify_totp(_RFC_SECRET, code, timestamp=120, window=-1) is False
    assert auth.verify_totp(_RFC_SECRET, "abcdef", timestamp=120) is False
    assert auth.verify_totp(_RFC_SECRET, "123", timestamp=120) is False
    assert auth.verify_totp("!!!", "123456", timestamp=120) is False
    assert auth.verify_totp(_RFC_SECRET, 123456, timestamp=120) is False  # type: ignore[arg-type]
    monkeypatch.setattr(auth.time, "time", lambda: 120.0)
    assert auth.verify_totp(_RFC_SECRET, code) is True


def test_totp_uri():
    """Provisioning URIs encode labels and normalise secrets."""
    uri = auth.totp_uri("gezd gnbv gy3t qojq gezd gnbv gy3t qojq", "admin@example.com")
    assert uri.startswith("otpauth://totp/Nadzoring%3Aadmin%40example.com?")
    assert "secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" in uri
    assert "issuer=Nadzoring&algorithm=SHA1&digits=6&period=30" in uri
    with pytest.raises(ValueError):
        auth.totp_uri("bad!", "admin")


def test_auth_config_store_and_permissions(tmp_path):
    """Credential setup persists a private file and verifies both factors."""
    path = tmp_path / "nested" / "auth.json"
    assert auth.default_auth_path().name == "web_auth.json"
    with pytest.raises(ValueError, match="Username"):
        auth.setup_auth("bad name", "password123", path=path)
    with pytest.raises(ValueError, match="between"):
        auth.setup_auth("admin", "short", path=path)

    config, secret = auth.setup_auth("admin", "password123", path=path)
    assert secret is not None
    assert config.totp_enabled is True
    assert config.to_dict()["version"] == 1
    assert path.stat().st_mode & 0o777 == 0o600
    code = auth.totp_code(secret)
    assert config.verify("admin", "password123", code) is True
    assert config.verify("other", "password123", code) is False
    assert config.verify("admin", "wrongpass", code) is False
    assert config.verify("admin", "password123", "000000") is False
    assert config.verify("admin", "password123", None) is False
    loaded = auth.load_auth(path)
    assert loaded == config

    password_only, no_secret = auth.setup_auth("admin", "password123", path=tmp_path / "p.json", enable_totp=False)
    assert no_secret is None
    assert password_only.totp_enabled is False
    assert password_only.verify("admin", "password123") is True


def test_load_auth_failures(tmp_path, monkeypatch):
    """Missing stores return None; corrupt and invalid stores raise AuthError."""
    assert auth.load_auth(tmp_path / "missing.json") is None
    (tmp_path / "dir").mkdir()
    with pytest.raises(auth.AuthError, match="Cannot read"):
        auth.load_auth(tmp_path / "dir")
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{", encoding="utf-8")
    with pytest.raises(auth.AuthError, match="not valid JSON"):
        auth.load_auth(bad_json)

    valid_hash = auth.hash_password("password123")
    valid_secret = auth.generate_totp_secret()
    invalid_payloads = [
        [],
        {"username": "bad name", "password_hash": valid_hash},
        {"username": "admin", "password_hash": 5},
        {"username": "admin", "password_hash": "bad"},
        {"username": "admin", "password_hash": valid_hash, "totp_secret": 5},
        {"username": "admin", "password_hash": valid_hash, "totp_secret": "!!!"},
        {"username": "admin", "password_hash": valid_hash, "totp_secret": valid_secret, "updated_at": 5},
    ]
    for index, payload in enumerate(invalid_payloads):
        target = tmp_path / f"invalid-{index}.json"
        target.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(auth.AuthError):
            auth.load_auth(target)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    default_target = auth.default_auth_path()
    config = auth.AuthConfig(username="admin", password_hash=valid_hash)
    assert auth.save_auth(config) == default_target
    assert auth.load_auth() == config


def test_event_log_append_filter_and_redaction(tmp_path):
    """Events persist as JSONL, redact secrets and support filters."""
    path = tmp_path / "state" / "events.jsonl"
    assert logs.default_log_path().name == "web-events.jsonl"
    event_log = logs.EventLog(path)
    first = event_log.append("run", "first", level="INFO", command="dns idn", password="hunter2", nested={"token": "x"})
    assert first["level"] == "info"
    assert first["data"]["password"] == "[redacted]"
    assert first["data"]["nested"]["token"] == "[redacted]"
    event_log.append("login", "second", level="warning", user="admin", items=[{"secret": "y"}])
    event_log.append("run", "third", level="error")
    raw = path.read_text(encoding="utf-8")
    assert "hunter2" not in raw
    assert "secret" in raw
    assert logs.redact((1, {"cookie": "abc"})) == [1, {"cookie": "[redacted]"}]
    assert logs.redact("plain") == "plain"

    events = event_log.read()
    assert [item["event"] for item in events] == ["run", "login", "run"]
    assert [item["message"] for item in events if item["event"] == "login"] == ["second"]
    assert [item["message"] for item in event_log.read(level="error")] == ["third"]
    assert [item["message"] for item in event_log.read(event="login")] == ["second"]
    assert event_log.read(limit=1)[0]["message"] == "third"
    assert event_log.read(limit=0) == []
    assert len(event_log.read(limit=5000)) == 3
    assert event_log.count() == 3
    assert event_log.count(event="run") == 2


def test_event_log_rotation_corruption_and_errors(tmp_path, monkeypatch):
    """Rotation bounds file size; malformed lines and I/O errors are tolerated."""
    path = tmp_path / "events.jsonl"
    event_log = logs.EventLog(path, max_bytes=120)
    event_log.append("run", "x" * 100)
    event_log.append("run", "y" * 100)
    assert Path(f"{path}.1").exists()
    assert len(event_log.read()) == 1

    corrupt = tmp_path / "corrupt.jsonl"
    corrupt.write_text('{"event": "ok"}\n\nnot json\n[]\n{"event": "last"}\n', encoding="utf-8")
    assert [item["event"] for item in logs.EventLog(corrupt).read()] == ["last", "ok"]
    directory_log = logs.EventLog(tmp_path)
    record = directory_log.append("run", "cannot write")
    assert record["event"] == "run"
    assert directory_log._iter_records() == []
    offline = logs.EventLog(tmp_path / "missing-dir" / "events.jsonl", max_bytes=0)
    offline.append("run", "first")
    offline.append("run", "second")
    assert len(offline.read()) == 2


def test_atomic_storage_success_and_cleanup(tmp_path, monkeypatch):
    """Atomic writes support permissions, JSON and temp cleanup on failure."""
    text_path = tmp_path / "nested" / "file.txt"
    assert storage.atomic_write_text(text_path, "hello") == text_path
    assert text_path.read_text(encoding="utf-8") == "hello"
    assert storage.atomic_write_text(text_path, "secret", mode=0o600) == text_path
    assert text_path.stat().st_mode & 0o777 == 0o600
    json_path = tmp_path / "data.json"
    storage.atomic_write_json(json_path, {"a": 1})
    assert json.loads(json_path.read_text(encoding="utf-8")) == {"a": 1}

    target = tmp_path / "failed.txt"

    def boom(_self, _target):
        raise OSError("replace failed")

    monkeypatch.setattr(Path, "replace", boom)
    with pytest.raises(OSError, match="replace failed"):
        storage.atomic_write_text(target, "data")
    assert not list(tmp_path.glob(".failed.txt.*"))
