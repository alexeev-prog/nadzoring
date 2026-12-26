"""Regression tests for newly fixed bugs and security edge cases."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from nadzoring import config, history
from nadzoring.network_base import address_tools
from nadzoring.pipeline import store, versions
from nadzoring.security import password_strength
from nadzoring.security.at_rest import StorageEncryptionError, generate_storage_key
from nadzoring.utils import validators
from nadzoring.utils.timeout import OperationTimeoutError, TimeoutConfig, timeout_context
from nadzoring.web import alerts, auth, logs, reports, server, thirdparty_editor, tokens
from nadzoring.web.catalog import catalog_index
from nadzoring.web.export import escape_label
from nadzoring.web.runner import CommandResult


def _pipeline_payload(name: str = "test") -> dict[str, Any]:
    """Build a minimal valid pipeline payload."""
    return {"name": name, "steps": [{"command": "dns idn"}]}


def test_validate_domain_rejects_hyphens_on_every_label() -> None:
    """Subdomain labels cannot start or end with a hyphen."""
    assert validators.validate_domain("example.com") is True
    assert validators.validate_domain("sub-domain.example.com") is True
    assert validators.validate_domain("example.-bad.com") is False
    assert validators.validate_domain("example.bad-.com") is False
    assert validators.validate_domain("example.com-") is False
    assert validators.validate_domain("sub..example.com") is False


def test_ip_and_domain_validators_reject_non_strings() -> None:
    """Validators never raise for non-string input and reject non-text values."""
    for bad in (None, 123, b"example.com", ["example.com"]):
        assert validators.validate_domain(bad) is False  # type: ignore[arg-type]
        assert validators.validate_ip(bad) is False  # type: ignore[arg-type]
        assert validators.validate_ipv4(bad) is False  # type: ignore[arg-type]
        assert validators.validate_ipv6(bad) is False  # type: ignore[arg-type]
    assert validators.validate_ip(1) is False  # type: ignore[arg-type]
    assert validators.validate_ip("127.0.0.1") is True
    assert validators.validate_ip("::1") is True
    assert validators.resolve_hostname("") is None
    assert validators.resolve_hostname(None) is None  # type: ignore[arg-type]


def test_resolve_hostname_returns_none_for_invalid_names(monkeypatch: pytest.MonkeyPatch) -> None:
    """DNS resolver failures return ``None`` instead of propagating."""
    def fail(_name: str) -> str:
        raise UnicodeError("bad name")

    monkeypatch.setattr("nadzoring.utils.validators.socket.gethostbyname", fail)
    assert validators.resolve_hostname("example.com") is None


def test_auth_handles_unicode_username_and_totp_digits(tmp_path: Path) -> None:
    """Non-ASCII usernames and TOTP codes fail authentication without raising."""
    config_obj, secret = auth.setup_auth(
        "admin",
        "correct-horse-battery",
        path=tmp_path / "web_auth.json",
        enable_totp=True,
    )
    assert config_obj.verify("admin", "correct-horse-battery", auth.totp_code(secret)) is True
    assert config_obj.verify("админ", "correct-horse-battery", None) is False
    assert config_obj.verify("admin", "correct-horse-battery", "١٢٣٤٥٦") is False
    code = auth.totp_code(secret, timestamp=1_700_000_000)
    assert auth.verify_totp(secret, code, timestamp=1_700_000_000) is True
    assert auth.verify_totp(secret, "١٢٣٤٥٦", timestamp=1_700_000_000) is False
    assert auth.verify_totp(secret, 123456, timestamp=1_700_000_000) is False  # type: ignore[arg-type]


def test_load_auth_rejects_invalid_utf8(tmp_path: Path) -> None:
    """A binary/corrupted auth store raises AuthError instead of UnicodeDecodeError."""
    path = tmp_path / "web_auth.json"
    path.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(auth.AuthError, match="UTF-8"):
        auth.load_auth(path)


def test_metrics_rejects_non_ascii_token_without_error() -> None:
    """A non-ASCII Authorization header to /metrics yields 401, not 400."""
    settings = server.WebSettings(
        static_dir=Path(),
        pipelines_file=Path("pipes.json"),
        history_file=Path("history.jsonl"),
        reports_dir=Path("reports"),
        log_file=Path("events.jsonl"),
        auth_file=Path("auth.json"),
        metrics_enabled=True,
        metrics_token="secret-token",
    )
    dashboard = server.Dashboard(settings)

    class Request:
        def __init__(self) -> None:
            self.headers = {"Authorization": "Bearer ключ"}

    response = asyncio.run(dashboard.metrics_view(Request()))  # type: ignore[arg-type]
    assert response.status == 401


def test_config_rejects_non_finite_numbers(tmp_path: Path) -> None:
    """Infinity and NaN in TOML fall back to safe finite defaults."""
    path = tmp_path / "nadzoring.toml"
    path.write_text(
        "[timeouts]\ntimeout = inf\nconnect = nan\nread = -5\n\n[web]\nsession_hours = inf\n",
        encoding="utf-8",
    )
    loaded = config.load_config(path)
    assert loaded.timeout == config.DEFAULT_LIFETIME_TIMEOUT
    assert loaded.connect_timeout == config.DEFAULT_CONNECT_TIMEOUT
    assert loaded.read_timeout == config.DEFAULT_READ_TIMEOUT
    assert loaded.web_session_hours == pytest.approx(24.0)


def test_timeout_context_restores_previous_handler_and_alarm(monkeypatch: pytest.MonkeyPatch) -> None:
    """Nested timeout contexts restore the previous SIGALRM handler and timer."""
    calls: list[tuple[str, Any]] = []
    previous_handler = object()
    pending = {"remaining": 12}

    class FakeSignal:
        SIGALRM = 14

        @staticmethod
        def getsignal(_signum: int) -> object:
            return previous_handler

        @staticmethod
        def signal(signum: int, handler: Any) -> None:
            calls.append(("signal", handler))

        @staticmethod
        def alarm(seconds: int) -> int:
            calls.append(("alarm", seconds))
            if seconds == 0:
                return pending["remaining"]
            pending["remaining"] = 0
            return 0

    monkeypatch.setattr("nadzoring.utils.timeout.signal", FakeSignal)
    with timeout_context(TimeoutConfig(lifetime=3.0)):
        pass
    assert ("signal", previous_handler) in calls
    assert ("alarm", 3) in calls
    assert calls[-1] == ("alarm", 12)


def test_timeout_context_falls_back_when_signal_setup_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """A ValueError from signal.signal (e.g. worker thread) still runs the block."""
    class FakeSignal:
        SIGALRM = 14

        @staticmethod
        def getsignal(_signum: int) -> object:
            return None

        @staticmethod
        def signal(_signum: int, _handler: Any) -> None:
            raise ValueError("signal only works in main thread")

        @staticmethod
        def alarm(_seconds: int) -> int:
            return 0

    monkeypatch.setattr("nadzoring.utils.timeout.signal", FakeSignal)
    executed: list[str] = []
    with timeout_context(TimeoutConfig(lifetime=2.0)):
        executed.append("ran")
    assert executed == ["ran"]
    with pytest.raises(OperationTimeoutError), timeout_context(TimeoutConfig(lifetime=2.0)):
        raise OperationTimeoutError


def test_store_refuses_to_overwrite_encrypted_pipelines_without_key(tmp_path: Path) -> None:
    """Creating a pipeline cannot wipe an encrypted store when its key is unavailable."""
    index = catalog_index()
    store_path = tmp_path / "pipelines.json"
    key = generate_storage_key()
    created = store.create_pipeline(
        _pipeline_payload(), index=index, path=store_path, key=key, encrypt=True
    )
    original = store_path.read_bytes()
    with pytest.raises(StorageEncryptionError):
        store.create_pipeline(_pipeline_payload("other"), index=index, path=store_path)
    assert store_path.read_bytes() == original
    assert [item["id"] for item in store.load_pipelines(store_path, key=key)] == [created["id"]]
    with pytest.raises(StorageEncryptionError):
        store.load_pipelines(store_path)


def test_versions_numbers_after_highest_record_and_skips_bool_versions(tmp_path: Path) -> None:
    """Version numbering uses the maximum stored version and ignores malformed records."""
    store_path = tmp_path / "pipelines.json"
    pipeline = {"id": "abcdef123456", "name": "demo", "steps": [{"command": "dns idn"}]}
    versions.save_version_store(
        {
            "abcdef123456": [
                {"version": 7, "created_at": "2026-01-01T00:00:00+00:00", "document": {"name": "demo"}},
                {"version": 2, "created_at": "2026-01-02T00:00:00+00:00", "document": {"name": "demo"}},
                {"version": True, "created_at": "2026-01-03T00:00:00+00:00", "document": {"name": "demo"}},
            ],
        },
        store_path,
    )
    loaded = versions.load_version_store(store_path)
    assert [item["version"] for item in loaded["abcdef123456"]] == [7, 2]
    record = versions.record_version(pipeline, store_path)
    assert record["version"] == 8


def test_history_alerts_match_targets_and_kinds() -> None:
    """Latency alerts with a target only evaluate matching records."""
    rule = alerts.create_alert(
        {"name": "slow b", "kind": "latency_threshold", "target": "b", "threshold": 100}, []
    )
    now = datetime(2026, 1, 1, tzinfo=UTC)
    records = [
        {"kind": "http", "target": "a", "latency_ms": 500},
        {"kind": "http", "target": "b", "latency_ms": 50},
    ]
    assert alerts.evaluate_history_alerts([rule], records, now=now) == []
    rule["threshold"] = 40.0
    triggered = alerts.evaluate_history_alerts([rule], records, now=now)
    assert len(triggered) == 1
    assert "b" in triggered[0]["message"]

    kind_rule = alerts.create_alert(
        {"name": "http kind", "kind": "latency_threshold", "target": "http", "threshold": 10}, []
    )
    records = [
        {"kind": "http", "target": "a", "latency_ms": 5},
        {"kind": "tcp", "target": "c", "latency_ms": 500},
    ]
    assert alerts.evaluate_history_alerts([kind_rule], records, now=now) == []
    bool_record_rule = {**rule, "threshold": 10.0, "last_triggered_at": None}
    assert alerts.evaluate_history_alerts(
        [bool_record_rule],
        [{"kind": "http", "target": "b", "latency_ms": True}],
        now=now + timedelta(seconds=1),
    ) == []


def test_report_filenames_and_titles_are_sanitised(tmp_path: Path) -> None:
    """Report metadata rejects header-unsafe filenames and strips control characters in titles."""
    assert reports.report_file({"filename": "abc.html", "format": "html"}, tmp_path).name == "abc.html"
    for bad_name in ('bad"name.html', "bad\r\nname.html", "..html", "a..b.html", ".hidden.html"):
        with pytest.raises(ValueError, match="unsafe"), reports.report_file(
            {"filename": bad_name, "format": "html"}, tmp_path
        ):
            pass

    async def runner(_command: str, values: dict[str, Any], **kwargs: Any) -> CommandResult:
        await asyncio.sleep(0)
        Path(kwargs["save_path"]).write_text("<h1>ok</h1>", encoding="utf-8")
        return CommandResult(_command, ok=True, exit_code=0, duration_ms=1.0, values=values)

    record = asyncio.run(
        reports.generate_report(
            "dns idn",
            {"names": ["example.com"]},
            fmt="html",
            title="bad\x01title\r\nline",
            reports_dir=tmp_path,
            runner=runner,
        )
    )
    assert "\x01" not in record["title"]
    assert "\r" not in record["title"]
    assert "\n" not in record["title"]


def test_invalid_utf8_history_and_event_log_are_tolerated(tmp_path: Path) -> None:
    """Corrupted UTF-8 history and event logs degrade to empty results."""
    history_path = tmp_path / "history.jsonl"
    history_path.write_bytes(b"\xff\xfe invalid")
    assert history.load_history(history_path) == []

    log_path = tmp_path / "events.jsonl"
    log_path.write_bytes(b"\xff\xfe invalid")
    event_log = logs.EventLog(log_path)
    assert event_log.read() == []
    assert event_log.count() == 0


def test_thirdparty_section_replacement_handles_inline_comments() -> None:
    """Replacing a thirdparty section removes headers with trailing comments."""
    existing = (
        'model = "x"\n\n'
        "[thirdparty] # old config\n"
        "default_timeout = 10\n\n"
        "[thirdparty.tools.nmap]\n"
        'binary = "nmap"\n'
    )
    section = "[thirdparty]\ndefault_timeout = 30\n"
    result = thirdparty_editor.replace_thirdparty_section(existing, section)
    assert "[thirdparty] # old config" not in result
    assert "[thirdparty.tools.nmap]" not in result
    assert 'model = "x"' in result
    assert result.count("[thirdparty]") == 1


def test_export_label_strips_carriage_returns() -> None:
    """Prometheus label values cannot break line structure with CR characters."""
    escaped = escape_label("line1\r\nline2")
    assert "\r" not in escaped
    assert escaped == "line1\\nline2"


def test_address_tools_reject_non_string_inputs() -> None:
    """Address helpers raise ValueError for non-string inputs."""
    with pytest.raises(ValueError, match="Invalid CIDR"):
        address_tools.subnet_info(None)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="Invalid IP"):
        address_tools.ip_info(None)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="Invalid MAC"):
        address_tools.analyse_mac(None)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="Invalid CIDR"):
        address_tools.split_cidr(None, 25)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="must be strings"):
        address_tools.cidr_contains(None, "1.1.1.1")  # type: ignore[arg-type]
    assert address_tools.ip_info("127.0.0.1")["is_loopback"] is True


def test_password_strength_rejects_non_string_values() -> None:
    """Password analysis requires text input."""
    with pytest.raises(TypeError):
        password_strength.analyze_secret(None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        password_strength.analyze_secret(123)  # type: ignore[arg-type]


def test_tokens_role_checks_query_and_prefix_boundaries() -> None:
    """Role checks keep admin prefixes strict at path boundaries."""
    assert tokens.role_allows("operator", "GET", "/api/settings") is True
    assert tokens.role_allows("operator", "PUT", "/api/settings") is False
    assert tokens.role_allows("operator", "POST", "/api/backup/import") is False
    assert tokens.role_allows("operator", "POST", "/api/crypto/encrypt") is False
    assert tokens.role_allows("operator", "POST", "/api/run") is True
    assert tokens.role_allows("viewer", "POST", "/api/run") is False
    assert tokens.role_allows("viewer", "HEAD", "/api/commands") is True


def test_token_store_rejects_malformed_expiry_records(tmp_path: Path) -> None:
    """Malformed expiry values fail closed instead of granting lifetime access."""
    path = tmp_path / "api_tokens.json"
    record, plaintext = tokens.create_token({"name": "CI", "role": "viewer"}, [])
    assert tokens.parse_token_record({**record, "expires_at": 5}) is None
    assert tokens.parse_token_record({**record, "expires_at": "bad-date"}) is None
    tokens.save_tokens([{**record, "expires_at": "bad-date"}], path)
    assert tokens.load_tokens(path) == []
    assert tokens.authenticate_token(path, plaintext) is None
