"""Tests for optional Rust acceleration, fallback parity and cached hot paths."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer

from nadzoring import _native
from nadzoring.dns_lookup import utils as dns_utils
from nadzoring.pipeline import conditions, templates
from nadzoring.security import password_strength
from nadzoring.utils import validators
from nadzoring.web import catalog, export, server


class _NativeStub:
    """Minimal native module stub used to exercise dispatch without Rust."""

    def identify_hash(self, value: str) -> str | None:
        return "stub-hash" if value else None

    def password_metrics(self, password: str) -> tuple[int, int, bool, bool, bool, int]:
        return (len(password), 42, False, False, False, 0)

    def render_template_string(self, text: str, context: Any) -> str:
        return f"native:{text}:{len(context)}"

    def validate_domains(self, values: list[str]) -> list[bool]:
        return [True for _ in values]


class _NoCallable:
    """Module with a non-callable attribute to cover dispatch fallback."""

    identify_hash = 42


def test_native_loader_branches(monkeypatch: pytest.MonkeyPatch) -> None:
    """Loader respects the disable env var, ImportError and successful import."""
    import nadzoring._native as native_module

    monkeypatch.setenv("NADZORING_DISABLE_NATIVE", "1")
    assert native_module._load_native() is None
    monkeypatch.setenv("NADZORING_DISABLE_NATIVE", "0")
    monkeypatch.setattr(native_module, "import_module", lambda _name: _NativeStub())
    assert isinstance(native_module._load_native(), _NativeStub)
    monkeypatch.setattr(
        native_module,
        "import_module",
        lambda _name: (_ for _ in ()).throw(ImportError("missing")),
    )
    assert native_module._load_native() is None


def test_dispatch_uses_native_fallback_and_batch() -> None:
    """Dispatch calls callable native functions and falls back for missing/absent modules."""
    previous = _native.native_module()
    try:
        _native._set_native_module(None)
        assert _native.native_available() is False
        assert _native.native_module() is None
        assert _native.dispatch("identify_hash", lambda value: f"fallback:{value}", "x") == "fallback:x"
        assert _native.dispatch_batch("validate_domains", lambda values: [False], ["x"]) == [False]
        _native._set_native_module(_NativeStub())
        assert _native.native_available() is True
        assert _native.dispatch("identify_hash", lambda _value: None, "x") == "stub-hash"
        assert _native.dispatch("missing", lambda value: value, "x") == "x"
        assert _native.dispatch_batch("validate_domains", lambda _values: [], ["a", "b"]) == [True, True]
        _native._set_native_module(_NoCallable())
        assert _native.dispatch("identify_hash", lambda _value: "fallback", "x") == "fallback"
    finally:
        _native._set_native_module(previous)


def test_password_strength_fallback_and_parity() -> None:
    """Password-strength Python fallback covers every branch and matches native."""
    previous = _native.native_module()
    samples = [
        "",
        "password",
        "Ab1!",
        "aaaaaaaaaaaa",
        "qwerty12345",
        "Correct-Horse-Battery-Staple-2026",
        "481629375016",
        "k3j9m2x7p1q4",
        "a" * 64,
        "a" * 128,
        "1" * 32,
        "abcde1234qwertasdfgzxcvb",
    ]
    expected_hashes = {
        "$2b$12$" + "a" * 53: "bcrypt",
        "a" * 32: "md5",
        "a" * 40: "sha1",
        "a" * 64: "sha256",
        "a" * 128: "sha512",
        "not-a-hash": None,
        "$2b$١٢$" + "a" * 53: None,
    }
    try:
        native_results = {sample: password_strength.analyze_secret(sample) for sample in samples}
        hashes = [password_strength.identify_hash(sample) for sample in samples]
        active_fixture_hashes = {value: password_strength.identify_hash(value) for value in expected_hashes}
        _native._set_native_module(None)
        fallback_results = {sample: password_strength.analyze_secret(sample) for sample in samples}
        fallback_hashes = [password_strength.identify_hash(sample) for sample in samples]
        fallback_fixture_hashes = {value: password_strength.identify_hash(value) for value in expected_hashes}
    finally:
        _native._set_native_module(previous)
    assert native_results == fallback_results
    assert hashes == fallback_hashes
    assert active_fixture_hashes == fallback_fixture_hashes == expected_hashes
    assert native_results["password"]["length"] == 8
    assert native_results["password"]["score"] == 5
    assert fallback_results["password"]["score"] == 5
    assert native_results["Correct-Horse-Battery-Staple-2026"]["label"] == "very strong"
    assert password_strength.identify_hash("not-a-hash") is None
    assert password_strength.identify_hash("$2b$12$" + "a" * 53) == "bcrypt"
    assert password_strength._estimate_seconds(10, 0) == 0.0
    assert password_strength._estimate_seconds(26, 1000) == 1e308
    assert password_strength._sequence_penalty("abcde") > 0
    assert password_strength._sequence_penalty("1234") > 0


def test_templates_and_dns_fallback_parity() -> None:
    """Template lookup/render and DNS record extraction work with native and fallback."""
    context = {"a": {"b": [1, {"c": "X"}]}, "empty": None}
    answers = [
        SimpleNamespace(preference=10, exchange="mail.example.com."),
        SimpleNamespace(strings=[b"hello", "world", 1]),
        SimpleNamespace(mname="ns", rname="host", serial=1, refresh=2, retry=3, expire=4, minimum=5),
    ]
    previous = _native.native_module()
    try:
        native_values = (
            templates.lookup(context, "a.b[1].c"),
            templates.lookup(context, "a.missing"),
            templates.render_string("hi {{a.b[0]}} {{empty}} {{missing}}", context),
            templates.resolve_templates({"x": "{{a.b[1].c}}", "y": ["plain", 1]}, context),
            dns_utils.extract_records([answers[0]], "MX"),
            dns_utils.extract_records([answers[1]], "TXT"),
            dns_utils.extract_records([answers[2]], "SOA"),
            dns_utils.extract_records(["ns.example.com."], "NS"),
            templates.lookup(["x"], "²"),
        )
        _native._set_native_module(None)
        fallback_values = (
            templates.lookup(context, "a.b[1].c"),
            templates.lookup(context, "a.missing"),
            templates.render_string("hi {{a.b[0]}} {{empty}} {{missing}}", context),
            templates.resolve_templates({"x": "{{a.b[1].c}}", "y": ["plain", 1]}, context),
            dns_utils.extract_records([answers[0]], "MX"),
            dns_utils.extract_records([answers[1]], "TXT"),
            dns_utils.extract_records([answers[2]], "SOA"),
            dns_utils.extract_records(["ns.example.com."], "NS"),
            templates.lookup(["x"], "²"),
        )
    finally:
        _native._set_native_module(previous)
    assert native_values == fallback_values
    assert fallback_values[0] == "X"
    assert fallback_values[1] is None
    assert fallback_values[2] == "hi 1  "
    assert fallback_values[-1] is None


def test_validator_fallback_branch_and_batch_parity() -> None:
    """Validator fallback covers long domains, invalid values and batch helpers."""
    previous = _native.native_module()
    domains = ["example.com", "a" * 256, "-bad.com", "example.com."]
    ips = ["8.8.8.8", "::1", "not-an-ip", ""]
    try:
        native_domains = validators.validate_domains(domains)
        native_ips = validators.validate_ips(ips)
        native_mixed_domains = validators.validate_domains(["example.com", 1])
        native_mixed_ips = validators.validate_ips(["8.8.8.8", None])
        _native._set_native_module(None)
        fallback_domains = [validators.validate_domain(item) for item in domains]
        fallback_ips = [validators.validate_ip(item) for item in ips]
        fallback_mixed_domains = validators.validate_domains(["example.com", 1])
        fallback_mixed_ips = validators.validate_ips(["8.8.8.8", None])
        assert validators.validate_ipv4("8.8.8.8") is True
        assert validators.validate_ipv4("not-an-ip") is False
        assert validators.validate_ipv6("::1") is True
        assert validators.validate_ipv6("not-an-ip") is False
        assert validators.validate_ip("fe80::1%eth0") is True
        assert validators.validate_ipv6("fe80::1%eth0") is True
        assert validators.validate_ips(["fe80::1%eth0", "not-an-ip"]) == [True, False]
        assert validators.validate_domains(domains) == native_domains
        assert validators.validate_ips(ips) == native_ips
        assert validators.validate_domain("a." * 3 + "b" * 256) is False
    finally:
        _native._set_native_module(previous)
    assert fallback_domains == [True, False, False, True]
    assert fallback_ips == [True, True, False, False]
    assert native_mixed_domains == fallback_mixed_domains == [True, False]
    assert native_mixed_ips == fallback_mixed_ips == [True, False]


def test_export_fallback_branch_and_wide_headers() -> None:
    """Export sanitisation/escaping fallback and 20-column header cap are covered."""
    previous = _native.native_module()
    try:
        _native._set_native_module(None)
        assert export._sanitize_name("!!!") == "value"
        assert export._sanitize_name("123 command") == "_123_command"
        assert export.escape_label('a"b\\c\nd') == 'a\\"b\\\\c\\nd'
    finally:
        _native._set_native_module(previous)
    wide = [{str(index): index for index in range(25)}]
    headers = export._collect_table_headers(wide)
    assert len(headers) == 20


def test_catalog_cache_reset_and_default_groups() -> None:
    """Default catalog, index and groups are cached and return defensive copies."""
    catalog._reset_catalog_cache()
    first = catalog.build_catalog()
    second = catalog.build_catalog()
    assert first == second and first is not second
    index = catalog.catalog_index()
    index_copy = catalog.catalog_index()
    assert index == index_copy and index is not index_copy
    groups = catalog.catalog_groups()
    groups_copy = catalog.catalog_groups()
    assert groups == groups_copy and groups is not groups_copy
    assert all(isinstance(group["commands"], list) for group in groups)
    assert catalog.catalog_groups([]) == []
    catalog._reset_catalog_cache()


def test_conditions_tokenization_cache() -> None:
    """Repeated condition checks reuse the cached token tuple."""
    conditions._tokenize_cached.cache_clear()
    assert conditions._tokenize("1 == 1") == [("literal", 1), ("op", "=="), ("literal", 1)]
    assert conditions.evaluate_condition("1 == 1", {}) is True
    assert conditions._tokenize_cached.cache_info().hits >= 1
    assert conditions.validate_condition("true") is None


def test_dashboard_commands_response_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The dashboard serves the command catalog from a cached JSON body."""
    static = tmp_path / "static"
    static.mkdir()
    (static / "index.html").write_text("<h1>dash</h1>", encoding="utf-8")
    (static / "styles.css").write_text("body{}", encoding="utf-8")
    settings = server.WebSettings(
        static_dir=static,
        pipelines_file=tmp_path / "pipelines.json",
        history_file=tmp_path / "history.jsonl",
        reports_dir=tmp_path / "reports",
        log_file=tmp_path / "events.jsonl",
        auth_file=tmp_path / "auth.json",
        run_timeout=5.0,
        config_file=tmp_path / "nadzoring.toml",
    )
    dashboard = server.Dashboard(settings)
    monitorable_calls = {"count": 0}
    original_monitorable = dashboard._monitorable_commands

    def counted_monitorable() -> list[str]:
        monitorable_calls["count"] += 1
        return original_monitorable()

    monkeypatch.setattr(dashboard, "_monitorable_commands", counted_monitorable)

    async def scenario() -> None:
        client = TestClient(TestServer(dashboard.build()), cookie_jar=aiohttp.CookieJar(unsafe=True))
        await client.start_server()
        try:
            first = await client.get("/api/commands")
            assert monitorable_calls["count"] == 1
            cached_body = dashboard._commands_body
            second = await client.get("/api/commands")
            assert monitorable_calls["count"] == 1
            assert dashboard._commands_body is cached_body
            assert first.status == second.status == 200
            assert first.headers["Content-Type"].startswith("application/json")
            assert await first.json() == await second.json()
            assert dashboard._commands_body is not None
        finally:
            await client.close()

    asyncio.run(scenario())
