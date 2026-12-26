"""Security, authentication, reports and logs API tests for the dashboard."""

from __future__ import annotations

import asyncio
from collections import deque
from pathlib import Path
import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer

from nadzoring import config as config_module
from nadzoring.web import auth, reports, server
from nadzoring.web.runner import CommandResult


def _run(coro):
    """Run one coroutine in a fresh event loop."""
    return asyncio.run(coro)


def _settings(
    tmp_path: Path,
    auth_file: Path | None = None,
    *,
    cookie_secure: bool = False,
    disable_auth: bool = False,
) -> server.WebSettings:
    """Create isolated dashboard settings."""
    static = tmp_path / "static"
    static.mkdir(exist_ok=True)
    (static / "index.html").write_text("<h1>dash</h1>", encoding="utf-8")
    (static / "styles.css").write_text("body{}", encoding="utf-8")
    return server.WebSettings(
        static_dir=static,
        pipelines_file=tmp_path / "pipelines.json",
        history_file=tmp_path / "history.jsonl",
        reports_dir=tmp_path / "reports",
        log_file=tmp_path / "events.jsonl",
        auth_file=auth_file or (tmp_path / "auth.json"),
        run_timeout=5.0,
        cookie_secure=cookie_secure,
        disable_auth=disable_auth,
    )


async def _scenario(settings: server.WebSettings, callback, *, dashboard: server.Dashboard | None = None):
    """Run a coroutine scenario against a live test client."""
    dash = dashboard or server.Dashboard(settings)
    app = dash.build()
    client = TestClient(TestServer(app), cookie_jar=aiohttp.CookieJar(unsafe=True))
    await client.start_server()
    try:
        return await callback(dash, client)
    finally:
        await client.close()


def test_security_headers_and_local_mode(tmp_path):
    """Security headers apply everywhere; local mode needs no auth."""
    settings = _settings(tmp_path)

    async def scenario(dash, client):
        root = await client.get("/")
        assert root.status == 200
        assert "default-src 'self'" in root.headers["Content-Security-Policy"]
        assert root.headers["X-Content-Type-Options"] == "nosniff"
        assert root.headers["X-Frame-Options"] == "DENY"
        assert root.headers["Referrer-Policy"] == "no-referrer"
        assert "payment=()" in root.headers["Permissions-Policy"]
        assert root.headers["Cross-Origin-Opener-Policy"] == "same-origin"
        assert root.headers["Cross-Origin-Resource-Policy"] == "same-origin"
        assert root.headers["X-Robots-Tag"] == "noindex, nofollow"
        assert root.headers["X-Permitted-Cross-Domain-Policies"] == "none"
        assert root.headers["Server"] == "Nadzoring"
        assert "Python" not in root.headers["Server"]
        assert root.headers["X-XSS-Protection"] == "0"
        assert "font-src 'self'" in root.headers["Content-Security-Policy"]
        assert root.headers["Cache-Control"] == "no-store"
        assert "Strict-Transport-Security" not in root.headers

        static = await client.get("/static/styles.css")
        assert static.status == 200
        assert "Cache-Control" not in static.headers
        status = await (await client.get("/api/auth/status")).json()
        assert status == {
            "auth_required": False,
            "authenticated": True,
            "totp_enabled": False,
            "username": None,
            "csrf_token": None,
        }
        assert (await client.post("/api/auth/login", json={"username": "a", "password": "b"})).status == 400
        assert (await client.post("/api/auth/logout", json={})).status == 200
        assert dash.events.count(event="logout") == 1
        auth.setup_auth("admin", "password123", path=settings.auth_file, enable_totp=False)
        assert (await (await client.get("/api/auth/status")).json())["auth_required"] is False

    _run(_scenario(settings, scenario))


def test_debug_mode_disables_auth_with_existing_store(tmp_path):
    """disable_auth bypasses a configured user and reports local mode."""
    auth_file = tmp_path / "auth.json"
    auth.setup_auth("admin", "password123", path=auth_file, enable_totp=False)
    settings = _settings(tmp_path, auth_file, disable_auth=True)

    async def scenario(dash, client):
        assert dash.auth_required is False
        status = await (await client.get("/api/auth/status")).json()
        assert status == {
            "auth_required": False,
            "authenticated": True,
            "totp_enabled": False,
            "username": None,
            "csrf_token": None,
        }
        assert (await client.get("/api/commands")).status == 200
        login = await client.post("/api/auth/login", json={"username": "admin", "password": "password123"})
        assert login.status == 400

    _run(_scenario(settings, scenario))


def test_login_screen_requires_a_configured_user(tmp_path):
    """The SPA shows the login form only on explicit auth requirement and has a boot error screen."""
    static = Path(server.__file__).parent / "static"
    html = (static / "index.html").read_text(encoding="utf-8")
    app_js = (static / "app.js").read_text(encoding="utf-8")
    core_js = (static / "core.js").read_text(encoding="utf-8")
    assert 'id="boot-error"' in html
    assert "function showBootError" in app_js
    assert "showBootError(`Cannot initialize the dashboard: ${error.message}`)" in app_js
    assert "showLogin({ totp_enabled: false })" not in app_js
    assert "response.status === 401 && state.auth.required" in core_js


def test_secure_cookie_and_hsts_flags(tmp_path):
    """HTTPS deployments can mark cookies Secure and send HSTS."""
    path = tmp_path / "auth.json"
    config, _secret = auth.setup_auth("admin", "password123", path=path, enable_totp=False)
    settings = _settings(tmp_path, path, cookie_secure=True)

    async def scenario(dash, client):
        health = await client.get("/api/health")
        assert "Strict-Transport-Security" in health.headers
        response = await client.post("/api/auth/login", json={"username": config.username, "password": "password123"})
        assert response.status == 200
        cookie = response.headers["Set-Cookie"]
        assert "HttpOnly" in cookie
        assert "SameSite=Strict" in cookie
        assert "Secure" in cookie
        assert dash.settings.cookie_secure is True

    _run(_scenario(settings, scenario))


def test_auth_store_errors_return_503(tmp_path):
    """Corrupt credential files fail closed across auth and protected routes."""
    auth_file = tmp_path / "auth.json"
    auth_file.write_text("{", encoding="utf-8")
    settings = _settings(tmp_path, auth_file)

    async def scenario(dash, client):
        assert (await client.get("/api/auth/status")).status == 503
        assert (await client.post("/api/auth/login", json={"username": "a", "password": "b"})).status == 503
        assert (await client.get("/api/commands")).status == 503
        assert (await client.get("/")).status == 200
        auth_file.unlink()
        assert (await client.get("/api/commands")).status == 503
        assert (await client.get("/api/auth/status")).status == 503

    _run(_scenario(settings, scenario))


def test_login_session_csrf_run_logs_and_logout(tmp_path, monkeypatch):
    """Full authenticated flow: TOTP login, CSRF, command run, logs and logout."""
    auth_file = tmp_path / "auth.json"
    stored, secret = auth.setup_auth("admin", "password123", path=auth_file, enable_totp=True)
    assert secret is not None
    settings = _settings(tmp_path, auth_file)

    async def fake_run(command, values, **_kwargs):
        return CommandResult(command, True, 0, 4.0, data=[{"ok": True}], values=values or {})

    monkeypatch.setattr(server, "run_command", fake_run)

    async def scenario(dash, client):
        status = await (await client.get("/api/auth/status")).json()
        assert status["auth_required"] is True
        assert status["authenticated"] is False
        assert status["totp_enabled"] is True
        assert status["username"] is None
        assert status["csrf_token"] is None
        assert (await client.get("/api/commands")).status == 401

        assert (await client.post("/api/auth/login", data="{", headers={"Content-Type": "application/json"})).status == 400
        assert (await client.post("/api/auth/login", json={"username": 1, "password": "x"})).status == 400
        assert (await client.post("/api/auth/login", json={"username": "admin", "password": "x", "totp": 1})).status == 400
        code = auth.totp_code(secret)
        wrong_code = f"{(int(code) + 1) % 1000000:06d}"
        bad_password = await client.post("/api/auth/login", json={"username": "admin", "password": "bad", "totp": wrong_code})
        assert bad_password.status == 401
        bad_totp = await client.post("/api/auth/login", json={"username": "admin", "password": "password123", "totp": wrong_code})
        assert bad_totp.status == 401
        assert dash.events.count(event="login_failed") == 2

        expired_token = "expired-token"
        dash.sessions[expired_token] = server.Session("old", "csrf-old", 0.0)
        response = await client.post("/api/auth/login", json={"username": "admin", "password": "password123", "totp": code})
        assert response.status == 200
        body = await response.json()
        assert body["username"] == "admin"
        csrf = body["csrf_token"]
        assert expired_token not in dash.sessions
        assert "HttpOnly" in response.headers["Set-Cookie"]

        auth_status = await (await client.get("/api/auth/status")).json()
        assert auth_status["authenticated"] is True
        assert auth_status["username"] == "admin"
        assert auth_status["csrf_token"] == csrf

        assert (await client.get("/api/commands")).status == 200
        assert (await client.post("/api/run", json={"command": "dns idn", "values": {"names": ["x"]}})).status == 403
        assert (
            await client.post(
                "/api/run",
                json={"command": "dns idn", "values": {"names": ["x"]}},
                headers={"X-CSRF-Token": "wrong"},
            )
        ).status == 403
        run = await client.post(
            "/api/run",
            json={"command": "dns idn", "values": {"names": ["x"]}},
            headers={"X-CSRF-Token": csrf},
        )
        assert run.status == 200
        assert (await run.json())["data"] == [{"ok": True}]
        assert dash.events.count(event="run") == 1
        logs = await (await client.get(f"/api/logs?limit=10&event=run&level=info")).json()
        assert logs["total"] == 1
        assert logs["events"][0]["data"]["command"] == "dns idn"
        assert (await client.get("/api/logs?limit=bad")).status == 400

        overview = await (await client.get("/api/overview")).json()
        assert overview["logs"] >= 3
        assert overview["runs"]["total"] == 1
        assert len(overview["runs"]["series"]) == 1
        assert (await client.get("/api/logs?limit=0")).status == 400

        assert (await client.post("/api/auth/logout", json={})).status == 403
        logout = await client.post("/api/auth/logout", json={}, headers={"X-CSRF-Token": csrf})
        assert logout.status == 200
        assert (await client.get("/api/commands")).status == 401
        assert dash.events.count(event="logout") == 1

    _run(_scenario(settings, scenario))


def test_login_rate_limit_and_failure_window(tmp_path):
    """Repeated failures trigger a 429 with retry header and expired entries prune."""
    auth_file = tmp_path / "auth.json"
    auth.setup_auth("admin", "password123", path=auth_file, enable_totp=False)
    settings = _settings(tmp_path, auth_file)

    async def scenario(dash, client):
        for _ in range(5):
            response = await client.post("/api/auth/login", json={"username": "admin", "password": "bad"})
            assert response.status == 401
        blocked = await client.post("/api/auth/login", json={"username": "admin", "password": "bad"})
        assert blocked.status == 429
        assert blocked.headers["Retry-After"] == "60"

    _run(_scenario(settings, scenario))
    dash = server.Dashboard(settings)
    assert dash._too_many_failures("unknown-ip") is False
    dash.login_failures["old-ip"] = deque([0.0])
    assert dash._too_many_failures("old-ip") is False
    now = server.time.time()
    dash.login_failures["busy"] = deque([now] * 5)
    assert dash._too_many_failures("busy") is True


def test_expired_and_unknown_session_cookies(tmp_path, monkeypatch):
    """Expired or unknown session tokens are rejected and cleaned up."""
    auth_file = tmp_path / "auth.json"
    auth.setup_auth("admin", "password123", path=auth_file, enable_totp=False)
    settings = _settings(tmp_path, auth_file)
    dash = server.Dashboard(settings)

    async def scenario(dash_obj, client):
        async def fake_run(command, values, **_kwargs):
            return CommandResult(command, True, 0, 1.0, values=values or {})

        monkeypatch.setattr(server, "run_command", fake_run)
        login = await client.post("/api/auth/login", json={"username": "admin", "password": "password123"})
        csrf = (await login.json())["csrf_token"]
        token = next(iter(dash_obj.sessions))
        session = dash_obj.sessions[token]
        dash_obj.sessions[token] = server.Session(session.username, session.csrf_token, 0.0)
        assert (await client.get("/api/commands")).status == 401
        assert token not in dash_obj.sessions
        client.session.cookie_jar.update_cookies({"nadzoring_session": "unknown-token"})
        assert (await client.get("/api/commands")).status == 401
        assert csrf

    _run(_scenario(settings, scenario, dashboard=dash))


def test_pipeline_server_validation_and_error_events(tmp_path, monkeypatch):
    """Pipeline endpoints validate timeouts and log failures."""
    settings = _settings(tmp_path)

    async def scenario(dash, client):
        bad_timeout = await client.post("/api/pipelines", json={"name": "x", "steps": [{"command": "dns idn"}]})
        assert bad_timeout.status == 201
        pipeline_id = (await bad_timeout.json())["id"]
        assert (await client.post(f"/api/pipelines/{pipeline_id}/run", json={"timeout": 0})).status == 400
        assert (await client.post(f"/api/pipelines/{pipeline_id}/run", json={"timeout": True})).status == 400
        assert (await client.post("/api/pipelines/missing/run", json={"timeout": 2})).status == 404
        dash.events.append("pipeline_run", "failed", level="error", ok=False)

    _run(_scenario(settings, scenario))


def test_report_api_flow_validation_and_download(tmp_path, monkeypatch):
    """Report endpoints validate payloads, generate files and serve previews."""
    settings = _settings(tmp_path)
    captured = {}

    async def fake_runner(command, values, **kwargs):
        captured.update({"command": command, "values": values, **kwargs})
        if values and values.get("fail"):
            return CommandResult(command, False, 2, 1.0, error="report failed", values=values)
        Path(kwargs["save_path"]).write_text("<html><body>ok</body></html>", encoding="utf-8")
        return CommandResult(command, True, 0, 3.0, values=values or {})

    monkeypatch.setattr(reports, "run_command", fake_runner)

    async def scenario(dash, client):
        assert (await (await client.get("/api/reports")).json())["reports"] == []
        assert (await client.post("/api/reports", json={})).status == 400
        assert (await client.post("/api/reports", json={"command": "dns idn", "format": 1})).status == 400
        assert (await client.post("/api/reports", json={"command": "dns idn", "format": "html", "title": 1})).status == 400
        assert (await client.post("/api/reports", json={"command": "dns idn", "format": "html", "timeout": -1})).status == 400
        assert (await client.post("/api/reports", json={"command": "nope", "format": "html"})).status == 400

        created = await client.post(
            "/api/reports",
            json={
                "command": "dns idn",
                "values": {"names": ["example.com"]},
                "format": "html",
                "title": "DNS report",
            },
        )
        assert created.status == 201
        record = await created.json()
        assert record["title"] == "DNS report"
        assert captured["output"] == "html"
        assert captured["save_path"].endswith(".html")
        assert len((await (await client.get("/api/reports")).json())["reports"]) == 1
        assert dash.events.count(event="report") == 1

        download = await client.get(f"/api/reports/{record['id']}/download")
        assert download.status == 200
        assert download.headers["Content-Type"].startswith("text/html")
        assert "attachment" in download.headers["Content-Disposition"]
        assert "sandbox" in download.headers["Content-Security-Policy"]
        assert "ok" in await download.text()
        inline = await client.get(f"/api/reports/{record['id']}/download?inline=1")
        assert "inline" in inline.headers["Content-Disposition"]

        assert (await client.get("/api/reports/aaaaaaaaaaaa/download")).status == 404
        missing_file = dict(record)
        missing_file["id"] = "bbbbbbbbbbbb"
        missing_file["filename"] = "bbbbbbbbbbbb.html"
        reports.save_reports([record, missing_file], settings.reports_dir)
        assert (await client.get("/api/reports/bbbbbbbbbbbb/download")).status == 404

        json_record = dict(record)
        json_record["id"] = "cccccccccccc"
        json_record["filename"] = "cccccccccccc.json"
        json_record["format"] = "json"
        reports.save_reports([record, json_record], settings.reports_dir)
        (settings.reports_dir / "cccccccccccc.json").write_text("{}", encoding="utf-8")
        json_download = await client.get("/api/reports/cccccccccccc/download")
        assert json_download.headers["Content-Type"].startswith("application/json")
        assert "Content-Security-Policy" in json_download.headers

        failed = await client.post(
            "/api/reports",
            json={"command": "dns idn", "values": {"names": ["example.com"], "fail": True}, "format": "html", "timeout": 2},
        )
        assert failed.status == 422
        assert (await failed.json())["error"]

        assert (await client.delete("/api/reports/not-valid")).status == 404
        assert (await client.delete(f"/api/reports/{record['id']}")).status == 200
        assert (await client.delete(f"/api/reports/{record['id']}")).status == 404
        assert dash.events.count(event="report") >= 2

    _run(_scenario(settings, scenario))


def test_settings_from_config_and_run_server(tmp_path, monkeypatch):
    """Configuration overrides map to WebSettings and run_server threads settings."""
    config = config_module.NadzoringConfig(
        web_auth_file=str(tmp_path / "cfg-auth.json"),
        web_reports_dir=str(tmp_path / "cfg-reports"),
        web_log_file=str(tmp_path / "cfg-events.jsonl"),
        web_session_hours=6,
        web_cookie_secure=True,
    )
    settings = server.settings_from_config(config)
    assert settings.auth_file == tmp_path / "cfg-auth.json"
    assert settings.reports_dir == tmp_path / "cfg-reports"
    assert settings.log_file == tmp_path / "cfg-events.jsonl"
    assert settings.session_ttl_hours == 6
    assert settings.cookie_secure is True
    assert settings.disable_auth is False

    overridden = server.settings_from_config(
        config,
        auth_file=tmp_path / "auth.json",
        reports_dir=tmp_path / "reports",
        log_file=tmp_path / "events.jsonl",
        session_hours=2,
        cookie_secure=False,
        disable_auth=True,
    )
    assert overridden.auth_file == tmp_path / "auth.json"
    assert overridden.reports_dir == tmp_path / "reports"
    assert overridden.log_file == tmp_path / "events.jsonl"
    assert overridden.session_ttl_hours == 2
    assert overridden.cookie_secure is False
    assert overridden.disable_auth is True
    assert server._resolve_path(None, tmp_path) == tmp_path

    monkeypatch.setattr(server, "load_config", lambda: config)
    assert server.default_settings().auth_file == tmp_path / "cfg-auth.json"

    default_calls = []
    monkeypatch.setattr(server, "create_app", lambda settings=None: default_calls.append(settings) or object())
    monkeypatch.setattr(server.web, "run_app", lambda app, **kwargs: default_calls.append(kwargs))
    server.run_server("127.0.0.1", 8123)
    assert default_calls[0] is None
    assert default_calls[1]["port"] == 8123


def test_event_log_seeding_and_overview_events(tmp_path):
    """Persisted run events seed recent runs and malformed payloads are tolerated."""
    settings = _settings(tmp_path)
    raw = (
        '{"timestamp": "2026-01-01T00:00:01+00:00", "level": "info", "event": "run", "message": "bad", "data": "nope"}\n'
        '{"timestamp": "2026-01-01T00:00:00+00:00", "level": "info", "event": "run", "message": "ok", '
        '"data": {"run_id": "abc", "command": "dns idn", "ok": true, "duration_ms": 3.0}}\n'
    )
    settings.log_file.write_text(raw, encoding="utf-8")
    dash = server.Dashboard(settings)
    runs = list(dash.runs)
    assert runs[0]["id"] == "abc"
    assert runs[0]["ok"] is True
    assert runs[1]["id"] == ""
    assert dash.total_runs == 2
    assert dash.events.count() == 2


def test_settings_api_preferences_and_timeout_defaults(tmp_path, monkeypatch):
    """Settings API validates, persists preferences and drives default timeouts."""
    settings = _settings(tmp_path)
    captured: list[object] = []

    async def fake_run(command, values, **kwargs):
        captured.append(kwargs.get("timeout"))
        return CommandResult(command, True, 0, 1.0, values=values or {})

    async def fake_execute(pipeline, **kwargs):
        captured.append(kwargs.get("timeout"))
        return {"pipeline": {"id": pipeline["id"], "name": pipeline["name"]}, "ok": True, "steps": [], "duration_ms": 1.0}

    async def fake_report(command, values, **kwargs):
        captured.append(kwargs.get("timeout"))
        return {
            "id": "aaaaaaaaaaaa",
            "title": kwargs.get("title") or "report",
            "command": command,
            "format": kwargs.get("fmt", "json"),
            "filename": "aaaaaaaaaaaa.json",
            "size": 2,
            "duration_ms": 1.0,
        }

    monkeypatch.setattr(server, "run_command", fake_run)
    monkeypatch.setattr(server, "execute_pipeline", fake_execute)
    monkeypatch.setattr(server, "generate_report", fake_report)

    async def scenario(dash, client):
        commands = await (await client.get("/api/commands")).json()
        assert commands["export_formats"] == ["json", "csv", "markdown", "yaml", "prometheus", "grafana"]
        initial = await (await client.get("/api/settings")).json()
        assert initial["preferences"]["theme"] == "dark"
        assert initial["preferences"]["accent"] == "default"
        assert initial["preferences"]["run_timeout"] == 5.0
        assert initial["defaults"]["run_timeout"] == 5.0
        assert initial["integrations"]["metrics_token_required"] is False

        assert (await client.put("/api/settings", data="{", headers={"Content-Type": "application/json"})).status == 400
        assert (await client.put("/api/settings", json=[])).status == 400
        assert (await client.put("/api/settings", json={"unknown": 1})).status == 400
        assert (await client.put("/api/settings", json={"run_timeout": 0})).status == 400
        assert (await client.put("/api/settings", json={"compact": "yes"})).status == 400
        assert (await client.put("/api/settings", json={"accent": "purple"})).status == 400

        updated = await client.put(
            "/api/settings",
            json={
                "theme": "light",
                "accent": "teal",
                "default_view": "monitoring",
                "run_timeout": 7,
                "auto_refresh_seconds": 15,
                "table_rows": 100,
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
        assert updated.status == 200
        body = await updated.json()
        assert body["preferences"]["theme"] == "light"
        assert body["preferences"]["accent"] == "teal"
        assert body["preferences"]["run_timeout"] == 7.0
        assert body["preferences"]["compact"] is True
        assert body["preferences"]["monitoring_history_hours"] == 48
        assert body["preferences"]["monitoring_refresh_seconds"] == 15
        assert body["preferences"]["history_default_hours"] == 72
        assert body["preferences"]["logs_default_limit"] == 100
        assert body["preferences"]["default_report_format"] == "markdown"
        assert body["preferences"]["confirm_destructive"] is False
        assert body["preferences"]["chart_points"] == 240
        assert body["preferences"]["reduce_motion"] is True
        assert body["defaults"]["theme"] == "dark"
        assert body["integrations"]["metrics_path"] == "/metrics"
        assert body["integrations"]["metrics_enabled"] is True
        assert body["integrations"]["metrics_token_configured"] is False
        assert dash.events.count(event="settings") == 1
        assert server.preferences_path(settings.log_file).is_file()

        partial = await client.put("/api/settings", json={"theme": "dark"})
        assert (await partial.json())["preferences"]["theme"] == "dark"
        assert (await partial.json())["preferences"]["run_timeout"] == 7.0

        run = await client.post("/api/run", json={"command": "dns idn", "values": {"names": ["x"]}})
        assert run.status == 200
        created = await (await client.post("/api/pipelines", json={"name": "chain", "steps": [{"command": "dns idn"}]})).json()
        assert (await client.post(f"/api/pipelines/{created['id']}/run")).status == 200
        report = await client.post(
            "/api/reports",
            json={"command": "dns idn", "values": {"names": ["x"]}, "format": "json", "title": "T"},
        )
        assert report.status == 201
        assert captured == [7.0, 7.0, 7.0]

        reloaded = server.Dashboard(settings)
        assert reloaded.preferences.run_timeout == 7.0
        assert reloaded.preferences.table_rows == 100
        assert reloaded.preferences.theme == "dark"
        assert reloaded.preferences.accent == "teal"
        assert reloaded.preferences.monitoring_history_hours == 48
        assert reloaded.preferences.monitoring_refresh_seconds == 15
        assert reloaded.preferences.history_default_hours == 72
        assert reloaded.preferences.default_report_format == "markdown"

    _run(_scenario(settings, scenario))


def test_export_api_formats_and_validation(tmp_path):
    """Export endpoint returns converted content and validates payloads."""
    settings = _settings(tmp_path)
    result = {
        "command": "monitor http",
        "ok": True,
        "exit_code": 0,
        "duration_ms": 42.0,
        "data": [{"kind": "http", "target": "https://example.com", "status": "ok", "latency_ms": 10.5}],
    }

    async def scenario(dash, client):
        for fmt in ("json", "csv", "markdown", "yaml", "prometheus", "grafana"):
            response = await client.post("/api/export", json={"format": fmt, "result": result})
            assert response.status == 200
            payload = await response.json()
            assert payload["format"] == fmt
            assert payload["filename"].startswith("nadzoring-monitor-http.")
            assert payload["content"]
            assert payload["content_type"]
        assert dash.events.count(event="export") == 6
        prom = await (await client.post("/api/export", json={"format": "prometheus", "result": result})).json()
        assert "nadzoring_probe_latency_milliseconds" in prom["content"]
        grafana = await (await client.post("/api/export", json={"format": "grafana", "result": result})).json()
        assert "Nadzoring — monitor http" in grafana["content"]

        assert (await client.post("/api/export", json={"result": result})).status == 400
        assert (await client.post("/api/export", json={"format": "json", "result": []})).status == 400
        assert (await client.post("/api/export", json={"format": "pdf", "result": result})).status == 400
        assert (await client.post("/api/export", json={"format": "json", "result": {"ok": True}})).status == 400
        assert (await client.post("/api/export", data="{", headers={"Content-Type": "application/json"})).status == 400

    _run(_scenario(settings, scenario))


def test_security_hardening_request_guards_and_limits(tmp_path):
    """JSON content type, same-origin checks, query limits and long credentials are enforced."""
    settings = _settings(tmp_path)
    auth.setup_auth("admin", "password123", path=settings.auth_file, enable_totp=False)

    async def scenario(dash, client):
        login = await client.post("/api/auth/login", json={"username": "admin", "password": "password123"})
        assert login.status == 200
        csrf = (await login.json())["csrf_token"]
        csrf_headers = {"X-CSRF-Token": csrf}
        assert (await client.post("/api/run", json={"command": "dns idn", "values": {"names": ["x"]}}, headers=csrf_headers)).status == 200
        bad_content = await client.post(
            "/api/run",
            data='{"command":"dns idn","values":{"names":["x"]}}',
            headers={"Content-Type": "text/plain", **csrf_headers},
        )
        assert bad_content.status == 400
        cross_origin = await client.post(
            "/api/run",
            json={"command": "dns idn", "values": {"names": ["x"]}},
            headers={"Origin": "http://evil.example", **csrf_headers},
        )
        assert cross_origin.status == 403
        fetch_cross = await client.post(
            "/api/run",
            json={"command": "dns idn", "values": {"names": ["x"]}},
            headers={"Sec-Fetch-Site": "cross-site", **csrf_headers},
        )
        assert fetch_cross.status == 403
        same_origin = await client.post(
            "/api/run",
            json={"command": "dns idn", "values": {"names": ["x"]}},
            headers={"Origin": f"http://{client.host}:{client.port}", "Sec-Fetch-Site": "same-origin", **csrf_headers},
        )
        assert same_origin.status == 200
        assert (await client.get("/api/history?hours=0")).status == 200
        assert (await client.get("/api/history?hours=8761")).status == 400
        assert (await client.get("/api/history?kind=" + "k" * 65)).status == 400
        assert (await client.get("/api/history?target=" + "t" * 513)).status == 400
        assert (await client.get("/api/logs?limit=1000")).status == 200
        assert (await client.get("/api/logs?limit=1001")).status == 400
        assert (await client.get("/api/logs?level=trace")).status == 400
        assert (await client.get("/api/logs?event=" + "e" * 65)).status == 400
        assert (await client.get("/api/logs?limit=1&level=info&event=run")).status == 200
        logout = await client.post("/api/auth/logout", json={})
        assert logout.status == 403
        assert (await client.post("/api/auth/logout", json={}, headers=csrf_headers)).status == 200
        assert (await client.post("/api/auth/login", json={"username": "u" * 65, "password": "x"})).status == 400
        assert (await client.post("/api/auth/login", json={"username": "admin", "password": "x" * 1025})).status == 400
        assert (await client.post("/api/auth/login", json={"username": "admin", "password": "x", "totp": "1" * 17})).status == 400

    _run(_scenario(settings, scenario))


def test_same_origin_helper_edge_cases():
    """Origin parsing handles invalid origins, schemes and Fetch Metadata values."""
    class Request:
        def __init__(self, headers, host="127.0.0.1:8765"):
            self.headers = headers
            self.host = host

    assert server._same_origin(Request({})) is True
    assert server._same_origin(Request({"Origin": "http://127.0.0.1:8765"})) is True
    assert server._same_origin(Request({"Origin": "http://evil.example"})) is False
    assert server._same_origin(Request({"Origin": "ftp://127.0.0.1:8765"})) is False
    assert server._same_origin(Request({"Origin": "not a url"})) is False
    assert server._same_origin(Request({"Origin": "http://[::1"})) is False
    assert server._same_origin(Request({"Sec-Fetch-Site": "cross-site"})) is False
    assert server._same_origin(Request({"Sec-Fetch-Site": "same-origin"})) is True
    assert server._parse_hours(None, 24.0) == 24.0
    assert server._parse_hours("all", 24.0) is None
    assert server._parse_hours("0", 24.0) is None
    assert server._parse_hours("12.5", 24.0) == 12.5
