"""Tests for Prometheus metrics, integration settings and session limits."""

from __future__ import annotations

import asyncio
import math
import time
from pathlib import Path

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer

from nadzoring import __version__
from nadzoring.history import Observation, append_observation, utc_now
from nadzoring.web import auth, metrics, server, widgets


def _run(coro):
    """Run one coroutine in a fresh event loop."""
    return asyncio.run(coro)


def _settings(tmp_path: Path, **overrides) -> server.WebSettings:
    """Create isolated dashboard settings."""
    static = tmp_path / "static"
    static.mkdir(parents=True, exist_ok=True)
    (static / "index.html").write_text("<h1>dash</h1>", encoding="utf-8")
    (static / "styles.css").write_text("body{}", encoding="utf-8")
    values = {
        "static_dir": static,
        "pipelines_file": tmp_path / "pipelines.json",
        "history_file": tmp_path / "history.jsonl",
        "reports_dir": tmp_path / "reports",
        "log_file": tmp_path / "events.jsonl",
        "auth_file": tmp_path / "auth.json",
        "run_timeout": 5.0,
    }
    values.update(overrides)
    return server.WebSettings(**values)


async def _scenario(settings: server.WebSettings, callback, *, dashboard: server.Dashboard | None = None):
    """Run a coroutine scenario against a live test dashboard."""
    dash = dashboard or server.Dashboard(settings)
    app = dash.build()
    client = TestClient(TestServer(app), cookie_jar=aiohttp.CookieJar(unsafe=True))
    await client.start_server()
    try:
        return await callback(dash, client)
    finally:
        await client.close()


def test_metric_helpers_and_validation():
    """Labels, counters, finite numbers and invalid snapshots are handled."""
    assert metrics._labels({}) == ""
    assert metrics._labels({"z": 'a"b\\c\nd', "a": "1"}) == '{a="1",z="a\\"b\\\\c\\nd"}'
    assert metrics._count(3) == 3
    assert metrics._count(0) == 0
    assert metrics._count(True) == 0
    assert metrics._count(-1) == 0
    assert metrics._count("3") == 0
    assert metrics._count(None) == 0
    assert metrics._finite(1) == 1.0
    assert metrics._finite(2.5) == 2.5
    assert metrics._finite(True) is None
    assert metrics._finite("2") is None
    assert metrics._finite(float("inf")) is None
    assert metrics._finite(float("nan")) is None
    assert metrics._finite(None) is None
    with pytest.raises(TypeError, match="'snapshot'"):
        metrics.render_metrics([])


def test_render_metrics_empty_and_invalid_snapshot():
    """Missing or malformed snapshot fields produce zero-valued metrics."""
    empty = metrics.render_metrics({})
    assert 'nadzoring_build_info{version="unknown"} 1' in empty
    assert "nadzoring_uptime_seconds 0" in empty
    for name in (
        "nadzoring_commands_available",
        "nadzoring_command_groups",
        "nadzoring_pipelines",
        "nadzoring_reports",
        "nadzoring_activity_events_total",
        "nadzoring_runs_total",
        "nadzoring_runs_recent_success_ratio",
        "nadzoring_history_observations_total",
        "nadzoring_monitoring_widgets",
    ):
        assert f"{name} 0" in empty
    assert 'nadzoring_history_status_total{status="ok"} 0' in empty
    assert "nadzoring_monitoring_widget_samples{" not in empty
    assert empty.endswith("\n")

    malformed = metrics.render_metrics({
        "version": None,
        "uptime_seconds": "bad",
        "commands": True,
        "groups": -2,
        "pipelines": "3",
        "reports": None,
        "events": 1.5,
        "runs_total": False,
        "runs": ["bad", {"ok": 1}, {"ok": 0}],
        "history": ["bad", {"kind": "http", "target": "x"}, {"kind": "", "target": "", "status": "ok"}],
        "widgets": ["bad"],
    })
    assert 'nadzoring_build_info{version="unknown"} 1' in malformed
    assert "nadzoring_uptime_seconds 0" in malformed
    assert "nadzoring_runs_recent_success_ratio 0.5" in malformed
    assert "nadzoring_history_observations_total 2" in malformed
    assert 'nadzoring_observation_samples{kind="http",target="x"} 1' in malformed
    assert 'nadzoring_observation_samples{kind="unknown",target=""} 1' in malformed
    assert "nadzoring_observation_latency_avg_milliseconds{" not in malformed
    assert "nadzoring_monitoring_widgets 0" in malformed


def test_render_metrics_full_snapshot():
    """Complete snapshots render counters, history summaries and widget metrics."""
    snapshot = {
        "version": "1.2.3",
        "uptime_seconds": 42.5,
        "commands": 10,
        "groups": 4,
        "pipelines": 2,
        "reports": 3,
        "events": 12,
        "runs_total": 9,
        "runs": [{"ok": True}, {"ok": False}, "bad"],
        "history": [
            {
                "kind": "http",
                "target": "https://a",
                "status": "ok",
                "latency_ms": 10.0,
                "details": {"widget_id": "w1"},
            },
            {
                "kind": "http",
                "target": "https://a",
                "status": "down",
                "latency_ms": 20.0,
                "details": {"widget_id": "w1"},
            },
            {
                "kind": "tcp",
                "target": "b",
                "status": "ok",
                "latency_ms": 5.0,
                "details": "bad",
            },
            {
                "kind": "tcp",
                "target": "b",
                "status": "weird",
                "details": {"widget_id": ""},
            },
            {
                "kind": "tcp",
                "target": "c",
                "status": "error",
                "details": {"widget_id": 5},
            },
            "not-a-dict",
        ],
        "widgets": [
            {
                "id": "w1",
                "title": 'Widget "A"',
                "command": "monitor http",
                "group": "Web",
                "enabled": True,
                "running": False,
            },
            {"id": "w2", "title": "", "command": "", "group": "", "enabled": False, "running": True},
            "bad",
        ],
    }
    text = metrics.render_metrics(snapshot)
    assert 'nadzoring_build_info{version="1.2.3"} 1' in text
    assert "nadzoring_uptime_seconds 42.5" in text
    assert "nadzoring_commands_available 10" in text
    assert "nadzoring_command_groups 4" in text
    assert "nadzoring_pipelines 2" in text
    assert "nadzoring_reports 3" in text
    assert "nadzoring_activity_events_total 12" in text
    assert "nadzoring_runs_total 9" in text
    assert "nadzoring_runs_recent_success_ratio 0.5" in text
    assert "nadzoring_history_observations_total 5" in text
    assert 'nadzoring_history_status_total{status="ok"} 2' in text
    assert 'nadzoring_history_status_total{status="down"} 1' in text
    assert 'nadzoring_history_status_total{status="weird"} 1' in text
    assert 'nadzoring_history_status_total{status="error"} 1' in text
    assert 'nadzoring_observation_samples{kind="http",target="https://a"} 2' in text
    assert 'nadzoring_observation_success_ratio{kind="http",target="https://a"} 0.5' in text
    assert 'nadzoring_observation_latency_avg_milliseconds{kind="http",target="https://a"} 15' in text
    assert 'nadzoring_observation_latency_p95_milliseconds{kind="http",target="https://a"} 19.5' in text
    assert 'nadzoring_observation_samples{kind="tcp",target="b"} 2' in text
    assert 'nadzoring_observation_latency_avg_milliseconds{kind="tcp",target="c"} 0' not in text
    assert "nadzoring_monitoring_widgets 2" in text
    assert (
        'nadzoring_monitoring_widget_samples{command="monitor http",group="Web",'
        'title="Widget \\"A\\"",widget_id="w1"} 2'
    ) in text
    assert (
        'nadzoring_monitoring_widget_enabled{command="monitor http",group="Web",'
        'title="Widget \\"A\\"",widget_id="w1"} 1'
    ) in text
    assert (
        'nadzoring_monitoring_widget_running{command="",group="",title="",widget_id="w2"} 1'
    ) in text
    assert (
        'nadzoring_monitoring_widget_enabled{command="",group="",title="",widget_id="w2"} 0'
    ) in text


def test_metrics_endpoint_local_and_disabled(tmp_path):
    """The local metrics endpoint serves text and can be disabled."""
    settings = _settings(tmp_path)
    append_observation(
        Observation(
            timestamp=utc_now(),
            kind="http",
            target="https://example.com",
            status="ok",
            latency_ms=12.0,
        ),
        settings.history_file,
    )

    async def scenario(dash, client):
        widget = widgets.create_widget(
            {"command": "network-base http-ping", "values": {"urls": ["https://example.com"]}, "title": "Web"},
            dash.catalog,
        )
        dash.widgets.append(widget)
        dash._ensure_widget_runtime(widget.id)["running"] = True
        response = await client.get("/metrics")
        assert response.status == 200
        assert response.headers["Content-Type"] == "text/plain; version=0.0.4; charset=utf-8"
        assert response.headers["Cache-Control"] == "no-store"
        body = await response.text()
        assert f'nadzoring_build_info{{version="{__version__}"}} 1' in body
        assert "nadzoring_history_observations_total 1" in body
        assert "nadzoring_monitoring_widgets 1" in body
        assert "nadzoring_monitoring_widget_running{" in body
        assert "nadzoring_monitoring_widget_running{" in body and "} 1" in body

    _run(_scenario(settings, scenario))

    disabled_settings = _settings(tmp_path / "disabled", metrics_enabled=False)

    async def disabled_scenario(_dash, client):
        response = await client.get("/metrics")
        assert response.status == 404
        assert "disabled" in (await response.json())["error"]

    _run(_scenario(disabled_settings, disabled_scenario))


def test_metrics_endpoint_bearer_token_and_auth_modes(tmp_path):
    """Metrics tokens bypass session auth safely and reject invalid tokens."""
    token_settings = _settings(tmp_path / "token", metrics_token="topsecret")

    async def token_scenario(_dash, client):
        missing = await client.get("/metrics")
        assert missing.status == 401
        assert missing.headers["WWW-Authenticate"] == "Bearer"
        wrong = await client.get("/metrics", headers={"Authorization": "Bearer wrong"})
        assert wrong.status == 401
        ok = await client.get("/metrics", headers={"Authorization": "Bearer topsecret"})
        assert ok.status == 200
        assert "nadzoring_build_info" in await ok.text()

    _run(_scenario(token_settings, token_scenario))

    auth_file = tmp_path / "auth.json"
    auth.setup_auth("admin", "password123", path=auth_file, enable_totp=False)
    protected_token = _settings(tmp_path / "protected-token", auth_file=auth_file, metrics_token="scrape-token")

    async def protected_token_scenario(dash, client):
        assert (await client.get("/metrics")).status == 401
        assert (await client.get("/metrics", headers={"Authorization": "Bearer bad"})).status == 401
        ok = await client.get("/metrics", headers={"Authorization": "Bearer scrape-token"})
        assert ok.status == 200
        assert dash.settings.metrics_token == "scrape-token"

    _run(_scenario(protected_token, protected_token_scenario))

    protected_session = _settings(tmp_path / "protected-session", auth_file=auth_file)

    async def protected_session_scenario(_dash, client):
        assert (await client.get("/metrics")).status == 401
        login = await client.post("/api/auth/login", json={"username": "admin", "password": "password123"})
        assert login.status == 200
        metrics_response = await client.get("/metrics")
        assert metrics_response.status == 200
        assert "nadzoring_build_info" in await metrics_response.text()

    _run(_scenario(protected_session, protected_session_scenario))


def test_settings_defaults_drive_history_logs_charts_and_integrations(tmp_path):
    """New dashboard preferences control defaults, chart points and integration info."""
    settings = _settings(tmp_path)
    dash = server.Dashboard(settings)
    append_observation(
        Observation(timestamp="2020-01-01T00:00:00+00:00", kind="http", target="old", status="ok", latency_ms=1.0),
        settings.history_file,
    )
    append_observation(
        Observation(timestamp=utc_now(), kind="http", target="recent", status="ok", latency_ms=2.0),
        settings.history_file,
    )
    for index in range(70):
        append_observation(
            Observation(
                timestamp=utc_now(),
                kind="tcp",
                target="bulk",
                status="ok",
                latency_ms=float(index + 1),
            ),
            settings.history_file,
        )
    for index in range(60):
        dash.events.append("run", f"event {index}")

    async def scenario(dash_obj, client):
        initial = await (await client.get("/api/settings")).json()
        assert initial["preferences"]["history_default_hours"] == 24
        assert initial["preferences"]["logs_default_limit"] == 200
        assert initial["preferences"]["chart_points"] == 120
        assert initial["integrations"]["metrics_enabled"] is True
        assert initial["integrations"]["metrics_token_required"] is False

        assert (await client.put("/api/settings", json={"history_default_hours": 2})).status == 400
        assert (await client.put("/api/settings", json={"logs_default_limit": 51})).status == 400
        assert (await client.put("/api/settings", json={"chart_points": 121})).status == 400
        assert (await client.put("/api/settings", json={"default_report_format": "pdf"})).status == 400
        updated = await client.put(
            "/api/settings",
            json={
                "history_default_hours": 1,
                "logs_default_limit": 50,
                "chart_points": 60,
                "default_report_format": "markdown",
                "confirm_destructive": False,
                "reduce_motion": True,
            },
        )
        assert updated.status == 200
        body = await updated.json()
        assert body["preferences"]["history_default_hours"] == 1
        assert body["preferences"]["logs_default_limit"] == 50
        assert body["preferences"]["chart_points"] == 60
        assert body["preferences"]["default_report_format"] == "markdown"
        assert body["preferences"]["confirm_destructive"] is False
        assert body["preferences"]["reduce_motion"] is True
        assert body["integrations"]["metrics_enabled"] is True

        default_history = await (await client.get("/api/history")).json()
        assert default_history["total"] == 71
        assert all(row["target"] != "old" for row in default_history["records"])
        all_history = await (await client.get("/api/history?hours=all")).json()
        assert all_history["total"] == 72
        bulk_series = next(item for item in all_history["series"] if item["target"] == "bulk")
        assert len(bulk_series["points"]) == 60

        default_logs = await (await client.get("/api/logs")).json()
        assert len(default_logs["events"]) == 50
        assert default_logs["total"] == 50
        larger_logs = await (await client.get("/api/logs?limit=100")).json()
        assert len(larger_logs["events"]) == 61
        assert dash_obj.preferences.chart_points == 60

    _run(_scenario(settings, scenario, dashboard=dash))


def test_session_storage_is_bounded(tmp_path):
    """Login prunes the oldest session once the session cap is reached."""
    auth_file = tmp_path / "auth.json"
    auth.setup_auth("admin", "password123", path=auth_file, enable_totp=False)
    settings = _settings(tmp_path, auth_file=auth_file)
    dash = server.Dashboard(settings)

    async def scenario(dash_obj, client):
        now = time.time()
        for index in range(server._MAX_SESSIONS):
            dash_obj.sessions[f"old-{index}"] = server.Session(
                "old",
                f"csrf-{index}",
                now + 100 + index,
            )
        response = await client.post("/api/auth/login", json={"username": "admin", "password": "password123"})
        assert response.status == 200
        assert len(dash_obj.sessions) == server._MAX_SESSIONS
        assert "old-0" not in dash_obj.sessions
        assert "old-1" in dash_obj.sessions

    _run(_scenario(settings, scenario, dashboard=dash))
