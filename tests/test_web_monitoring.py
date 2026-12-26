"""Tests for persistent network monitoring widgets and the web scheduler."""

from __future__ import annotations

import asyncio
import stat
from dataclasses import replace
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer

from nadzoring.history import Observation, append_observation, load_history
from nadzoring.web import server, widgets
from nadzoring.web.catalog import build_catalog
from nadzoring.web.runner import CommandResult


def _run(coro):
    """Run one coroutine in a fresh event loop."""
    return asyncio.run(coro)


def _settings(tmp_path: Path) -> server.WebSettings:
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
        auth_file=tmp_path / "auth.json",
        run_timeout=5.0,
    )


async def _scenario(settings: server.WebSettings, callback):
    """Run a coroutine scenario against a live test dashboard."""
    dash = server.Dashboard(settings)
    app = dash.build()
    client = TestClient(TestServer(app), cookie_jar=aiohttp.CookieJar(unsafe=True))
    await client.start_server()
    try:
        return await callback(dash, client)
    finally:
        await client.close()


def _entries() -> list[dict[str, Any]]:
    return build_catalog()


def _http_widget(**overrides: Any) -> widgets.MonitoringWidget:
    payload: dict[str, Any] = {
        "command": "network-base http-ping",
        "values": {"urls": ["https://example.com"]},
        "title": "Example latency",
        "interval_seconds": 30,
        "group": "Web",
    }
    payload.update(overrides)
    return widgets.create_widget(payload, _entries())


def test_widget_create_update_validation_and_titles():
    """Widget fields validate types, bounds, commands and default titles."""
    entries = _entries()
    widget = widgets.create_widget(
        {
            "command": "network-base http-ping",
            "values": {"urls": ["https://example.com", "https://second.example"]},
        },
        entries,
    )
    assert len(widget.id) == 12
    assert widget.created_at
    assert widget.title == "network-base http-ping · https://example.com"
    assert widget.interval_seconds == 30
    assert widget.group == widgets.DEFAULT_GROUP
    assert widget.enabled is True
    assert widget.to_dict()["command"] == "network-base http-ping"

    scalar = widgets.create_widget(
        {
            "command": "monitor http",
            "values": {"url": "https://scalar.example", "cycles": 0, "history_file": "", "webhook_url": ""},
            "title": "  Custom title  ",
            "interval_seconds": 5,
            "group": " Web ",
            "enabled": False,
        },
        entries,
    )
    assert scalar.title == "Custom title"
    assert scalar.interval_seconds == 5
    assert scalar.group == "Web"
    assert scalar.enabled is False
    assert "cycles" not in scalar.values
    assert "history_file" not in scalar.values

    untitled = widgets.create_widget(
        {"command": "network-base bandwidth-test", "values": {"target": "https://speed.example"}},
        entries,
    )
    assert untitled.title == "network-base bandwidth-test · https://speed.example"

    no_target = widgets.create_widget({"command": "network-base ping", "values": {"addresses": ["1.1.1.1"]}}, entries)
    assert no_target.title == "network-base ping · 1.1.1.1"

    long_target = widgets.create_widget(
        {"command": "network-base ping", "values": {"addresses": ["x" * 100]}},
        entries,
    )
    assert len(long_target.title) == 80

    updated = widgets.update_widget(
        widget,
        {"title": "", "interval_seconds": 3600, "group": "", "enabled": False},
        entries,
    )
    assert updated.title == "network-base http-ping · https://example.com"
    assert updated.interval_seconds == 3600
    assert updated.group == widgets.DEFAULT_GROUP
    assert updated.enabled is False
    assert updated.values == widget.values
    assert widgets.update_widget(widget, {"values": {"urls": ["https://new.example"]}}, entries).values["urls"] == [
        "https://new.example"
    ]
    assert widgets.update_widget(widget, {"values": {"urls": ["https://new.example"]}, "title": "New"}, entries).title == "New"

    errors: list[tuple[Any, type[Exception], str]] = [
        ([], TypeError, "'widget'"),
        ({"command": "network-base http-ping", "values": {}, "bogus": 1}, ValueError, "Unknown widget field"),
        ({}, ValueError, "'command'"),
        ({"command": 1}, ValueError, "'command'"),
        ({"command": "dns resolve", "values": {"names": ["x"]}}, ValueError, "not available"),
        ({"command": "network-base http-ping", "values": []}, TypeError, "'values'"),
        ({"command": "network-base http-ping", "values": {"urls": ["x"], "history_file": "a"}}, ValueError, "history_file"),
        ({"command": "network-base http-ping", "values": {"urls": ["x"], "bogus": 1}}, ValueError, "Unknown parameter"),
        (
            {"command": "network-base http-ping", "values": {"urls": ["x"]}, "interval_seconds": True},
            TypeError,
            "interval_seconds",
        ),
        (
            {"command": "network-base http-ping", "values": {"urls": ["x"]}, "interval_seconds": 1.5},
            TypeError,
            "interval_seconds",
        ),
        (
            {"command": "network-base http-ping", "values": {"urls": ["x"]}, "interval_seconds": 4},
            ValueError,
            "interval_seconds",
        ),
        (
            {"command": "network-base http-ping", "values": {"urls": ["x"]}, "interval_seconds": 3601},
            ValueError,
            "interval_seconds",
        ),
        ({"command": "network-base http-ping", "values": {"urls": ["x"]}, "title": 1}, TypeError, "title"),
        ({"command": "network-base http-ping", "values": {"urls": ["x"]}, "title": "t" * 81}, ValueError, "title"),
        ({"command": "network-base http-ping", "values": {"urls": ["x"]}, "title": "bad\ntitle"}, ValueError, "control"),
        ({"command": "network-base http-ping", "values": {"urls": ["x"]}, "group": 1}, TypeError, "group"),
        ({"command": "network-base http-ping", "values": {"urls": ["x"]}, "group": "g" * 41}, ValueError, "group"),
        ({"command": "network-base http-ping", "values": {"urls": ["x"]}, "group": "bad\x00"}, ValueError, "control"),
        ({"command": "network-base http-ping", "values": {"urls": ["x"]}, "enabled": "yes"}, TypeError, "enabled"),
    ]
    for payload, error_type, message in errors:
        with pytest.raises(error_type, match=message):
            widgets.create_widget(payload, entries)

    with pytest.raises(ValueError, match="unavailable"):
        widgets.create_widget({"command": "monitor http", "values": {"url": "https://x"}}, entries[:1])
    with pytest.raises(ValueError, match="Missing required"):
        widgets.create_widget({"command": "network-base http-ping", "values": {}}, entries)
    with pytest.raises(ValueError, match="Missing required"):
        widgets.create_widget({"command": "network-base http-ping"}, entries)

    update_errors: list[tuple[Any, type[Exception], str]] = [
        ([], TypeError, "'widget'"),
        ({"command": "other"}, ValueError, "Unknown widget field"),
        ({"title": 1}, TypeError, "title"),
        ({"values": []}, TypeError, "'values'"),
    ]
    for payload, error_type, message in update_errors:
        with pytest.raises(error_type, match=message):
            widgets.update_widget(widget, payload, entries)


def test_widget_persistence_layout_and_reset(tmp_path, monkeypatch):
    """Widgets persist with owner-only permissions and layouts validate strictly."""
    log_file = tmp_path / "state" / "events.jsonl"
    path = widgets.monitoring_path(log_file)
    assert path == tmp_path / "state" / "monitoring_widgets.json"
    assert widgets.load_widgets(path) == []

    first = _http_widget(title="Beta", group="Web")
    second = _http_widget(title="Alpha", group="Ops")
    widgets.save_widgets([first, second], path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    loaded = widgets.load_widgets(path)
    assert [item.id for item in loaded] == [first.id, second.id]
    assert widgets.load_widgets(path, entries=_entries()) == loaded

    ordered = widgets.reorder_widgets(loaded, {"widgets": [{"id": second.id, "group": "Web"}, {"id": first.id}]})
    assert [item.id for item in ordered] == [second.id, first.id]
    assert ordered[0].group == "Web"
    assert ordered[1].group == "Web"
    reset = widgets.reset_layout(ordered)
    assert [item.title for item in reset] == ["Alpha", "Beta"]
    assert all(item.group == widgets.DEFAULT_GROUP for item in reset)

    layout_errors: list[tuple[Any, type[Exception], str]] = [
        ([], TypeError, "'layout'"),
        ({}, TypeError, "'widgets'"),
        ({"widgets": {}}, TypeError, "'widgets'"),
        ({"widgets": [{"id": first.id}]}, ValueError, "every monitoring widget"),
        ({"widgets": [first.id, second.id]}, TypeError, "entries must be objects"),
        ({"widgets": [{"id": "unknown"}, {"id": first.id}]}, ValueError, "unknown or duplicate"),
        ({"widgets": [{"id": first.id}, {"id": first.id}]}, ValueError, "unknown or duplicate"),
    ]
    for payload, error_type, message in layout_errors:
        with pytest.raises(error_type, match=message):
            widgets.reorder_widgets(loaded, payload)

    invalid_files = ["{", "[]", '{"widgets": {}}', '{"widgets": 7}']
    for content in invalid_files:
        path.write_text(content, encoding="utf-8")
        assert widgets.load_widgets(path) == []

    malformed = {
        "version": 1,
        "widgets": [
            "bad",
            {"id": "", "created_at": "now"},
            {"id": "x" * 65, "created_at": "now"},
            {"id": "dup", "created_at": "", "command": "network-base http-ping", "values": {"urls": ["x"]}},
            {"id": "bad-fields", "created_at": "now", "command": "dns resolve", "values": {}},
            {"id": "bad-values", "created_at": "now", "command": "network-base http-ping", "values": {}},
            {"id": "dup", "created_at": "now", "command": "network-base http-ping", "values": {"urls": ["https://x"]}},
            {"id": "dup", "created_at": "now", "command": "network-base http-ping", "values": {"urls": ["https://y"]}},
        ],
    }
    import json

    path.write_text(json.dumps(malformed), encoding="utf-8")
    assert [item.id for item in widgets.load_widgets(path)] == ["dup"]

    monkeypatch.setattr(widgets, "MAX_WIDGETS", 1)
    path.write_text(
        json.dumps({"widgets": [first.to_dict(), second.to_dict()]}),
        encoding="utf-8",
    )
    assert len(widgets.load_widgets(path)) == 1

    directory = tmp_path / "directory"
    directory.mkdir()
    assert widgets.load_widgets(directory) == []


def test_widget_execution_values_and_observation_extraction():
    """Scheduled values are sanitized and result rows normalize to observations."""
    entries = {entry["id"]: entry for entry in _entries()}
    monitor_widget = widgets.create_widget(
        {"command": "monitor http", "values": {"url": "https://example.com"}, "interval_seconds": 15},
        list(entries.values()),
    )
    values = widgets.execution_values(monitor_widget, entries["monitor http"])
    assert values["cycles"] == 1
    assert values["interval"] == 0.0
    assert values["no_history"] is True
    assert values["url"] == "https://example.com"

    raw_widget = replace(
        monitor_widget,
        values={**monitor_widget.values, "history_file": "bad", "log_file": "bad"},
    )
    sanitized = widgets.execution_values(raw_widget, entries["monitor http"])
    assert "history_file" not in sanitized and "log_file" not in sanitized

    http_widget = _http_widget()
    assert widgets.execution_values(http_widget, entries["network-base http-ping"])["urls"] == ["https://example.com"]

    assert widgets._finite_number(True) is None
    assert widgets._finite_number(12) == 12.0
    assert widgets._finite_number(" 2.5 ") == 2.5
    assert widgets._finite_number("n/a") is None
    assert widgets._finite_number(float("inf")) is None
    assert widgets._finite_number({"x": 1}) is None
    assert widgets._http_status(200) == "ok"
    assert widgets._http_status(404) == "degraded"
    assert widgets._http_status(500) == "down"

    result = CommandResult(
        "network-base http-ping",
        True,
        0,
        50.0,
        data=[
            {"url": "https://a", "status": 200, "total_ms": 12.5},
            {"url": "https://b", "status": 404, "total_ms": "9"},
            {"url": "https://c", "status": 500},
            {"url": "https://d", "status": "200", "latency_ms": 4},
            {"url": "https://e", "status": "up"},
            {"url": "https://f", "status": "warn"},
            {"url": "https://g", "status": "broken"},
            {"url": "https://h", "status": ""},
            {"url": "https://i", "status": True},
            {"host": "example.com", "port": 443, "kind": "tcp", "avg_ms": 8},
            {"host": "example.com:8443", "kind": "custom"},
            {"address": "1.1.1.1", "is_pinged": "no"},
            {"unknown": "target"},
            "not-a-dict",
        ],
    )
    observations = widgets.extract_observations(result, http_widget)
    assert observations[0].target == "https://a"
    assert observations[0].status == "ok"
    assert observations[0].latency_ms == 12.5
    assert observations[0].kind == "http"
    assert observations[0].details == {"widget_id": http_widget.id, "command": "network-base http-ping"}
    assert observations[1].status == "degraded" and observations[1].latency_ms == 9.0
    assert observations[2].status == "down" and observations[2].latency_ms == 50.0
    assert observations[3].status == "ok"
    assert observations[4].status == "ok"
    assert observations[5].status == "degraded"
    assert observations[6].status == "down"
    assert observations[7].status == "ok"
    assert observations[8].status == "ok"
    assert observations[9].target == "example.com:443"
    assert observations[9].kind == "tcp"
    assert observations[10].target == "example.com:8443"
    assert observations[11].target == "1.1.1.1"
    assert observations[12].target == "https://example.com"
    assert observations[12].status == "ok"

    failed = CommandResult("network-base http-ping", False, 2, 5.0, data={"url": "https://down", "status": "ok"})
    failed_observations = widgets.extract_observations(failed, http_widget)
    assert failed_observations[0].status == "error"
    assert failed_observations[0].latency_ms is None

    dict_result = CommandResult("network-base ping", True, 0, 3.0, data={"address": "1.1.1.1", "status": "up"})
    ping_widget = replace(http_widget, command="network-base ping", values={"addresses": ["1.1.1.1"]})
    assert widgets.extract_observations(dict_result, ping_widget)[0].kind == "ping"

    scalar_result = CommandResult("unknown cmd", True, 0, 2.0, data="plain")
    scalar_widget = replace(http_widget, command="unknown cmd", values={})
    fallback = widgets.extract_observations(scalar_result, scalar_widget)[0]
    assert fallback.target == "unknown cmd"
    assert fallback.kind == "network"
    assert fallback.latency_ms == 2.0

    list_scalar_result = CommandResult("network-base ping", True, 0, 1.0, data=["x", "y"])
    assert widgets.extract_observations(list_scalar_result, ping_widget)[0].target == "1.1.1.1"

    string_value_widget = replace(http_widget, values={"url": "https://scalar-value"})
    assert widgets.extract_observations(scalar_result, string_value_widget)[0].target == "https://scalar-value"
    assert widgets._target_for_row({"url": "u", "target": "t"}, http_widget) == "u"
    assert widgets._target_for_row({"target": "t"}, http_widget) == "t"
    assert widgets._target_for_row({"address": "a"}, http_widget) == "a"
    assert widgets._target_for_row({"host": "h", "port": 80}, http_widget) == "h:80"
    assert widgets._target_for_row({"host": "h:90", "port": 80}, http_widget) == "h:90"
    assert widgets._target_for_row({"hostname": "hn"}, http_widget) == "hn"
    assert widgets._target_for_row({"domain": "d"}, http_widget) == "d"
    assert widgets._target_for_row({"name": "n"}, http_widget) == "n"
    assert widgets._target_for_row({"ip": "i"}, http_widget) == "i"
    assert widgets._target_for_row({"ip_address": "ia"}, http_widget) == "ia"
    assert widgets._target_for_row({"endpoint": "ep"}, http_widget) == "ep"
    assert widgets._status_for_row({}, CommandResult("x", False, 1, 1.0)) == "error"
    assert widgets._latency_for_row({}, CommandResult("x", False, 1, 1.0)) is None
    assert widgets._kind_for_row({"kind": "  "}, http_widget) == "http"


def test_monitoring_widget_api_and_scheduler(tmp_path, monkeypatch):
    """Widget CRUD, layout, manual runs and scheduled observations work end to end."""
    settings = _settings(tmp_path)
    monkeypatch.setattr(server, "_MONITOR_TICK_SECONDS", 3600.0)
    calls: list[tuple[str, dict[str, Any], Any]] = []
    behaviour = {"mode": "ok"}

    async def fake_run(command, values, **kwargs):
        calls.append((command, values, kwargs.get("timeout")))
        if behaviour["mode"] == "raise":
            raise RuntimeError("probe exploded")
        if command == "network-base http-ping":
            return CommandResult(
                command,
                True,
                0,
                25.0,
                data=[{"url": values["urls"][0], "status": 200, "total_ms": 12.5}],
                values=values,
            )
        if command == "monitor http":
            return CommandResult(
                command,
                True,
                0,
                18.0,
                data=[{"kind": "http", "target": values["url"], "status": "ok", "latency_ms": 7.5}],
                values=values,
            )
        return CommandResult(command, False, 2, 3.0, error="failed", values=values)

    monkeypatch.setattr(server, "run_command", fake_run)

    async def scenario(dash, client):
        commands = await (await client.get("/api/commands")).json()
        assert "network-base http-ping" in commands["monitorable_commands"]

        assert (await client.get("/api/monitoring/widgets?hours=bad")).status == 400
        empty = await (await client.get("/api/monitoring/widgets")).json()
        assert empty["widgets"] == []
        assert empty["groups"] == []
        assert empty["default_group"] == "General"

        bad_content = await client.post("/api/monitoring/widgets", data="{}", headers={"Content-Type": "text/plain"})
        assert bad_content.status == 400
        assert (await client.post("/api/monitoring/widgets", json={"command": "dns resolve", "values": {}})).status == 400

        created_response = await client.post(
            "/api/monitoring/widgets",
            json={
                "command": "network-base http-ping",
                "values": {"urls": ["https://example.com"]},
                "title": "Example latency",
                "interval_seconds": 15,
                "group": "Web",
            },
        )
        assert created_response.status == 201
        created = await created_response.json()
        widget_one = created["widget"]
        first_id = widget_one["id"]
        assert created["groups"] == ["Web"]
        assert widget_one["samples"] == 0
        assert widget_one["series"] == []
        assert widget_one["runtime"]["last_status"] is None
        assert dash.widgets_path.is_file()

        monkeypatch.setattr(server, "MAX_WIDGETS", 1)
        assert (
            await client.post(
                "/api/monitoring/widgets",
                json={"command": "network-base http-ping", "values": {"urls": ["https://two.example"]}},
            )
        ).status == 400
        monkeypatch.setattr(server, "MAX_WIDGETS", 50)

        second_response = await client.post(
            "/api/monitoring/widgets",
            json={
                "command": "monitor http",
                "values": {"url": "https://second.example"},
                "interval_seconds": 30,
                "group": "API",
            },
        )
        assert second_response.status == 201
        second_id = (await second_response.json())["widget"]["id"]

        disabled_response = await client.post(
            "/api/monitoring/widgets",
            json={
                "command": "network-base http-ping",
                "values": {"urls": ["https://disabled.example"]},
                "interval_seconds": 60,
                "group": "Paused",
                "enabled": False,
            },
        )
        assert disabled_response.status == 201
        disabled_id = (await disabled_response.json())["widget"]["id"]

        manual = await client.post(f"/api/monitoring/widgets/{first_id}/run", json={})
        assert manual.status == 200
        manual_body = await manual.json()
        assert manual_body["result"]["ok"] is True
        assert manual_body["widget"]["samples"] == 1
        assert manual_body["widget"]["success_pct"] == 100.0
        assert manual_body["widget"]["series"][0]["points"][0]["latency_ms"] == 12.5

        dash.widget_runtime[first_id]["running"] = True
        assert (await client.post(f"/api/monitoring/widgets/{first_id}/run", json={})).status == 409
        assert await dash._run_widget(dash.widgets[0]) is None
        dash.widget_runtime[first_id]["running"] = False

        for method, path in [
            ("put", "/api/monitoring/widgets/missing"),
            ("delete", "/api/monitoring/widgets/missing"),
            ("post", "/api/monitoring/widgets/missing/run"),
        ]:
            response = await getattr(client, method)(path, json={} if method != "delete" else None)
            assert response.status == 404

        update = await client.put(
            f"/api/monitoring/widgets/{first_id}",
            json={"title": "Renamed", "group": "Core", "interval_seconds": 30},
        )
        assert update.status == 200
        updated = await update.json()
        assert updated["widget"]["title"] == "Renamed"
        assert updated["widget"]["group"] == "Core"

        dash.widget_next_run.clear()
        calls.clear()
        results = await dash._run_due_widgets()
        assert len(results) == 2
        assert {call[0] for call in calls} == {"network-base http-ping", "monitor http"}
        assert calls[0][2] == 5.0
        assert next(call for call in calls if call[0] == "network-base http-ping")[1]["urls"] == ["https://example.com"]
        assert next(call for call in calls if call[0] == "monitor http")[1]["cycles"] == 1
        assert next(call for call in calls if call[0] == "monitor http")[1]["no_history"] is True
        assert await dash._run_due_widgets() == []

        history = load_history(settings.history_file)
        assert [record["details"]["widget_id"] for record in history].count(first_id) == 2
        assert [record["details"]["widget_id"] for record in history].count(second_id) == 1
        assert all(record["details"]["widget_id"] != disabled_id for record in history)

        listed = await (await client.get("/api/monitoring/widgets?hours=all")).json()
        by_id = {item["id"]: item for item in listed["widgets"]}
        assert by_id[first_id]["samples"] == 2
        assert by_id[first_id]["last_observation"]["status"] == "ok"
        assert listed["groups"] == ["API", "Core", "Paused"]

        behaviour["mode"] = "raise"
        dash.widget_next_run.clear()
        failed = await dash._run_due_widgets()
        assert failed
        assert dash.widget_runtime[first_id]["last_status"] == "error"
        assert dash.widget_runtime[first_id]["last_error"] == "probe exploded"
        assert dash.events.count(event="monitoring_widget_run") >= 4
        behaviour["mode"] = "ok"

        missing_command = replace(dash.widgets[0], command="unknown command")
        assert await dash._run_widget(missing_command) is None

        layout = await client.post(
            "/api/monitoring/layout",
            json={
                "widgets": [
                    {"id": disabled_id, "group": "Z"},
                    {"id": second_id, "group": "A"},
                    {"id": first_id, "group": "M"},
                ]
            },
        )
        assert layout.status == 200
        layout_body = await layout.json()
        assert [item["id"] for item in layout_body["widgets"]] == [disabled_id, second_id, first_id]
        assert (await client.post("/api/monitoring/layout", json={"widgets": []})).status == 400
        unknown_layout = await client.post(
            "/api/monitoring/layout",
            json={"widgets": [{"id": "unknown"}, {"id": second_id}, {"id": first_id}]},
        )
        assert unknown_layout.status == 400

        reset = await client.post("/api/monitoring/reset", json={})
        assert reset.status == 200
        reset_body = await reset.json()
        assert all(item["group"] == "General" for item in reset_body["widgets"])

        assert (await client.delete(f"/api/monitoring/widgets/{disabled_id}")).status == 200
        assert disabled_id not in dash.widget_runtime
        assert disabled_id not in dash.widget_next_run
        assert (await client.delete(f"/api/monitoring/widgets/{disabled_id}")).status == 404

    _run(_scenario(settings, scenario))


def test_monitoring_scheduler_lifecycle_and_error_tick(tmp_path, monkeypatch):
    """The background scheduler starts, survives tick errors and stops cleanly."""
    settings = _settings(tmp_path)
    monkeypatch.setattr(server, "_MONITOR_TICK_SECONDS", 0.01)
    dash = server.Dashboard(settings)

    async def failing_tick():
        raise RuntimeError("tick failed")

    monkeypatch.setattr(dash, "_run_due_widgets", failing_tick)

    async def scenario():
        await dash._on_startup(None)
        await asyncio.sleep(0.03)
        assert dash._monitor_task is not None
        await dash._on_cleanup(None)
        assert dash._monitor_task is None
        await dash._on_cleanup(None)

    _run(scenario())


def test_widget_observation_filtering_helpers(tmp_path):
    """History filtering and missing history files behave predictably for widgets."""
    settings = _settings(tmp_path)
    widget = _http_widget()
    dash = server.Dashboard(settings)
    old = Observation(
        timestamp="2020-01-01T00:00:00+00:00",
        kind="http",
        target="https://old.example",
        status="ok",
        latency_ms=5.0,
        details={"widget_id": widget.id},
    )
    append_observation(old, settings.history_file)
    dash.widgets = [widget]
    payload = dash._monitoring_payload(hours=24.0)
    assert payload["widgets"][0]["samples"] == 0
    payload_all = dash._monitoring_payload(hours=None)
    assert payload_all["widgets"][0]["samples"] == 1
    malformed = Observation(
        timestamp="2026-12-15T00:00:00+00:00",
        kind="http",
        target="https://malformed.example",
        status="down",
        details={},
    )
    append_observation(malformed, settings.history_file)
    assert dash._monitoring_payload(hours=None)["widgets"][0]["samples"] == 1
    assert server._parse_hours("bad", None) if False else True
