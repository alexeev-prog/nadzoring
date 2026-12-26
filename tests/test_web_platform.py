"""Tests for platform dashboard APIs: tools, alerts, tokens, backup, versions and streaming."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import aiohttp
from aiohttp.test_utils import TestClient, TestServer

from nadzoring.history import Observation, append_observation, utc_now
from nadzoring.pipeline import store, versions
from nadzoring.web import server
from nadzoring.web.catalog import catalog_index
from nadzoring.web.runner import CommandResult


def _run(coro):
    """Run an async scenario."""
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
        config_file=tmp_path / "nadzoring.toml",
    )


async def _scenario(settings: server.WebSettings, callback):
    """Run an async scenario against a live test dashboard."""
    dash = server.Dashboard(settings)
    app = dash.build()
    client = TestClient(TestServer(app), cookie_jar=aiohttp.CookieJar(unsafe=True))
    await client.start_server()
    try:
        return await callback(dash, client)
    finally:
        await client.close()


def test_thirdparty_notifications_and_alerts_api(tmp_path: Path, monkeypatch):
    """Third-party editor, Telegram notifications and alert endpoints work end to end."""
    settings = _settings(tmp_path)
    notify_calls: list[tuple[str, str]] = []
    telegram_result = [(True, "ok")]

    async def fake_telegram(bot_token: str, chat_id: str, text: str, **_kwargs: Any):
        return telegram_result[0]

    async def fake_notify(config: Any, event: str, text: str, **_kwargs: Any):
        notify_calls.append((event, text))
        return True, "ok"

    monkeypatch.setattr(server, "send_telegram_message", fake_telegram)
    monkeypatch.setattr(server, "notify_event", fake_notify)

    async def scenario(dash, client):
        tools = await client.get("/api/thirdparty/tools")
        assert tools.status == 200
        tool_payload = {
            "tools": [{
                "name": "demo",
                "binary": "/bin/echo",
                "description": "Demo",
                "enabled": True,
                "args": [],
                "allowed_args": [],
                "blocked_args": [],
                "timeout": 5,
                "presets": {},
            }],
            "default_timeout": 12,
        }
        updated_tools = await client.put("/api/thirdparty/tools", json=tool_payload)
        assert updated_tools.status == 200
        tool_data = await updated_tools.json()
        assert tool_data["default_timeout"] == 12.0
        assert "demo" in [tool["name"] for tool in tool_data["tools"]]

        listing = await client.get("/api/notifications")
        assert listing.status == 200
        assert "alert" in (await listing.json())["events"]
        missing_token = await client.post("/api/notifications/test", json={})
        assert missing_token.status == 400
        invalid_message = await client.post("/api/notifications/test", json={"message": " "})
        assert invalid_message.status == 400

        configured = await client.put("/api/notifications", json={
            "telegram_bot_token": "123:abc",
            "telegram_chat_id": "42",
            "telegram_enabled": True,
            "events": ["alert", "command_failure", "pipeline_failure", "monitoring_failure"],
        })
        assert configured.status == 200
        notifications_payload = await configured.json()
        assert notifications_payload["notifications"]["telegram_bot_token_configured"] is True
        assert notifications_payload["notifications"]["telegram_enabled"] is True

        sent = await client.post("/api/notifications/test", json={"message": " hello "})
        assert sent.status == 200
        assert (await sent.json())["sent"] is True
        telegram_result[0] = (False, "down")
        failed = await client.post("/api/notifications/test", json={})
        assert failed.status == 502
        assert "down" in (await failed.json())["error"]

        alerts_list = await client.get("/api/alerts")
        assert alerts_list.status == 200
        created = await client.post("/api/alerts", json={
            "name": "Latency watch",
            "kind": "latency_threshold",
            "target": "http",
            "threshold": 50,
            "notify_telegram": True,
        })
        assert created.status == 201
        alert = await created.json()
        alert_id = alert["id"]
        missing_update = await client.put("/api/alerts/missing", json={"name": "x"})
        assert missing_update.status == 404
        updated = await client.put(f"/api/alerts/{alert_id}", json={"name": "Renamed", "threshold": 75})
        assert updated.status == 200
        assert (await updated.json())["threshold"] == 75.0

        append_observation(
            Observation(timestamp=utc_now(), kind="http", target="example.com", status="ok", latency_ms=100),
            settings.history_file,
        )
        checked = await client.post("/api/alerts/check", json={})
        assert checked.status == 200
        triggered = (await checked.json())["triggered"]
        assert len(triggered) == 1
        assert triggered[0]["name"] == "Renamed"
        assert any(event == "alert" for event, _text in notify_calls)

        missing_delete = await client.delete("/api/alerts/missing")
        assert missing_delete.status == 404
        deleted = await client.delete(f"/api/alerts/{alert_id}")
        assert deleted.status == 200
        crypto = await client.put("/api/settings", json={"crypto_mode": True})
        assert crypto.status == 200
        assert (await crypto.json())["preferences"]["crypto_mode"] is True
        protected = await client.get("/api/settings")
        assert protected.headers["Cross-Origin-Embedder-Policy"] == "require-corp"
        assert protected.headers["X-DNS-Prefetch-Control"] == "off"
        assert protected.headers["Origin-Agent-Cluster"] == "?1"

    _run(_scenario(settings, scenario))


def test_tokens_retention_backup_and_failure_run_api(tmp_path: Path, monkeypatch):
    """Token auth, retention, backup round-trip and failure notifications work."""
    settings = _settings(tmp_path)
    notify_events: list[str] = []

    async def failing_run(command: str, values: dict[str, Any], **_kwargs: Any):
        return CommandResult(command, False, 1, 1.0, stderr="err", error="boom", values=values)

    async def fake_notify(config: Any, event: str, text: str, **_kwargs: Any):
        notify_events.append(event)
        return True, "ok"

    monkeypatch.setattr(server, "run_command", failing_run)
    monkeypatch.setattr(server, "notify_event", fake_notify)

    async def scenario(dash, client):
        configured = await client.put("/api/notifications", json={
            "telegram_bot_token": "123:abc",
            "telegram_chat_id": "42",
            "telegram_enabled": True,
            "events": ["command_failure", "alert"],
        })
        assert configured.status == 200

        run = await client.post("/api/run", json={"command": "dns idn", "values": {}})
        assert run.status == 200
        assert (await run.json())["ok"] is False
        assert notify_events == ["command_failure"]

        listing_before = await client.get("/api/tokens")
        assert listing_before.status == 200
        assert (await listing_before.json())["tokens"] == []
        created_viewer = await client.post("/api/tokens", json={"name": "Viewer", "role": "viewer"})
        assert created_viewer.status == 201
        viewer = await created_viewer.json()
        viewer_secret = viewer.pop("token")
        assert viewer_secret.startswith("nz_")
        created_admin = await client.post("/api/tokens", json={"name": "Admin", "role": "admin"})
        assert created_admin.status == 201
        admin = await created_admin.json()
        admin_secret = admin.pop("token")
        listing = await client.get("/api/tokens")
        assert listing.status == 200
        listed = await listing.json()
        assert len(listed["tokens"]) == 2
        assert "token_hash" not in listed["tokens"][0]
        assert set(listed["roles"]) == {"admin", "operator", "viewer"}

        missing_update = await client.put("/api/tokens/missing", json={"name": "x"})
        assert missing_update.status == 404
        renamed = await client.put(f"/api/tokens/{viewer['id']}", json={"name": "Viewer 2", "enabled": True})
        assert renamed.status == 200
        assert (await renamed.json())["name"] == "Viewer 2"

        bad_bearer = await client.get("/api/settings", headers={"Authorization": "Bearer nz_invalid"})
        assert bad_bearer.status == 401
        viewer_get = await client.get("/api/settings", headers={"Authorization": f"Bearer {viewer_secret}"})
        assert viewer_get.status == 200
        viewer_post = await client.post(
            "/api/alerts",
            json={"name": "Denied", "kind": "pipeline_failure"},
            headers={"Authorization": f"Bearer {viewer_secret}"},
        )
        assert viewer_post.status == 403
        admin_get = await client.get("/api/tokens", headers={"Authorization": f"Bearer {admin_secret}"})
        assert admin_get.status == 200

        missing_delete = await client.delete("/api/tokens/missing")
        assert missing_delete.status == 404
        deleted = await client.delete(f"/api/tokens/{viewer['id']}")
        assert deleted.status == 200

        retention = await client.post("/api/retention/prune", json={})
        assert retention.status == 200
        assert set((await retention.json())["removed"]) == {"runs", "reports", "history", "events", "artifacts"}

        exported = await client.get("/api/backup/export")
        assert exported.status == 200
        assert "attachment" in exported.headers["Content-Disposition"]
        bundle = await exported.json()
        assert bundle["format"] == server.BACKUP_FORMAT
        restored = await client.post("/api/backup/import", json={"backup": bundle})
        assert restored.status == 200
        restored_payload = await restored.json()
        assert restored_payload["restored"] is True
        assert restored_payload["counts"]["tokens"] == len(bundle["tokens"])
        raw_restored = await client.post("/api/backup/import", json=bundle)
        assert raw_restored.status == 200

    _run(_scenario(settings, scenario))


def test_pipeline_templates_versions_diff_restore_api(tmp_path: Path, monkeypatch):
    """Template, version history, diff and restore endpoints handle success and errors."""
    settings = _settings(tmp_path)
    index = catalog_index()
    pipeline = store.create_pipeline(
        {"name": "Versioned", "steps": [{"command": "dns idn"}]},
        index=index,
        path=settings.pipelines_file,
    )
    changed = store.update_pipeline(
        pipeline["id"],
        {"name": "Versioned 2", "steps": [{"command": "dns idn"}]},
        index=index,
        path=settings.pipelines_file,
    )
    assert changed is not None
    gone = store.create_pipeline(
        {"name": "Gone", "steps": [{"command": "dns idn"}]},
        index=index,
        path=settings.pipelines_file,
    )
    store.delete_pipeline(gone["id"], path=settings.pipelines_file)

    async def scenario(dash, client):
        templates = await client.get("/api/pipelines/templates")
        assert templates.status == 200
        template_list = (await templates.json())["templates"]
        assert template_list
        template = await client.get("/api/pipelines/templates/dns-audit", params={"name": "Custom"})
        assert template.status == 200
        assert (await template.json())["pipeline"]["name"] == "Custom"

        missing_versions = await client.get("/api/pipelines/missing/versions")
        assert missing_versions.status == 404
        listed = await client.get(f"/api/pipelines/{pipeline['id']}/versions")
        assert listed.status == 200
        assert [item["version"] for item in (await listed.json())["versions"]] == [1, 2]

        bad_version = await client.get(f"/api/pipelines/{pipeline['id']}/versions/bad")
        assert bad_version.status == 400
        missing_version = await client.get(f"/api/pipelines/{pipeline['id']}/versions/99")
        assert missing_version.status == 404
        version_one = await client.get(f"/api/pipelines/{pipeline['id']}/versions/1")
        assert version_one.status == 200
        assert (await version_one.json())["document"]["name"] == "Versioned"

        diff = await client.get(f"/api/pipelines/{pipeline['id']}/diff", params={"from": 1, "to": 2})
        assert diff.status == 200
        diff_payload = await diff.json()
        assert any(change["path"] == "name" for change in diff_payload["changes"])
        bad_diff = await client.get(f"/api/pipelines/{pipeline['id']}/diff", params={"from": "x", "to": 2})
        assert bad_diff.status == 400
        missing_diff = await client.get(f"/api/pipelines/{pipeline['id']}/diff", params={"from": 1, "to": 99})
        assert missing_diff.status == 404

        bad_restore_version = await client.post(f"/api/pipelines/{pipeline['id']}/versions/bad/restore")
        assert bad_restore_version.status == 400
        missing_restore = await client.post(f"/api/pipelines/{pipeline['id']}/versions/99/restore")
        assert missing_restore.status == 404
        restored = await client.post(f"/api/pipelines/{pipeline['id']}/versions/1/restore")
        assert restored.status == 200
        assert (await restored.json())["name"] == "Versioned"
        monkeypatch.setattr(server, "update_pipeline", lambda *_a, **_k: None)
        missing_pipeline = await client.post(f"/api/pipelines/{pipeline['id']}/versions/1/restore")
        assert missing_pipeline.status == 404
        gone_restore = await client.post(f"/api/pipelines/{gone['id']}/versions/1/restore")
        assert gone_restore.status == 404

    _run(_scenario(settings, scenario))


def test_pipeline_streaming_and_cancel_api(tmp_path: Path, monkeypatch):
    """SSE pipeline streaming emits events, cleans up runs and handles cancellation."""
    settings = _settings(tmp_path)
    pipeline = store.create_pipeline(
        {"name": "Streamed", "steps": [{"command": "dns idn"}]},
        index=catalog_index(),
        path=settings.pipelines_file,
    )
    executed: list[dict[str, Any]] = []

    async def fake_execute(pipeline_doc, **kwargs):
        run_id = kwargs.get("run_id")
        executed.append({"pipeline": pipeline_doc, **kwargs})
        on_event = kwargs.get("on_event")
        await on_event({"type": "started", "run_id": run_id, "pipeline": pipeline_doc["id"]})
        if kwargs.get("inputs") is None:
            await on_event({"type": "log", "message": "hello"})
        return {
            "run_id": run_id,
            "ok": True,
            "status": "passed",
            "steps": [],
            "stages": [],
            "logs": [],
            "artifacts": [],
        }

    monkeypatch.setattr(server, "execute_pipeline", fake_execute)

    async def scenario(dash, client):
        missing = await client.post("/api/pipelines/missing/stream", json={})
        assert missing.status == 404
        bad_inputs = await client.post(
            f"/api/pipelines/{pipeline['id']}/stream",
            json={"inputs": []},
        )
        assert bad_inputs.status == 400
        streamed = await client.post(
            f"/api/pipelines/{pipeline['id']}/stream",
            json={"inputs": {"host": "example.com"}, "timeout": 10},
        )
        assert streamed.status == 200
        body = await streamed.text()
        assert "data:" in body
        assert '"type": "started"' in body
        assert '"type": "saved"' in body
        assert executed[-1]["inputs"] == {"host": "example.com"}
        assert dash.active_pipeline_runs == {}

        missing_cancel = await client.post("/api/pipelines/runs/missing/cancel")
        assert missing_cancel.status == 404
        cancel_event = asyncio.Event()
        dash.active_pipeline_runs["active1"] = {"cancel": cancel_event, "pipeline_id": pipeline["id"]}
        cancelled = await client.post("/api/pipelines/runs/active1/cancel")
        assert cancelled.status == 200
        assert cancel_event.is_set()
        assert (await cancelled.json())["cancelling"] is True
        dash.active_pipeline_runs.pop("active1", None)

        cancelled_flag: list[bool] = []
        cancelled_event = asyncio.Event()

        async def slow_execute(pipeline_doc, **kwargs):
            on_event = kwargs.get("on_event")
            await on_event({"type": "started", "run_id": kwargs.get("run_id")})
            try:
                await asyncio.sleep(5)
            except asyncio.CancelledError:
                cancelled_flag.append(True)
                cancelled_event.set()
                raise
            return {"ok": True, "steps": [], "stages": [], "logs": [], "artifacts": []}

        async def broken_stream(_response, queue):
            await queue.get()
            raise ConnectionResetError("client gone")

        monkeypatch.setattr(server, "execute_pipeline", slow_execute)
        dash._stream_sse = broken_stream
        reset = await client.post(f"/api/pipelines/{pipeline['id']}/stream", json={})
        assert reset.status == 200
        await asyncio.wait_for(cancelled_event.wait(), timeout=1.0)
        assert cancelled_flag == [True]

    _run(_scenario(settings, scenario))
