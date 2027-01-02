"""Tests for web MCP endpoints, token purposes and [mcp] configuration."""

from __future__ import annotations

import asyncio
import socket
import sys
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer

from nadzoring import config as config_module
from nadzoring.mcp import sdk as mcp_sdk
from nadzoring.web import server, tokens


def _run(coro: Any) -> Any:
    """Run an async scenario."""
    return asyncio.run(coro)


def _free_port() -> int:
    """Reserve and release an ephemeral loopback port."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _settings(tmp_path: Path, **overrides: Any) -> server.WebSettings:
    """Create isolated dashboard settings."""
    static = tmp_path / "static"
    static.mkdir(exist_ok=True)
    (static / "index.html").write_text("<h1>dash</h1>", encoding="utf-8")
    base: dict[str, Any] = {
        "static_dir": static,
        "pipelines_file": tmp_path / "pipelines.json",
        "history_file": tmp_path / "history.jsonl",
        "reports_dir": tmp_path / "reports",
        "log_file": tmp_path / "events.jsonl",
        "auth_file": tmp_path / "auth.json",
        "run_timeout": 5.0,
        "config_file": tmp_path / "nadzoring.toml",
    }
    base.update(overrides)
    return server.WebSettings(**base)


async def _scenario(settings: server.WebSettings, callback: Any) -> Any:
    """Run a scenario against a live test dashboard."""
    dash = server.Dashboard(settings)
    client = TestClient(TestServer(dash.build()), cookie_jar=aiohttp.CookieJar(unsafe=True))
    await client.start_server()
    try:
        return await callback(dash, client)
    finally:
        await client.close()


def test_mcp_config_section_defaults_validation_template_and_as_dict(tmp_path: Path):
    """[mcp] config parses, validates, flattens and flows into WebSettings."""
    defaults = config_module.NadzoringConfig()
    assert defaults.mcp_allow_mutating is False
    assert defaults.mcp_host == "127.0.0.1"
    assert defaults.mcp_port == 8766

    loaded = config_module.config_from_mapping({
        "mcp": {"allow_mutating": True, "host": " ::1 ", "port": 9123},
    })
    assert loaded.mcp_allow_mutating is True
    assert loaded.mcp_host == "::1"
    assert loaded.mcp_port == 9123

    broken = config_module.config_from_mapping({"mcp": "broken"})
    assert broken.mcp_allow_mutating is False
    assert broken.mcp_host == "127.0.0.1"
    assert broken.mcp_port == 8766

    invalid = config_module.config_from_mapping({
        "mcp": {"allow_mutating": "yes", "host": "", "port": True},
    })
    assert invalid.mcp_allow_mutating is False
    assert invalid.mcp_host == "127.0.0.1"
    assert invalid.mcp_port == 8766

    template = config_module.CONFIG_TEMPLATE
    assert "[mcp]" in template
    assert "allow_mutating = false" in template
    assert "port = 8766" in template

    flat = config_module.config_as_dict(loaded)
    assert flat["mcp_allow_mutating"] is True
    assert flat["mcp_host"] == "::1"
    assert flat["mcp_port"] == 9123

    settings = server.settings_from_config(
        loaded,
        auth_file=tmp_path / "auth.json",
        reports_dir=tmp_path / "reports",
        log_file=tmp_path / "events.jsonl",
    )
    assert settings.mcp_allow_mutating is True
    assert settings.mcp_host == "::1"
    assert settings.mcp_port == 9123

    custom_config = tmp_path / "custom.toml"
    custom_config.write_text('[mcp]\nhost = "::1"\nport = 9123\n', encoding="utf-8")
    loaded_custom = config_module.load_config(custom_config)
    custom_settings = server.settings_from_config(
        loaded_custom,
        auth_file=tmp_path / "auth.json",
        reports_dir=tmp_path / "reports",
        log_file=tmp_path / "events.jsonl",
    )
    assert custom_settings.config_file == custom_config


def test_token_purpose_validation_persistence_and_scope(tmp_path: Path):
    """Token purpose defaults to web, validates, persists and filters scopes."""
    web_record, web_secret = tokens.create_token({"name": "web", "role": "viewer"}, [])
    assert web_record["purpose"] == "web"
    mcp_record, mcp_secret = tokens.create_token(
        {"name": "mcp", "role": "operator", "purpose": "mcp"},
        [web_record],
    )
    both_record, both_secret = tokens.create_token(
        {"name": "both", "role": "admin", "purpose": "both"},
        [web_record, mcp_record],
    )
    assert mcp_record["purpose"] == "mcp"
    assert both_record["purpose"] == "both"

    legacy = dict(web_record)
    legacy.pop("purpose")
    assert tokens.parse_token_record(legacy)["purpose"] == "web"
    assert tokens.parse_token_record({**web_record, "purpose": "other"}) is None
    assert tokens.parse_token_record({**web_record, "purpose": 5}) is None
    assert tokens.public_token(mcp_record)["purpose"] == "mcp"
    assert "token_hash" not in tokens.public_token(mcp_record)

    with pytest.raises(ValueError, match="purpose must be one of"):
        tokens.create_token({"name": "bad", "role": "viewer", "purpose": "bad"}, [])
    with pytest.raises(ValueError, match="purpose must be one of"):
        tokens.update_token(web_record, {"purpose": "bad"})
    assert tokens.update_token(web_record, {"purpose": "both"})["purpose"] == "both"
    assert tokens.update_token(web_record, {"name": "renamed"})["purpose"] == "web"

    assert tokens.purpose_allows("both", "web") is True
    assert tokens.purpose_allows("both", "mcp") is True
    assert tokens.purpose_allows("web", "web") is True
    assert tokens.purpose_allows("web", "mcp") is False
    assert tokens.purpose_allows("mcp", "mcp") is True
    assert tokens.purpose_allows("mcp", "web") is False
    assert tokens.role_allows("operator", "POST", "/api/mcp/preflight") is False
    assert tokens.role_allows("operator", "POST", "/api/mcp/server/start") is False
    assert tokens.role_allows("admin", "POST", "/api/mcp/preflight") is True
    assert tokens.role_allows("admin", "POST", "/api/mcp/server/start") is True

    store = tmp_path / "tokens.json"
    tokens.save_tokens(
        [web_record, mcp_record, both_record, {**web_record, "id": "badbadbadbad", "purpose": "other"}],
        store,
    )
    loaded = tokens.load_tokens(store)
    assert [record["purpose"] for record in loaded] == ["web", "mcp", "both"]

    web_only = tmp_path / "web_only.json"
    tokens.save_tokens([web_record], web_only)
    assert tokens.authenticate_token(web_only, web_secret, purpose="mcp") is None
    assert tokens.authenticate_token(web_only, web_secret, purpose="web") is not None

    mcp_only = tmp_path / "mcp_only.json"
    tokens.save_tokens([mcp_record], mcp_only)
    assert tokens.authenticate_token(mcp_only, mcp_secret, purpose="web") is None
    assert tokens.authenticate_token(mcp_only, mcp_secret, purpose="mcp") is not None

    both_only = tmp_path / "both_only.json"
    tokens.save_tokens([both_record], both_only)
    assert tokens.authenticate_token(both_only, both_secret, purpose="web") is not None
    assert tokens.authenticate_token(both_only, both_secret, purpose="mcp") is not None

    legacy_store = tmp_path / "legacy.json"
    tokens.save_tokens([legacy], legacy_store)
    assert tokens.load_tokens(legacy_store)[0]["purpose"] == "web"
    assert tokens.authenticate_token(legacy_store, web_secret, purpose="mcp") is None
    assert tokens.authenticate_token(legacy_store, web_secret, purpose="web") is not None


def test_web_mcp_status_catalog_and_token_api(tmp_path: Path, monkeypatch):
    """Web UI API exposes MCP status/catalog and purpose-aware token CRUD."""
    settings = _settings(tmp_path, mcp_host="127.0.0.1", mcp_port=9000, mcp_allow_mutating=False)

    async def scenario(dash: Any, client: TestClient) -> None:
        status = await client.get("/api/mcp/status")
        assert status.status == 200
        status_payload = await status.json()
        assert status_payload["sdk_installed"] is True
        assert status_payload["transport"] == "stdio"
        assert status_payload["host"] == "127.0.0.1"
        assert status_payload["port"] == 9000
        assert status_payload["endpoint"] == "/mcp"
        assert status_payload["loopback_only"] is True
        assert status_payload["allow_mutating"] is False
        assert status_payload["server"]["state"] == "stopped"
        assert status_payload["server"]["running"] is False
        assert status_payload["server"]["url"] == "http://127.0.0.1:9000/mcp"
        assert status_payload["snippets"]["stdio"]["claude_desktop"]["mcpServers"]["nadzoring"]["args"] == [
            "mcp",
            "serve",
        ]
        assert (
            status_payload["snippets"]["http"]["cursor"]["mcpServers"]["nadzoring"]["url"]
            == "http://127.0.0.1:9000/mcp"
        )
        assert status_payload["snippets"]["stdio"]["opencode"]["mcp"]["servers"]["nadzoring"]["type"] == "local"
        assert (
            status_payload["snippets"]["http"]["opencode"]["mcp"]["servers"]["nadzoring"]["url"]
            == "http://127.0.0.1:9000/mcp"
        )
        assert status_payload["snippets"]["http"]["opencode"]["mcp"]["servers"]["nadzoring"]["oauth"] is False

        catalog = await client.get("/api/mcp/catalog")
        assert catalog.status == 200
        payload = await catalog.json()
        assert payload["available"] is True
        assert payload["allow_mutating"] is False
        assert len(payload["tools"]) == 27
        assert len(payload["prompts"]) == 5
        assert len(payload["resources"]) == 3
        assert all("input_schema" in tool and "annotations" in tool for tool in payload["tools"])
        assert all(tool["mutating"] is False for tool in payload["tools"])

        listing = await client.get("/api/tokens")
        assert (await listing.json())["tokens"] == []
        web_resp = await client.post("/api/tokens", json={"name": "web", "role": "viewer"})
        assert web_resp.status == 201
        web_token = await web_resp.json()
        assert web_token["purpose"] == "web"
        mcp_resp = await client.post(
            "/api/tokens",
            json={"name": "mcp", "role": "viewer", "purpose": "mcp"},
        )
        assert mcp_resp.status == 201
        mcp_token = await mcp_resp.json()
        assert mcp_token["purpose"] == "mcp"
        both_resp = await client.post(
            "/api/tokens",
            json={"name": "both", "role": "operator", "purpose": "both"},
        )
        assert both_resp.status == 201
        both_token = await both_resp.json()
        assert both_token["purpose"] == "both"
        invalid_resp = await client.post(
            "/api/tokens",
            json={"name": "bad", "role": "viewer", "purpose": "invalid"},
        )
        assert invalid_resp.status == 400

        updated = await client.put(
            f"/api/tokens/{mcp_token['id']}",
            json={"purpose": "both", "enabled": True},
        )
        assert updated.status == 200
        assert (await updated.json())["purpose"] == "both"
        invalid_update = await client.put(
            f"/api/tokens/{mcp_token['id']}",
            json={"purpose": "invalid"},
        )
        assert invalid_update.status == 400
        restored = await client.put(f"/api/tokens/{mcp_token['id']}", json={"purpose": "mcp"})
        assert (await restored.json())["purpose"] == "mcp"
        all_tokens = await (await client.get("/api/tokens")).json()
        assert {item["purpose"] for item in all_tokens["tokens"]} == {"web", "mcp", "both"}

        web_headers = {"Authorization": f"Bearer {web_token['token']}"}
        mcp_headers = {"Authorization": f"Bearer {mcp_token['token']}"}
        both_headers = {"Authorization": f"Bearer {both_token['token']}"}
        assert (await client.get("/api/commands", headers=web_headers)).status == 200
        assert (await client.get("/api/commands", headers=mcp_headers)).status == 401
        assert (await client.get("/api/commands", headers=both_headers)).status == 200

        with monkeypatch.context() as patch:
            patch.setitem(sys.modules, "nadzoring.mcp.resources", None)
            fallback = await client.get("/api/mcp/catalog")
            fallback_payload = await fallback.json()
            assert fallback_payload == {
                "available": False,
                "allow_mutating": False,
                "tools": [],
                "prompts": [],
                "resources": [],
            }

        with monkeypatch.context() as patch:
            def missing(_name: str, _package: str | None = None) -> Any:
                raise ModuleNotFoundError("No module named 'mcp'", name="mcp")

            patch.setattr(mcp_sdk.importlib, "import_module", missing)
            missing_status = await (await client.get("/api/mcp/status")).json()
            assert missing_status["sdk_installed"] is False

    _run(_scenario(settings, scenario))


def test_web_mcp_status_and_catalog_with_mutating_enabled(tmp_path: Path):
    """Mutating exposure is reflected in the status and catalogue endpoints."""
    settings = _settings(tmp_path, mcp_host="::1", mcp_port=9123, mcp_allow_mutating=True)

    async def scenario(dash: Any, client: TestClient) -> None:
        status = await (await client.get("/api/mcp/status")).json()
        assert status["host"] == "::1"
        assert status["port"] == 9123
        assert status["allow_mutating"] is True
        assert status["server"]["url"] == "http://[::1]:9123/mcp"
        assert status["snippets"]["http"]["claude_desktop"]["mcpServers"]["nadzoring"]["url"] == "http://[::1]:9123/mcp"
        assert status["snippets"]["http"]["opencode"]["mcp"]["servers"]["nadzoring"]["url"] == "http://[::1]:9123/mcp"
        catalog = await (await client.get("/api/mcp/catalog")).json()
        assert catalog["allow_mutating"] is True
        assert len(catalog["tools"]) == 44
        assert any(tool["mutating"] for tool in catalog["tools"])

    _run(_scenario(settings, scenario))


def test_web_mcp_server_preflight_start_stop_and_logs(tmp_path: Path):
    """Dashboard API checks, starts, stops and streams logs for the MCP server."""
    port = _free_port()
    settings = _settings(tmp_path, mcp_port=port, config_file=tmp_path / "nadzoring.toml")

    async def scenario(dash: Any, client: TestClient) -> None:
        preflight = await client.post("/api/mcp/preflight", json={})
        assert preflight.status == 200
        preflight_payload = await preflight.json()
        assert preflight_payload["ok"] is True
        assert [check["id"] for check in preflight_payload["checks"]] == ["sdk", "host", "port"]
        assert all(check["ok"] for check in preflight_payload["checks"])
        assert preflight_payload["host"] == "127.0.0.1"
        assert preflight_payload["port"] == port
        assert preflight_payload["transport"] == "http"

        logs = await (await client.get("/api/mcp/logs")).json()
        assert logs == {"lines": [], "total": 0}

        started = await client.post("/api/mcp/server/start", json={})
        assert started.status == 200
        started_payload = await started.json()
        assert started_payload["server"]["state"] == "running"
        assert started_payload["server"]["running"] is True
        assert started_payload["server"]["url"] == f"http://127.0.0.1:{port}/mcp"

        status = await (await client.get("/api/mcp/status")).json()
        assert status["server"]["running"] is True
        assert status["server"]["uptime_seconds"] >= 0

        duplicate = await client.post("/api/mcp/server/start", json={})
        assert duplicate.status == 409

        running_preflight = await (await client.post("/api/mcp/preflight", json={})).json()
        assert running_preflight["ok"] is False
        assert running_preflight["checks"][2]["ok"] is False

        logs_payload = await (await client.get("/api/mcp/logs?limit=50")).json()
        assert logs_payload["total"] > 0
        assert any("MCP server" in line["message"] for line in logs_payload["lines"])
        assert all({"time", "level", "message"} <= set(line) for line in logs_payload["lines"])

        assert (await client.get("/api/mcp/logs?limit=abc")).status == 400
        assert (await client.get("/api/mcp/logs?limit=0")).status == 400
        assert (await client.get("/api/mcp/logs?limit=1001")).status == 400

        stopped = await client.post("/api/mcp/server/stop", json={})
        assert stopped.status == 200
        stopped_payload = await stopped.json()
        assert stopped_payload["server"]["state"] == "stopped"
        assert stopped_payload["server"]["running"] is False
        assert stopped_payload["server"]["uptime_seconds"] == 0

        stopped_again = await client.post("/api/mcp/server/stop", json={})
        assert stopped_again.status == 200
        assert (await stopped_again.json())["server"]["state"] == "stopped"

        after_stop_logs = await (await client.get("/api/mcp/logs")).json()
        assert any("stopped" in line["message"].lower() for line in after_stop_logs["lines"])

        restarted = await client.post("/api/mcp/server/start", json={})
        assert restarted.status == 200
        assert (await restarted.json())["server"]["running"] is True

    _run(_scenario(settings, scenario))


def test_web_mcp_server_preflight_failures_and_start_error(tmp_path: Path):
    """Preflight failures reject start and build failures return a server error."""
    invalid_settings = _settings(tmp_path, mcp_port=0, config_file=tmp_path / "nadzoring.toml")

    async def invalid_scenario(_dash: Any, client: TestClient) -> None:
        preflight = await (await client.post("/api/mcp/preflight", json={})).json()
        assert preflight["ok"] is False
        assert preflight["checks"][2]["ok"] is False
        started = await client.post("/api/mcp/server/start", json={})
        assert started.status == 400
        payload = await started.json()
        assert payload["error"] == "MCP server preflight failed"
        assert payload["preflight"]["ok"] is False

    _run(_scenario(invalid_settings, invalid_scenario))

    class _BrokenManager(server.McpServerManager):
        def _build_server(self) -> Any:
            raise RuntimeError("build exploded")

    port = _free_port()
    broken_settings = _settings(tmp_path, mcp_port=port, config_file=tmp_path / "nadzoring.toml")

    async def broken_scenario(dash: Any, client: TestClient) -> None:
        dash.mcp_manager = _BrokenManager(
            host="127.0.0.1",
            port=port,
            allow_mutating=False,
            tokens_file=dash.tokens_file,
            config_file=broken_settings.config_file,
        )
        started = await client.post("/api/mcp/server/start", json={})
        assert started.status == 500
        payload = await started.json()
        assert "build exploded" in payload["error"]
        assert payload["server"]["state"] == "error"

    _run(_scenario(broken_settings, broken_scenario))


def test_web_mcp_server_stop_timeout_returns_error(tmp_path: Path):
    """A stop timeout is surfaced as an API error instead of a false success."""
    port = _free_port()
    settings = _settings(tmp_path, mcp_port=port, config_file=tmp_path / "nadzoring.toml")
    timeout_snapshot = {
        "state": "running",
        "running": True,
        "transport": "http",
        "host": "127.0.0.1",
        "port": port,
        "url": f"http://127.0.0.1:{port}/mcp",
        "allow_mutating": False,
        "uptime_seconds": 1,
        "last_error": "MCP server did not stop in time",
    }

    async def scenario(dash: Any, client: TestClient) -> None:
        dash.mcp_manager.stop = lambda: timeout_snapshot
        response = await client.post("/api/mcp/server/stop", json={})
        assert response.status == 500
        payload = await response.json()
        assert payload["error"] == "MCP server did not stop in time"
        assert payload["server"]["state"] == "running"

    _run(_scenario(settings, scenario))
