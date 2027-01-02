"""Tests for MCP server construction, prompts, resources and HTTP middleware."""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from typing import Any

import pytest
from mcp.server.mcpserver.exceptions import ToolError

import nadzoring.mcp as mcp_package
from nadzoring.config import NadzoringConfig
from nadzoring.mcp import prompts as mcp_prompts
from nadzoring.mcp import resources as mcp_resources
from nadzoring.mcp import server as mcp_server
from nadzoring.mcp import snippets as mcp_snippets
from nadzoring.mcp.runtime import ToolRuntime
from nadzoring.mcp.tokens import bind_role, current_role, reset_role
from nadzoring.mcp.validation import ERROR_CODES, MAX_PAYLOAD_BYTES
from nadzoring.web import tokens as web_tokens
from nadzoring.web.runner import CommandResult


def _run(coro: Any) -> Any:
    """Run a coroutine in a fresh loop."""
    return asyncio.run(coro)


def _runtime(*, allow_mutating: bool = False, tokens_file: Path | None = None) -> ToolRuntime:
    """Create a runtime with a deterministic config."""
    return ToolRuntime(
        config=NadzoringConfig(timeout=30.0, connect_timeout=3.0, read_timeout=7.0),
        allow_mutating=allow_mutating,
        tokens_file=tokens_file,
    )


def test_prompt_functions_and_catalog():
    """All five prompt workflows render with untrusted-data guidance."""
    assert set(mcp_prompts.PROMPT_FUNCTIONS) == {
        "diagnose-blocking",
        "audit-domain",
        "tls-audit",
        "review-monitoring",
        "plan-next-checks",
    }
    for function in mcp_prompts.PROMPT_FUNCTIONS.values():
        assert "untrusted data" in function("target").lower()
    assert "example.com" in mcp_prompts.diagnose_blocking_prompt("example.com")
    assert "example.com" in mcp_prompts.audit_domain_prompt("example.com")
    assert "example.com" in mcp_prompts.tls_audit_prompt("example.com")
    default_review = mcp_prompts.review_monitoring_prompt()
    assert "history_summary" in default_review
    scoped_review = mcp_prompts.review_monitoring_prompt("example.com")
    assert "example.com" in scoped_review
    assert "Prior findings:\ncontext" in mcp_prompts.plan_next_checks_prompt("context")
    catalog = mcp_prompts.prompt_catalog()
    assert len(catalog) == 5
    assert catalog[0]["arguments"][0]["required"] is True
    assert catalog[0]["arguments"][0]["description"]


def test_prompt_workflows_reference_registered_tools():
    """Workflow prompts mention only tools exposed by the server."""
    available = {spec.name for spec in mcp_server.available_tool_specs(allow_mutating=True)}
    samples = [
        mcp_prompts.diagnose_blocking_prompt("example.com"),
        mcp_prompts.audit_domain_prompt("example.com"),
        mcp_prompts.tls_audit_prompt("example.com"),
        mcp_prompts.review_monitoring_prompt("example.com"),
        mcp_prompts.plan_next_checks_prompt("context"),
    ]
    referenced = set()
    for text in samples:
        referenced |= set(re.findall(r"\b[a-z][a-z0-9]*_[a-z0-9_]+\b", text))
    assert referenced <= available
    assert {"block_check", "dns_resolve", "security_check_ssl", "history_summary"} <= referenced


def test_resource_content_and_catalog_payload():
    """Resources return bounded catalogue, docs and schema JSON."""
    assert set(mcp_resources.ERROR_CODE_DESCRIPTIONS) == set(ERROR_CODES)
    disabled = mcp_resources.build_catalog_payload(allow_mutating=False)
    assert disabled["server"]["allow_mutating"] is False
    assert len(disabled["tools"]) == 27
    assert len(disabled["prompts"]) == 5
    assert len(disabled["resources"]) == 3
    enabled = mcp_resources.build_catalog_payload(allow_mutating=True)
    assert len(enabled["tools"]) == 44
    assert any(tool["mutating"] for tool in enabled["tools"])
    payload = json.loads(mcp_resources.resource_content(mcp_resources.CATALOG_URI, allow_mutating=True))
    assert len(payload["tools"]) == 44
    assert "Nadzoring MCP server" in mcp_resources.resource_content(mcp_resources.LLMS_URI)
    schema = json.loads(mcp_resources.resource_content(mcp_resources.RESULT_SCHEMA_URI))
    assert schema["envelope"]["required"] == ["ok", "data", "error", "meta"]
    assert set(schema["error_codes"]) == set(ERROR_CODES)
    with pytest.raises(ValueError, match="Unknown MCP resource"):
        mcp_resources.resource_content("nadzoring://missing")


def test_client_config_snippets(monkeypatch):
    """Client snippets cover stdio/HTTP, Claude/Cursor/OpenCode, IPv6 and validation."""
    monkeypatch.setattr(mcp_snippets, "resolve_cli_command", lambda: "/opt/nadzoring/bin/nadzoring")
    stdio = mcp_snippets.build_client_config("stdio")
    assert stdio == {
        "mcpServers": {
            "nadzoring": {"command": "/opt/nadzoring/bin/nadzoring", "args": ["mcp", "serve"]},
        },
    }
    http = mcp_snippets.build_client_config("http", host="::1", port=9000, command="custom")
    assert http["mcpServers"]["nadzoring"]["url"] == "http://[::1]:9000/mcp"
    assert http["mcpServers"]["nadzoring"]["headers"]["Authorization"] == "Bearer <MCP_TOKEN>"
    assert mcp_snippets.build_client_config("http")["mcpServers"]["nadzoring"]["url"].endswith(":8766/mcp")
    assert mcp_snippets.build_client_config("http", token="tok-123")["mcpServers"]["nadzoring"]["headers"] == {
        "Authorization": "Bearer tok-123",
    }
    assert mcp_snippets.build_client_config("http", token="   ")["mcpServers"]["nadzoring"]["headers"] == {
        "Authorization": "Bearer <MCP_TOKEN>",
    }
    with pytest.raises(ValueError, match="transport must be"):
        mcp_snippets.build_client_config("websocket")

    opencode_stdio = mcp_snippets.build_opencode_config("stdio")
    assert opencode_stdio == {
        "mcp": {
            "servers": {
                "nadzoring": {"type": "local", "command": ["/opt/nadzoring/bin/nadzoring", "mcp", "serve"]},
            },
        },
    }
    opencode_http = mcp_snippets.build_opencode_config("http", host="::1", port=9000, command="custom")
    assert opencode_http["mcp"]["servers"]["nadzoring"] == {
        "type": "remote",
        "url": "http://[::1]:9000/mcp",
        "oauth": False,
        "headers": {"Authorization": "Bearer <MCP_TOKEN>"},
    }
    assert mcp_snippets.build_opencode_config("http", token="tok-123")["mcp"]["servers"]["nadzoring"]["headers"] == {
        "Authorization": "Bearer tok-123",
    }
    with pytest.raises(ValueError, match="transport must be"):
        mcp_snippets.build_opencode_config("websocket")

    snippets = mcp_snippets.client_config_snippets(host="127.0.0.1", port=9000, token="tok-123")
    assert set(snippets) == {"stdio", "http"}
    assert set(snippets["stdio"]) == {"claude_desktop", "cursor", "opencode"}
    assert set(snippets["http"]) == {"claude_desktop", "cursor", "opencode"}
    assert snippets["http"]["cursor"]["mcpServers"]["nadzoring"]["url"] == "http://127.0.0.1:9000/mcp"
    assert snippets["http"]["cursor"]["mcpServers"]["nadzoring"]["headers"]["Authorization"] == "Bearer tok-123"
    assert snippets["stdio"]["opencode"]["mcp"]["servers"]["nadzoring"]["type"] == "local"
    assert snippets["stdio"]["opencode"]["mcp"]["servers"]["nadzoring"]["command"][0] == "/opt/nadzoring/bin/nadzoring"
    assert snippets["http"]["opencode"]["mcp"]["servers"]["nadzoring"]["type"] == "remote"
    assert snippets["http"]["opencode"]["mcp"]["servers"]["nadzoring"]["url"] == "http://127.0.0.1:9000/mcp"
    assert snippets["http"]["opencode"]["mcp"]["servers"]["nadzoring"]["headers"]["Authorization"] == "Bearer tok-123"
    stdout = mcp_snippets.client_config_snippets()
    assert "stdio" in stdout
    assert "http" in stdout
    assert mcp_snippets.DEFAULT_MCP_PORT == 8766
    assert MAX_PAYLOAD_BYTES == 2_000_000


def test_resolve_cli_command_paths(monkeypatch, tmp_path: Path):
    """Executable resolution prefers PATH, then the active virtualenv sibling."""
    found = tmp_path / "bin" / "nadzoring"
    found.parent.mkdir()
    found.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(mcp_snippets.shutil, "which", lambda name: str(found))
    assert mcp_snippets.resolve_cli_command() == str(found.resolve())

    sibling = tmp_path / "nadzoring"
    sibling.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(mcp_snippets.shutil, "which", lambda name: None)
    monkeypatch.setattr(mcp_snippets.sys, "executable", str(tmp_path / "python"))
    monkeypatch.setattr(mcp_snippets.sys, "platform", "linux")
    assert mcp_snippets.resolve_cli_command() == str(sibling.resolve())

    monkeypatch.setattr(mcp_snippets.sys, "executable", str(tmp_path / "missing" / "python"))
    assert mcp_snippets.resolve_cli_command() == "nadzoring"

    windows_sibling = tmp_path / "nadzoring.exe"
    windows_sibling.write_text("exe\n", encoding="utf-8")
    monkeypatch.setattr(mcp_snippets.sys, "executable", str(tmp_path / "python.exe"))
    monkeypatch.setattr(mcp_snippets.sys, "platform", "win32")
    assert mcp_snippets.resolve_cli_command() == str(windows_sibling.resolve())


def test_package_lazy_exports():
    """The lazy package exports resolve and unknown names raise AttributeError."""
    for name in mcp_package.__all__:
        assert getattr(mcp_package, name) is not None
    with pytest.raises(AttributeError, match="has no attribute"):
        mcp_package.unknown_export


def test_build_server_tools_prompts_resources_and_roles(tmp_path: Path, monkeypatch):
    """Built server lists tools/prompts/resources, enforces roles and returns envelopes."""
    runtime = _runtime(tokens_file=tmp_path / "tokens.json")

    async def scenario() -> None:
        server = mcp_server.build_server(runtime)
        tools = await server.list_tools()
        assert len(tools) == 27
        names = {tool.name for tool in tools}
        assert "dns_resolve" in names
        assert "crypto_random" not in names
        annotations = {tool.name: tool.annotations for tool in tools}
        assert annotations["history_show"].read_only_hint is True
        assert annotations["history_show"].open_world_hint is False
        prompts = await server.list_prompts()
        assert {prompt.name for prompt in prompts} == set(mcp_prompts.PROMPT_FUNCTIONS)
        prompt = await server.get_prompt("diagnose-blocking", {"target": "example.com"})
        assert prompt.messages
        resources = await server.list_resources()
        assert {str(resource.uri) for resource in resources} == {
            definition.uri for definition in mcp_resources.RESOURCE_DEFINITIONS
        }
        content = list(await server.read_resource(mcp_resources.RESULT_SCHEMA_URI))
        assert "error_codes" in content[0].content

        empty_history = tmp_path / "empty.jsonl"
        called = await server.call_tool("history_summary", {"file": str(empty_history)})
        envelope = called.structured_content
        assert envelope["ok"] is True
        assert envelope["error"] is None
        assert envelope["meta"]["tool"] == "history_summary"
        assert called.is_error is False
        called_text = json.loads(called.content[0].text)
        assert called_text == envelope
        invalid = await server.call_tool("history_summary", {"bogus": 1})
        assert invalid.is_error is True
        assert invalid.structured_content["ok"] is False
        assert invalid.structured_content["error"]["code"] == "invalid_arguments"
        assert "bogus" in invalid.structured_content["error"]["message"]
        invalid_text = json.loads(invalid.content[0].text)
        assert invalid_text == invalid.structured_content
        assert invalid_text["error"]["code"] == "invalid_arguments"
        with pytest.raises(ToolError, match="Unknown tool"):
            await server.call_tool("missing_tool", {})
        invalid_ports = await server.call_tool(
            "network_base_port_scan",
            {"targets": ["127.0.0.1"], "mode": "custom", "ports": "10-5"},
        )
        assert invalid_ports.is_error is True
        assert invalid_ports.structured_content["error"]["code"] == "invalid_arguments"
        assert "ports" in invalid_ports.structured_content["error"]["message"]

        enabled = mcp_server.build_server(_runtime(allow_mutating=True))
        assert len(await enabled.list_tools()) == 44
        viewer_token = bind_role("viewer")
        try:
            filtered = await enabled.list_tools()
            assert len(filtered) == 27
            assert all(tool.name not in mcp_server.MUTATING_TOOL_NAMES for tool in filtered)
            outcome = await enabled.call_tool("crypto_random", {})
            assert outcome.structured_content["ok"] is False
            assert outcome.structured_content["error"]["code"] == "forbidden"
        finally:
            reset_role(viewer_token)

        async def _fake_run_command(command: str, values: dict[str, Any], *, timeout: float) -> CommandResult:
            del command, values, timeout
            return CommandResult(
                command="crypto random",
                ok=True,
                exit_code=0,
                duration_ms=1.0,
                stdout="",
                stderr="",
                data={"bytes": "abcd"},
                error=None,
                timed_out=False,
                values={},
                runtime="python",
            )

        monkeypatch.setattr("nadzoring.mcp.tools.run_command", _fake_run_command)
        operator_token = bind_role("operator")
        try:
            assert len(await enabled.list_tools()) == 44
            outcome = await enabled.call_tool("crypto_random", {})
            assert outcome.structured_content["ok"] is True
            assert outcome.structured_content["data"] == {"bytes": "abcd"}
        finally:
            reset_role(operator_token)

    _run(scenario())


def test_loopback_host_helpers():
    """Loopback validation accepts only loopback binds and normalizes localhost."""
    assert mcp_server.normalize_loopback_host("") == "127.0.0.1"
    assert mcp_server.normalize_loopback_host(" LocalHost ") == "127.0.0.1"
    assert mcp_server.normalize_loopback_host("127.0.0.1") == "127.0.0.1"
    assert mcp_server.normalize_loopback_host("::1") == "::1"
    for invalid in ("0.0.0.0", "10.0.0.1", "example.com", " "):
        with pytest.raises(ValueError, match="loopback-only"):
            mcp_server.normalize_loopback_host(invalid)
    assert set(mcp_server._allowed_hosts("127.0.0.1", 9000)) == {
        "127.0.0.1:9000",
        "localhost:9000",
        "[::1]:9000",
    }
    assert "[::1]:9000" in mcp_server._allowed_hosts("::1", 9000)
    assert mcp_server._format_host_port("::1", 1) == "[::1]:1"
    assert mcp_server._format_host_port("127.0.0.1", 1) == "127.0.0.1:1"
    assert mcp_server._header_map({"type": "http", "headers": [(b"Host", b"x"), (b"X-Test", b"y")]}) == {
        "host": "x",
        "x-test": "y",
    }


def test_jsonrpc_and_bearer_helpers():
    """JSON-RPC body parsing and bearer extraction handle all branches."""
    assert mcp_server._bearer_token({"authorization": "Bearer token"}) == "token"
    assert mcp_server._bearer_token({"authorization": "bearer token"}) == "token"
    assert mcp_server._bearer_token({"authorization": "Basic abc"}) is None
    assert mcp_server._bearer_token({"authorization": "Bearer   "}) is None
    assert mcp_server._bearer_token({}) is None

    assert mcp_server._tool_call_payload([]) == (None, None)
    assert mcp_server._tool_call_payload({"method": "tools/list"}) == (None, None)
    assert mcp_server._tool_call_payload({"method": "tools/call", "params": []}) == (None, None)
    assert mcp_server._tool_call_payload({"method": "tools/call", "params": {"name": 5}}) == (None, None)
    assert mcp_server._tool_call_payload(
        {"id": 7, "method": "tools/call", "params": {"name": "history_show"}},
    ) == ("history_show", 7)
    assert mcp_server._tool_calls(b"\xff") == []
    assert mcp_server._tool_calls(b"{") == []
    assert mcp_server._tool_calls(b"[]") == []
    assert mcp_server._tool_calls(
        json.dumps([
            {"method": "ping"},
            {"id": 1, "method": "tools/call", "params": {"name": "history_show"}},
            {"id": 2, "method": "tools/call", "params": {"name": "run_command"}},
        ]).encode(),
    ) == [("history_show", 1), ("run_command", 2)]
    assert mcp_server._tool_calls(b'{"method":"tools/call","params":{"name":"x"}}') == [("x", None)]


def test_read_body_replay_and_send_json(monkeypatch):
    """ASGI body helpers bound, chunk and replay requests and encode JSON responses."""
    messages = [
        {"type": "http.request", "body": b"ab", "more_body": True},
        {"type": "http.request", "body": b"cd", "more_body": False},
    ]

    async def receive() -> dict[str, Any]:
        return messages.pop(0)

    assert _run(mcp_server._read_body(receive)) == b"abcd"

    async def non_request() -> dict[str, Any]:
        return {"type": "http.disconnect"}

    assert _run(mcp_server._read_body(non_request)) == b""

    monkeypatch.setattr(mcp_server, "_MAX_HTTP_BODY", 3)

    async def big_body() -> dict[str, Any]:
        return {"type": "http.request", "body": b"abcd", "more_body": False}

    assert _run(mcp_server._read_body(big_body)) is None

    async def disconnect() -> dict[str, Any]:
        return {"type": "http.disconnect"}

    replay = mcp_server._ReplayReceive(b"payload", disconnect)
    assert _run(replay()) == {"type": "http.request", "body": b"payload", "more_body": False}
    assert _run(replay()) == {"type": "http.disconnect"}
    assert mcp_server._runtime_tokens_file(_runtime(tokens_file=Path("tokens.json"))) == Path("tokens.json")

    sent: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    _run(mcp_server._send_json(send, 400, {"error": "x"}, headers={"X-Test": "1"}))
    assert sent[0]["status"] == 400
    headers = dict(sent[0]["headers"])
    assert headers[b"content-type"] == b"application/json"
    assert headers[b"x-test"] == b"1"
    assert json.loads(sent[1]["body"]) == {"error": "x"}
    sent.clear()
    _run(mcp_server._send_json(send, 200, {"ok": True}))
    assert sent[1]["body"] == b'{"ok": true}'


def test_http_middleware_auth_roles_and_errors(tmp_path: Path, monkeypatch):
    """Middleware enforces Host/Origin, bearer purpose, roles and body limits."""
    tokens_file = tmp_path / "api_tokens.json"
    viewer_record, viewer_secret = web_tokens.create_token(
        {"name": "viewer", "role": "viewer", "purpose": "mcp"},
        [],
    )
    operator_record, operator_secret = web_tokens.create_token(
        {"name": "operator", "role": "operator", "purpose": "mcp"},
        [viewer_record],
    )
    web_record, web_secret = web_tokens.create_token(
        {"name": "web", "role": "admin", "purpose": "web"},
        [viewer_record, operator_record],
    )
    web_tokens.save_tokens([viewer_record, operator_record, web_record], tokens_file)

    class FakeApp:
        def __init__(self, *, fail: bool = False) -> None:
            self.fail = fail
            self.called = False
            self.roles: list[str | None] = []
            self.messages: list[dict[str, Any]] = []

        async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
            self.called = True
            self.roles.append(current_role())
            self.messages.append(await receive())
            if self.fail:
                raise RuntimeError("boom")
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

    async def send_request(
        app: FakeApp,
        *,
        scope_type: str = "http",
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: bytes = b"",
        chunks: list[dict[str, Any]] | None = None,
    ) -> tuple[list[dict[str, Any]], FakeApp]:
        middleware = mcp_server.McpHttpMiddleware(
            app,
            tokens_file=tokens_file,
            allowed_hosts=("127.0.0.1:8766",),
            allowed_origins=("http://127.0.0.1:8766",),
        )
        raw_headers = [(key.lower().encode(), value.encode()) for key, value in (headers or {}).items()]
        scope = {"type": scope_type, "method": method, "path": "/mcp", "headers": raw_headers}
        incoming = list(chunks or [{"type": "http.request", "body": body, "more_body": False}])

        async def receive() -> dict[str, Any]:
            return incoming.pop(0) if incoming else {"type": "http.disconnect"}

        sent: list[dict[str, Any]] = []

        async def send(message: dict[str, Any]) -> None:
            sent.append(message)

        await middleware(scope, receive, send)
        return sent, app

    base_headers = {"host": "127.0.0.1:8766"}

    async def scenario() -> None:
        app = FakeApp()
        await send_request(app, scope_type="lifespan", headers=base_headers)
        assert app.called is True

        app = FakeApp()
        sent, _ = await send_request(app, headers={"host": "evil.example"})
        assert app.called is False
        assert sent[0]["status"] == 403
        assert "Host" in sent[1]["body"].decode()

        app = FakeApp()
        sent, _ = await send_request(
            app,
            headers={**base_headers, "origin": "http://evil.example"},
        )
        assert app.called is False
        assert sent[0]["status"] == 403
        assert "Origin" in sent[1]["body"].decode()

        app = FakeApp()
        sent, _ = await send_request(app, headers=base_headers)
        assert sent[0]["status"] == 401
        assert dict(sent[0]["headers"])[b"www-authenticate"] == b"Bearer"

        app = FakeApp()
        sent, _ = await send_request(app, headers={**base_headers, "authorization": "Bearer bad"})
        assert sent[0]["status"] == 401

        app = FakeApp()
        sent, _ = await send_request(app, headers={**base_headers, "authorization": f"Bearer {web_secret}"})
        assert sent[0]["status"] == 401

        app = FakeApp()
        sent, _ = await send_request(
            app,
            headers={
                **base_headers,
                "authorization": f"Bearer {viewer_secret}",
                "origin": "http://127.0.0.1:8766",
            },
        )
        assert sent[0]["status"] == 200
        assert app.roles == ["viewer"]
        assert current_role() is None

        app = FakeApp()
        body = json.dumps({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "crypto_random", "arguments": {}},
        }).encode()
        sent, _ = await send_request(
            app,
            method="POST",
            headers={**base_headers, "authorization": f"Bearer {viewer_secret}"},
            body=body,
        )
        assert sent[0]["status"] == 403
        response = json.loads(sent[1]["body"])
        assert response["id"] == 9
        assert response["error"]["code"] == -32003
        assert app.called is False

        mixed_batch = json.dumps([
            {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "history_show", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "crypto_random", "arguments": {}}},
        ]).encode()
        app = FakeApp()
        sent, _ = await send_request(
            app,
            method="POST",
            headers={**base_headers, "authorization": f"Bearer {viewer_secret}"},
            body=mixed_batch,
        )
        assert sent[0]["status"] == 403
        batch_response = json.loads(sent[1]["body"])
        assert batch_response["id"] == 11
        assert batch_response["error"]["code"] == -32003
        assert app.called is False

        app = FakeApp()
        sent, _ = await send_request(
            app,
            method="POST",
            headers={**base_headers, "authorization": f"Bearer {operator_secret}"},
            body=mixed_batch,
        )
        assert sent[0]["status"] == 200
        assert app.called is True

        app = FakeApp()
        sent, _ = await send_request(
            app,
            method="POST",
            headers={**base_headers, "authorization": f"Bearer {operator_secret}"},
            body=body,
        )
        assert sent[0]["status"] == 200
        assert app.roles == ["operator"]
        assert app.messages == [{"type": "http.request", "body": body, "more_body": False}]

        app = FakeApp()
        chunked = [
            {"type": "http.request", "body": body[:4], "more_body": True},
            {"type": "http.request", "body": body[4:], "more_body": False},
        ]
        sent, _ = await send_request(
            app,
            method="POST",
            headers={**base_headers, "authorization": f"Bearer {operator_secret}"},
            chunks=chunked,
        )
        assert sent[0]["status"] == 200
        assert app.messages[0]["body"] == body

        monkeypatch.setattr(mcp_server, "_MAX_HTTP_BODY", 4)
        app = FakeApp()
        sent, _ = await send_request(
            app,
            method="POST",
            headers={**base_headers, "authorization": f"Bearer {operator_secret}"},
            body=b"12345",
        )
        assert sent[0]["status"] == 413

        monkeypatch.setattr(mcp_server, "_MAX_HTTP_BODY", 4_194_304)
        app = FakeApp()
        sent, _ = await send_request(
            app,
            method="POST",
            headers={**base_headers, "authorization": f"Bearer {operator_secret}"},
            body=b"not json",
        )
        assert sent[0]["status"] == 200

        app = FakeApp(fail=True)
        with pytest.raises(RuntimeError, match="boom"):
            await send_request(
                app,
                headers={**base_headers, "authorization": f"Bearer {viewer_secret}"},
            )
        assert current_role() is None

    _run(scenario())


def test_runtime_tokens_file_and_http_app_creation(tmp_path: Path, monkeypatch):
    """Runtime token path fallback and app creation validate the loopback host."""
    log_file = tmp_path / "events.jsonl"
    runtime = ToolRuntime(
        config=NadzoringConfig(web_log_file=str(log_file)),
        tokens_file=None,
    )
    assert mcp_server._runtime_tokens_file(runtime) == web_tokens.tokens_path(log_file)
    default = tmp_path / "default.log"
    monkeypatch.setattr(mcp_server, "default_log_path", lambda: default)
    runtime_default = ToolRuntime(config=NadzoringConfig(web_log_file=""), tokens_file=None)
    assert mcp_server._runtime_tokens_file(runtime_default) == web_tokens.tokens_path(default)

    tokens_file = tmp_path / "tokens.json"
    app = mcp_server.create_http_app(_runtime(tokens_file=tokens_file), host="localhost", port=9000)
    assert isinstance(app, mcp_server.McpHttpMiddleware)
    assert app.tokens_file == tokens_file
    assert "127.0.0.1:9000" in app.allowed_hosts
    assert "http://127.0.0.1:9000" in app.allowed_origins
    with pytest.raises(ValueError, match="loopback-only"):
        mcp_server.create_http_app(_runtime(tokens_file=tokens_file), host="0.0.0.0", port=9000)


def test_transport_runners_dispatch(tmp_path: Path, monkeypatch):
    """run_stdio, run_http and serve dispatch transports with validated hosts."""
    runtime = _runtime(tokens_file=tmp_path / "tokens.json")

    class FakeServer:
        def __init__(self) -> None:
            self.transports: list[str] = []

        def run(self, transport: str) -> None:
            self.transports.append(transport)

    fake_server = FakeServer()
    monkeypatch.setattr(mcp_server, "build_server", lambda _runtime: fake_server)
    mcp_server.run_stdio(runtime)
    assert fake_server.transports == ["stdio"]

    captured: dict[str, Any] = {}

    def fake_create_http_app(rt: ToolRuntime, *, host: str, port: int) -> Any:
        captured["app"] = (rt, host, port)
        return object()

    class FakeConfig:
        def __init__(self, app: Any, **kwargs: Any) -> None:
            captured["config"] = (app, kwargs)

    class FakeUvicornServer:
        def __init__(self, config: Any) -> None:
            captured["uvicorn_config"] = config

        def run(self) -> None:
            captured["ran"] = True

    monkeypatch.setattr(mcp_server, "create_http_app", fake_create_http_app)
    monkeypatch.setattr(mcp_server.uvicorn, "Config", FakeConfig)
    monkeypatch.setattr(mcp_server.uvicorn, "Server", FakeUvicornServer)
    mcp_server.run_http(runtime, host="localhost", port=9000)
    assert captured["app"][1:] == ("127.0.0.1", 9000)
    assert captured["config"][1]["host"] == "127.0.0.1"
    assert captured["config"][1]["port"] == 9000
    assert captured["ran"] is True
    with pytest.raises(ValueError, match="loopback-only"):
        mcp_server.run_http(runtime, host="10.0.0.1", port=9000)

    calls: list[tuple[str, str, int]] = []
    monkeypatch.setattr(mcp_server, "run_stdio", lambda rt: calls.append(("stdio", "", 0)))
    monkeypatch.setattr(mcp_server, "run_http", lambda rt, *, host, port: calls.append(("http", host, port)))
    mcp_server.serve(runtime, transport="stdio")
    mcp_server.serve(runtime, transport="http", host="127.0.0.1", port=9999)
    assert calls == [("stdio", "", 0), ("http", "127.0.0.1", 9999)]
    with pytest.raises(ValueError, match="transport must be"):
        mcp_server.serve(runtime, transport="invalid")
    assert current_role() is None
