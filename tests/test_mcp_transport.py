"""Transport integration tests for MCP stdio and Streamable HTTP."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Any

import httpx2
import pytest
import uvicorn
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client

from nadzoring.config import NadzoringConfig
from nadzoring.mcp import server as mcp_server
from nadzoring.mcp.runtime import ToolRuntime
from nadzoring.web import tokens


def _run(coro: Any) -> Any:
    """Run a coroutine in a fresh event loop."""
    return asyncio.run(coro)


def _free_port() -> int:
    """Reserve and release an ephemeral loopback port."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_stdio_subprocess_roundtrip(tmp_path: Path):
    """Stdio subprocess speaks clean JSON-RPC and executes a read-only tool."""
    root = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    source_path = str(root / "src")
    env["PYTHONPATH"] = source_path + os.pathsep + env.get("PYTHONPATH", "")
    env["XDG_CONFIG_HOME"] = str(tmp_path / "config")
    env["XDG_STATE_HOME"] = str(tmp_path / "state")
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "nadzoring", "mcp", "serve"],
        env=env,
        cwd=str(root),
    )
    empty_history = tmp_path / "empty.jsonl"

    async def scenario() -> None:
        stderr_path = tmp_path / "stderr.log"
        with stderr_path.open("w", encoding="utf-8") as errlog:
            async with stdio_client(params, errlog=errlog) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    initialized = await session.initialize()
                    assert initialized.server_info.name == "nadzoring"
                    tools = await session.list_tools()
                    assert len(tools.tools) == 27
                    assert {tool.name for tool in tools.tools} >= {"dns_resolve", "history_summary", "run_command"}
                    assert all(tool.name not in mcp_server.MUTATING_TOOL_NAMES for tool in tools.tools)
                    prompts = await session.list_prompts()
                    assert {prompt.name for prompt in prompts.prompts} == {
                        "diagnose-blocking",
                        "audit-domain",
                        "tls-audit",
                        "review-monitoring",
                        "plan-next-checks",
                    }
                    resources = await session.list_resources()
                    assert {str(resource.uri) for resource in resources.resources} == {
                        "nadzoring://catalog/tools",
                        "nadzoring://docs/llms.txt",
                        "nadzoring://schema/result",
                    }
                    prompt = await session.get_prompt("diagnose-blocking", {"target": "example.com"})
                    assert prompt.messages
                    schema_resource = await session.read_resource("nadzoring://schema/result")
                    assert schema_resource.contents
                    result = await session.call_tool("history_summary", {"file": str(empty_history)})
                    assert result.structured_content["ok"] is True
                    assert result.structured_content["meta"]["tool"] == "history_summary"
                    assert json.loads(result.content[0].text) == result.structured_content
                    invalid = await session.call_tool("history_summary", {"bogus": 1})
                    assert invalid.is_error is True
                    assert invalid.structured_content["ok"] is False
                    assert invalid.structured_content["error"]["code"] == "invalid_arguments"
                    assert "bogus" in invalid.structured_content["error"]["message"]
                    invalid_text = json.loads(invalid.content[0].text)
                    assert invalid_text["error"]["code"] == "invalid_arguments"

    _run(scenario())


def test_streamable_http_auth_roles_and_tool_call(tmp_path: Path):
    """Real Streamable HTTP enforces token purpose and role-filtered tool calls."""
    port = _free_port()
    tokens_file = tmp_path / "api_tokens.json"
    viewer_record, viewer_secret = tokens.create_token(
        {"name": "viewer", "role": "viewer", "purpose": "mcp"},
        [],
    )
    operator_record, operator_secret = tokens.create_token(
        {"name": "operator", "role": "operator", "purpose": "mcp"},
        [viewer_record],
    )
    web_record, web_secret = tokens.create_token(
        {"name": "web", "role": "admin", "purpose": "web"},
        [viewer_record, operator_record],
    )
    tokens.save_tokens([viewer_record, operator_record, web_record], tokens_file)
    runtime = ToolRuntime(
        config=NadzoringConfig(),
        allow_mutating=True,
        tokens_file=tokens_file,
    )
    app = mcp_server.create_http_app(runtime, host="127.0.0.1", port=port)
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_config=None, access_log=False)
    uvicorn_server = uvicorn.Server(config)
    thread = threading.Thread(target=uvicorn_server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10.0
    while not uvicorn_server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    assert uvicorn_server.started is True
    url = f"http://127.0.0.1:{port}/mcp"
    empty_history = tmp_path / "empty.jsonl"

    async def scenario() -> None:
        async with httpx2.AsyncClient(timeout=10.0) as raw_client:
            no_token = await raw_client.post(url, json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
            assert no_token.status_code == 401
            web_only = await raw_client.post(
                url,
                headers={"Authorization": f"Bearer {web_secret}"},
                json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            )
            assert web_only.status_code == 401
            viewer_mutating = await raw_client.post(
                url,
                headers={"Authorization": f"Bearer {viewer_secret}"},
                json={
                    "jsonrpc": "2.0",
                    "id": 8,
                    "method": "tools/call",
                    "params": {"name": "crypto_random", "arguments": {}},
                },
            )
            assert viewer_mutating.status_code == 403
            assert viewer_mutating.json()["id"] == 8
            assert viewer_mutating.json()["error"]["code"] == -32003

        async with httpx2.AsyncClient(
            headers={"Authorization": f"Bearer {viewer_secret}"},
            timeout=10.0,
        ) as viewer_http:
            async with streamable_http_client(url, http_client=viewer_http) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    tools = await session.list_tools()
                    assert len(tools.tools) == 27
                    assert all(tool.name not in mcp_server.MUTATING_TOOL_NAMES for tool in tools.tools)

        async with httpx2.AsyncClient(
            headers={"Authorization": f"Bearer {operator_secret}"},
            timeout=10.0,
        ) as operator_http:
            async with streamable_http_client(url, http_client=operator_http) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    tools = await session.list_tools()
                    assert len(tools.tools) == 44
                    assert any(tool.name in mcp_server.MUTATING_TOOL_NAMES for tool in tools.tools)
                    result = await session.call_tool("history_summary", {"file": str(empty_history)})
                    assert result.structured_content["ok"] is True
                    assert result.structured_content["meta"]["tool"] == "history_summary"

    try:
        _run(scenario())
    finally:
        uvicorn_server.should_exit = True
        thread.join(timeout=10.0)
