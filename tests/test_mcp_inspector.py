"""Tests for building and launching MCP Inspector commands."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from nadzoring.mcp import inspector


def test_build_inspector_command_stdio_modes(monkeypatch):
    """Stdio Inspector commands point at the resolved executable and forward args."""
    monkeypatch.setattr(inspector, "resolve_cli_command", lambda: "/opt/nadzoring/bin/nadzoring")
    assert inspector.build_inspector_command() == [
        "npx",
        "--yes",
        "@modelcontextprotocol/inspector",
        "--web",
        "/opt/nadzoring/bin/nadzoring",
        "mcp",
        "serve",
    ]
    assert inspector.build_inspector_command(
        mode="cli",
        allow_mutating=True,
        command="/custom/nadzoring",
        extra_args=("--method", "tools/list"),
    ) == [
        "npx",
        "--yes",
        "@modelcontextprotocol/inspector",
        "--cli",
        "/custom/nadzoring",
        "mcp",
        "serve",
        "--allow-write",
        "--method",
        "tools/list",
    ]


def test_build_inspector_command_http_and_validation():
    """HTTP Inspector commands include the endpoint and bearer authorization header."""
    command = inspector.build_inspector_command(
        transport="http",
        mode="tui",
        host="::1",
        port=9000,
        token=" secret ",
        extra_args=("--header", "X-Test: 1"),
    )
    assert command == [
        "npx",
        "--yes",
        "@modelcontextprotocol/inspector",
        "--tui",
        "--transport",
        "http",
        "--server-url",
        "http://[::1]:9000/mcp",
        "--header",
        "Authorization: Bearer secret",
        "--header",
        "X-Test: 1",
    ]
    with pytest.raises(inspector.InspectorError, match="Unsupported MCP Inspector mode"):
        inspector.build_inspector_command(mode="desktop")
    with pytest.raises(inspector.InspectorError, match="Unsupported MCP transport"):
        inspector.build_inspector_command(transport="websocket")
    with pytest.raises(inspector.InspectorError, match="requires an MCP token"):
        inspector.build_inspector_command(transport="http")
    with pytest.raises(inspector.InspectorError, match="requires an MCP token"):
        inspector.build_inspector_command(transport="http", token="   ")


def test_run_inspector_launches_or_reports_errors(monkeypatch):
    """run_inspector checks npx, runs the built command and wraps OS errors."""
    captured: list[list[str]] = []

    def fake_run(args: list[str], *, check: bool) -> Any:
        captured.append(args)
        assert check is False
        return SimpleNamespace(returncode=7)

    monkeypatch.setattr(inspector.shutil, "which", lambda name: "/usr/bin/npx")
    monkeypatch.setattr(inspector.subprocess, "run", fake_run)
    monkeypatch.setattr(inspector, "build_inspector_command", lambda **_kwargs: ["npx", "inspector"])
    assert inspector.run_inspector() == 7
    assert captured == [["npx", "inspector"]]

    monkeypatch.setattr(inspector.shutil, "which", lambda name: None)
    with pytest.raises(inspector.InspectorError, match="Node.js and npx"):
        inspector.run_inspector()

    def fail_run(_args: list[str], *, check: bool) -> Any:
        raise OSError("boom")

    monkeypatch.setattr(inspector.shutil, "which", lambda name: "/usr/bin/npx")
    monkeypatch.setattr(inspector.subprocess, "run", fail_run)
    with pytest.raises(inspector.InspectorError, match="Cannot start MCP Inspector"):
        inspector.run_inspector()
