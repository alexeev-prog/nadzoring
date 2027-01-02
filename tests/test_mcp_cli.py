"""Tests for the ``nadzoring mcp`` CLI group."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from nadzoring.cli import cli
from nadzoring.commands import mcp_commands
from nadzoring.mcp import inspector as mcp_inspector
from nadzoring.mcp import server as mcp_server
from nadzoring.mcp import snippets as mcp_snippets


def _write_config(tmp_path: Path, body: str) -> Path:
    """Write a nadzoring.toml file."""
    path = tmp_path / "nadzoring.toml"
    path.write_text(body, encoding="utf-8")
    return path


def test_mcp_tools_table_and_json(tmp_path: Path):
    """MCP tools lists tools, prompts and resources, honoring config gating."""
    runner = CliRunner()
    default = runner.invoke(cli, ["mcp", "tools"])
    assert default.exit_code == 0, default.output
    assert "kind" in default.output
    assert "tool" in default.output
    assert "mutating" in default.output

    config = _write_config(tmp_path, "[mcp]\nallow_mutating = true\n")
    structured = runner.invoke(cli, ["--config", str(config), "mcp", "tools", "-o", "json"])
    assert structured.exit_code == 0, structured.output
    rows = json.loads(structured.output)
    assert len(rows) == 52
    kinds = {row["kind"] for row in rows}
    assert kinds == {"tool", "prompt", "resource"}
    prompt_row = next(row for row in rows if row["kind"] == "prompt")
    assert prompt_row["read_only"] is None
    assert prompt_row["mutating"] is False
    resource_row = next(row for row in rows if row["kind"] == "resource")
    assert resource_row["read_only"] is True
    assert resource_row["open_world"] is False
    tool_row = next(row for row in rows if row["name"] == "crypto_random")
    assert tool_row["mutating"] is True
    assert tool_row["destructive"] is True


def test_mcp_config_uses_configured_host_and_port(tmp_path: Path, monkeypatch):
    """MCP config prints ready-to-paste snippets for all supported clients."""
    monkeypatch.setattr(mcp_snippets, "resolve_cli_command", lambda: "/opt/nadzoring/bin/nadzoring")
    config = _write_config(tmp_path, '[mcp]\nhost = "::1"\nport = 9123\n')
    runner = CliRunner()
    result = runner.invoke(cli, ["--config", str(config), "mcp", "config"])
    assert result.exit_code == 0, result.output
    snippets = json.loads(result.output)
    assert snippets["stdio"]["claude_desktop"]["mcpServers"]["nadzoring"]["args"] == ["mcp", "serve"]
    assert snippets["stdio"]["cursor"]["mcpServers"]["nadzoring"]["command"] == "/opt/nadzoring/bin/nadzoring"
    assert snippets["http"]["claude_desktop"]["mcpServers"]["nadzoring"]["url"] == "http://[::1]:9123/mcp"
    assert "Bearer <MCP_TOKEN>" in snippets["http"]["cursor"]["mcpServers"]["nadzoring"]["headers"]["Authorization"]
    assert snippets["stdio"]["opencode"]["mcp"]["servers"]["nadzoring"]["type"] == "local"
    assert snippets["stdio"]["opencode"]["mcp"]["servers"]["nadzoring"]["command"] == [
        "/opt/nadzoring/bin/nadzoring",
        "mcp",
        "serve",
    ]
    assert snippets["http"]["opencode"]["mcp"]["servers"]["nadzoring"]["url"] == "http://[::1]:9123/mcp"
    assert snippets["http"]["opencode"]["mcp"]["servers"]["nadzoring"]["oauth"] is False

    with_token = runner.invoke(cli, ["--config", str(config), "mcp", "config", "--token", "tok-123"])
    assert with_token.exit_code == 0, with_token.output
    token_snippets = json.loads(with_token.output)
    assert token_snippets["http"]["cursor"]["mcpServers"]["nadzoring"]["headers"] == {
        "Authorization": "Bearer tok-123",
    }
    assert token_snippets["http"]["opencode"]["mcp"]["servers"]["nadzoring"]["headers"] == {
        "Authorization": "Bearer tok-123",
    }
    env_token = runner.invoke(
        cli,
        ["mcp", "config"],
        env={"NADZORING_MCP_TOKEN": "env-token"},
    )
    assert env_token.exit_code == 0, env_token.output
    assert json.loads(env_token.output)["http"]["cursor"]["mcpServers"]["nadzoring"]["headers"] == {
        "Authorization": "Bearer env-token",
    }


def test_mcp_commands_report_missing_extra(monkeypatch):
    """Every mcp command fails with an actionable install hint without the SDK."""
    runner = CliRunner()

    def missing_sdk(name: str, package: str | None = None) -> Any:
        raise ModuleNotFoundError(f"No module named {name!r}", name="mcp")

    monkeypatch.setattr(mcp_commands.importlib, "import_module", missing_sdk)
    for args in (["mcp", "tools"], ["mcp", "config"], ["mcp", "serve"], ["mcp", "inspector"]):
        result = runner.invoke(cli, args)
        assert result.exit_code == 1
        assert "pip install 'nadzoring[mcp]'" in result.output

    def missing_pydantic(name: str, package: str | None = None) -> Any:
        raise ModuleNotFoundError("No module named 'pydantic'", name="pydantic")

    monkeypatch.setattr(mcp_commands.importlib, "import_module", missing_pydantic)
    assert CliRunner().invoke(cli, ["mcp", "tools"]).exit_code == 1

    def missing_other(name: str, package: str | None = None) -> Any:
        raise ModuleNotFoundError(f"No module named {name!r}", name="other")

    monkeypatch.setattr(mcp_commands.importlib, "import_module", missing_other)
    unexpected = runner.invoke(cli, ["mcp", "tools"])
    assert unexpected.exit_code == 1
    assert isinstance(unexpected.exception, ModuleNotFoundError)
    assert unexpected.exception.name == "other"


def test_mcp_serve_defaults_and_http_overrides(tmp_path: Path, monkeypatch):
    """MCP serve resolves config defaults, loopback validation and write flag."""
    captured: list[dict[str, Any]] = []

    def fake_serve(runtime: Any, *, transport: str, host: str, port: int) -> None:
        captured.append(
            {
                "runtime": runtime,
                "transport": transport,
                "host": host,
                "port": port,
            }
        )

    monkeypatch.setattr(mcp_server, "serve", fake_serve)
    runner = CliRunner()
    default = runner.invoke(cli, ["mcp", "serve"])
    assert default.exit_code == 0, default.output
    assert captured[-1]["transport"] == "stdio"
    assert captured[-1]["host"] == "127.0.0.1"
    assert captured[-1]["port"] == 8766
    assert captured[-1]["runtime"].allow_mutating is False
    write_enabled = runner.invoke(cli, ["mcp", "serve", "--allow-write"])
    assert write_enabled.exit_code == 0, write_enabled.output
    assert captured[-1]["runtime"].allow_mutating is True

    config = _write_config(tmp_path, '[mcp]\nallow_mutating = true\nhost = "127.0.0.1"\nport = 9001\n')
    http = runner.invoke(
        cli,
        ["--config", str(config), "mcp", "serve", "--transport", "http", "--host", "localhost", "--port", "9010"],
    )
    assert http.exit_code == 0, http.output
    assert captured[-1]["transport"] == "http"
    assert captured[-1]["host"] == "127.0.0.1"
    assert captured[-1]["port"] == 9010
    assert captured[-1]["runtime"].allow_mutating is True

    bad_host = runner.invoke(
        cli,
        ["mcp", "serve", "--transport", "http", "--host", "0.0.0.0"],
    )
    assert bad_host.exit_code == 1
    assert "loopback-only" in bad_host.output
    bad_port = runner.invoke(cli, ["mcp", "serve", "--port", "0"])
    assert bad_port.exit_code == 2


def test_mcp_inspector_command_passes_options(tmp_path: Path, monkeypatch):
    """MCP inspector forwards transport, config, token and extra Inspector args."""
    captured: list[dict[str, Any]] = []

    def fake_run_inspector(**kwargs: Any) -> int:
        captured.append(kwargs)
        return 0

    monkeypatch.setattr(mcp_inspector, "run_inspector", fake_run_inspector)
    runner = CliRunner()
    stdio = runner.invoke(cli, ["mcp", "inspector"])
    assert stdio.exit_code == 0, stdio.output
    assert captured[-1]["transport"] == "stdio"
    assert captured[-1]["mode"] == "web"
    assert captured[-1]["host"] == "127.0.0.1"
    assert captured[-1]["port"] == 8766
    assert captured[-1]["token"] is None
    assert captured[-1]["allow_mutating"] is False
    assert captured[-1]["extra_args"] == ()

    cli_mode = runner.invoke(
        cli,
        ["mcp", "inspector", "--mode", "cli", "--allow-write", "--", "--method", "tools/list"],
    )
    assert cli_mode.exit_code == 0, cli_mode.output
    assert captured[-1]["mode"] == "cli"
    assert captured[-1]["allow_mutating"] is True
    assert captured[-1]["extra_args"] == ("--method", "tools/list")

    config = _write_config(tmp_path, '[mcp]\nhost = "127.0.0.1"\nport = 9001\n')
    http = runner.invoke(
        cli,
        [
            "--config",
            str(config),
            "mcp",
            "inspector",
            "--transport",
            "http",
            "--mode",
            "tui",
            "--host",
            "localhost",
            "--port",
            "9100",
            "--token",
            "secret",
        ],
    )
    assert http.exit_code == 0, http.output
    assert captured[-1]["transport"] == "http"
    assert captured[-1]["mode"] == "tui"
    assert captured[-1]["host"] == "127.0.0.1"
    assert captured[-1]["port"] == 9100
    assert captured[-1]["token"] == "secret"
    assert captured[-1]["allow_mutating"] is False

    env_http = runner.invoke(
        cli,
        ["mcp", "inspector", "--transport", "http"],
        env={"NADZORING_MCP_TOKEN": "env-token"},
    )
    assert env_http.exit_code == 0, env_http.output
    assert captured[-1]["token"] == "env-token"
    assert captured[-1]["host"] == "127.0.0.1"
    assert captured[-1]["port"] == 8766

    bad_host = runner.invoke(cli, ["mcp", "inspector", "--transport", "http", "--host", "0.0.0.0"])
    assert bad_host.exit_code == 1
    assert "loopback-only" in bad_host.output


def test_mcp_inspector_command_errors(monkeypatch):
    """Inspector command maps launch errors and non-zero exit codes."""
    runner = CliRunner()

    def fail_run(**_kwargs: Any) -> int:
        raise mcp_inspector.InspectorError("no npx")

    monkeypatch.setattr(mcp_inspector, "run_inspector", fail_run)
    failed = runner.invoke(cli, ["mcp", "inspector"])
    assert failed.exit_code == 1
    assert "no npx" in failed.output

    monkeypatch.setattr(mcp_inspector, "run_inspector", lambda **_kwargs: 4)
    nonzero = runner.invoke(cli, ["mcp", "inspector", "--mode", "cli"])
    assert nonzero.exit_code == 4


def test_mcp_static_assets_and_docs_are_present():
    """Dashboard assets and documentation include the MCP integration."""
    root = Path(__file__).resolve().parents[1]
    static = root / "src" / "nadzoring" / "web" / "static"
    index = (static / "index.html").read_text(encoding="utf-8")
    script = (static / "mcp.js").read_text(encoding="utf-8")
    i18n = (static / "i18n.js").read_text(encoding="utf-8")
    assert 'data-nav="mcp"' in index
    assert re.search(r"/static/mcp\.js\?v=\d+", index)
    assert "loadMcp" in script
    assert "renderMcp" in script
    assert "OpenCode" in script
    assert '"nav.mcp": "MCP server"' in i18n
    assert '"nav.mcp": "MCP-сервер"' in i18n
    assert '"mcp.preflight"' in i18n
    assert '"mcp.logs"' in i18n
    assert '"mcp.inspector"' in i18n
    mcp_docs = (root / "docs" / "source" / "mcp.rst").read_text(encoding="utf-8")
    assert "nadzoring mcp inspector" in mcp_docs
    assert (root / "docs" / "source" / "commands" / "mcp.rst").exists()
    assert "[mcp]" in (root / "src" / "nadzoring" / "config.py").read_text(encoding="utf-8")
