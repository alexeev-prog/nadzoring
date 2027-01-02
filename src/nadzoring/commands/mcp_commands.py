"""CLI commands for the Nadzoring MCP server."""

from __future__ import annotations

import importlib
import json
from typing import Any

import click

from nadzoring.config import active_config
from nadzoring.utils.decorators import common_cli_options

_INSTALL_HINT: str = "The MCP extra is not installed. Install it with: pip install 'nadzoring[mcp]'"
_SDK_MODULES: tuple[str, ...] = ("mcp", "pydantic")
_MAX_PORT: int = 65535


def _require_sdk() -> None:
    """Raise an actionable error when the optional MCP SDK is unavailable."""
    try:
        importlib.import_module("mcp.server.mcpserver")
    except ModuleNotFoundError as exc:
        if exc.name in _SDK_MODULES or (exc.name or "").startswith("mcp."):
            raise click.ClickException(_INSTALL_HINT) from exc
        raise


def _tool_rows(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten catalogue metadata into table-friendly rows."""
    rows = [
        {
            "kind": "tool",
            "name": tool["name"],
            "description": tool["description"],
            "read_only": tool["annotations"].get("readOnlyHint"),
            "destructive": tool["annotations"].get("destructiveHint"),
            "open_world": tool["annotations"].get("openWorldHint"),
            "mutating": tool["mutating"],
        }
        for tool in payload["tools"]
    ]
    rows.extend(
        {
            "kind": "prompt",
            "name": prompt["name"],
            "description": prompt["description"],
            "read_only": None,
            "destructive": None,
            "open_world": None,
            "mutating": False,
        }
        for prompt in payload["prompts"]
    )
    rows.extend(
        {
            "kind": "resource",
            "name": resource["uri"],
            "description": resource["description"],
            "read_only": True,
            "destructive": False,
            "open_world": False,
            "mutating": False,
        }
        for resource in payload["resources"]
    )
    return rows


@click.group(name="mcp")
def mcp_group() -> None:
    """Run the MCP server and inspect its client configuration."""


@mcp_group.command(name="serve")
@click.option(
    "--transport",
    type=click.Choice(["stdio", "http"], case_sensitive=False),
    default="stdio",
    show_default=True,
    help="Transport: stdio (default) or loopback Streamable HTTP.",
)
@click.option("--host", default=None, help="Loopback bind host for HTTP (default: [mcp].host).")
@click.option(
    "--port",
    type=click.IntRange(1, _MAX_PORT),
    default=None,
    help="HTTP port (default: [mcp].port or 8766).",
)
@click.option("--allow-write", is_flag=True, help="Expose gated mutating tools.")
def serve_command(transport: str, host: str | None, port: int | None, *, allow_write: bool) -> None:
    """Serve Nadzoring tools over MCP (stdio or loopback Streamable HTTP)."""
    _require_sdk()
    from nadzoring.mcp.loopback import normalize_loopback_host
    from nadzoring.mcp.runtime import ToolRuntime
    from nadzoring.mcp.server import serve

    config = active_config()
    effective_host = host or config.mcp_host
    effective_port = port or config.mcp_port
    effective_transport = transport.lower()
    if effective_transport == "http":
        try:
            effective_host = normalize_loopback_host(effective_host)
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc
    runtime = ToolRuntime.from_config(
        config,
        allow_mutating=allow_write or config.mcp_allow_mutating,
    )
    serve(runtime, transport=effective_transport, host=effective_host, port=effective_port)


@mcp_group.command(name="tools")
@common_cli_options()
def tools_command() -> list[dict[str, Any]]:
    """List exposed MCP tools, prompts and resources with annotations."""
    _require_sdk()
    from nadzoring.mcp.resources import build_catalog_payload

    config = active_config()
    payload = build_catalog_payload(allow_mutating=config.mcp_allow_mutating)
    return _tool_rows(payload)


@mcp_group.command(name="config")
@click.option(
    "--token",
    envvar="NADZORING_MCP_TOKEN",
    default=None,
    help="Real MCP token to embed in HTTP snippets (default: placeholder).",
)
def config_command(token: str | None) -> None:
    """Print ready-to-paste MCP client JSON snippets for Claude Desktop, Cursor and OpenCode.

    The command intentionally emits nested JSON directly instead of using
    ``@common_cli_options`` tabular output, because each client configuration is
    a nested JSON fragment meant to be pasted into its config file.
    """
    _require_sdk()
    from nadzoring.mcp.snippets import client_config_snippets

    config = active_config()
    snippets = client_config_snippets(host=config.mcp_host, port=config.mcp_port, token=token)
    click.echo(json.dumps(snippets, ensure_ascii=False, indent=2))


@mcp_group.command(
    name="inspector",
    context_settings={"ignore_unknown_options": True, "allow_extra_args": True},
)
@click.option(
    "--transport",
    type=click.Choice(["stdio", "http"], case_sensitive=False),
    default="stdio",
    show_default=True,
    help="Transport used to connect Inspector: stdio (default) or loopback HTTP.",
)
@click.option(
    "--mode",
    type=click.Choice(["web", "cli", "tui"], case_sensitive=False),
    default="web",
    show_default=True,
    help="Inspector interface: web UI (default), CLI or TUI.",
)
@click.option("--host", default=None, help="Loopback host for HTTP (default: [mcp].host).")
@click.option(
    "--port",
    type=click.IntRange(1, _MAX_PORT),
    default=None,
    help="HTTP port (default: [mcp].port or 8766).",
)
@click.option(
    "--token",
    envvar="NADZORING_MCP_TOKEN",
    default=None,
    help="MCP bearer token for HTTP transport (or NADZORING_MCP_TOKEN).",
)
@click.option("--allow-write", is_flag=True, help="Expose gated mutating tools in stdio mode.")
@click.argument("extra_args", nargs=-1, type=click.UNPROCESSED)
def inspector_command(
    transport: str,
    mode: str,
    host: str | None,
    port: int | None,
    token: str | None,
    extra_args: tuple[str, ...],
    *,
    allow_write: bool,
) -> None:
    """Launch MCP Inspector against the Nadzoring server.

    Extra arguments are forwarded verbatim to Inspector, for example
    ``-- --method tools/list`` in CLI mode.
    """
    _require_sdk()
    from nadzoring.mcp.inspector import InspectorError, run_inspector
    from nadzoring.mcp.loopback import normalize_loopback_host

    config = active_config()
    effective_host = host or config.mcp_host
    effective_port = port or config.mcp_port
    effective_transport = transport.lower()
    if effective_transport == "http":
        try:
            effective_host = normalize_loopback_host(effective_host)
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc
    try:
        exit_code = run_inspector(
            transport=effective_transport,
            mode=mode.lower(),
            host=effective_host,
            port=effective_port,
            token=token,
            allow_mutating=allow_write,
            extra_args=extra_args,
        )
    except InspectorError as exc:
        raise click.ClickException(str(exc)) from exc
    if exit_code:
        raise click.exceptions.Exit(exit_code)
