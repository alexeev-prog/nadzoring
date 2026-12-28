"""CLI commands for configured external network programs."""

from __future__ import annotations

from typing import Any

import click

from nadzoring.config import active_config
from nadzoring.thirdparty.core import run_tool, tool_status
from nadzoring.thirdparty.models import MAX_THIRD_PARTY_TIMEOUT, ToolDefinition, find_tool
from nadzoring.utils.decorators import common_cli_options

_MIN_TIMEOUT: float = 0.01


@click.group(name="thirdparty")
def thirdparty_group() -> None:
    """Inspect and run external programs configured in ``nadzoring.toml``."""


@thirdparty_group.result_callback()
@click.pass_context
def _finish_thirdparty(ctx: click.Context, rows: list[dict[str, Any]] | None) -> None:
    """Propagate a failed external program exit status to the CLI."""
    if ctx.invoked_subcommand == "run" and rows and any(not row.get("ok", True) for row in rows):
        ctx.exit(1)


def _active_tools() -> tuple[tuple[ToolDefinition, ...], float]:
    """Return configured tools and their fallback timeout."""
    config = active_config()
    return config.thirdparty_tools, config.thirdparty_default_timeout


def _require_tool(name: str) -> tuple[ToolDefinition, float]:
    """Resolve a configured tool or raise a Click error."""
    tools, default_timeout = _active_tools()
    tool = find_tool(tools, name)
    if tool is None:
        known = ", ".join(item.name for item in tools) or "none"
        raise click.ClickException(f"Unknown third-party tool: {name} (configured: {known})")
    return tool, default_timeout


@thirdparty_group.command(name="list")
@common_cli_options()
@click.option("--available", is_flag=True, help="Only show tools whose executable is present.")
def list_tools(*, available: bool) -> list[dict[str, Any]]:
    """List configured external tools and their availability."""
    tools, default_timeout = _active_tools()
    rows = [tool_status(tool, default_timeout=default_timeout) for tool in tools]
    return [row for row in rows if row["available"]] if available else rows


@thirdparty_group.command(name="show")
@common_cli_options()
@click.argument("tool_name")
def show_tool(tool_name: str) -> list[dict[str, Any]]:
    """Show the effective configuration of one external tool."""
    tool, default_timeout = _require_tool(tool_name)
    return [tool_status(tool, default_timeout=default_timeout)]


@thirdparty_group.command(name="check")
@common_cli_options()
@click.argument("tool_name", required=False)
def check_tools(tool_name: str | None) -> list[dict[str, Any]]:
    """Check whether configured external executables are available."""
    selected: tuple[ToolDefinition, ...]
    if tool_name is None:
        selected, default_timeout = _active_tools()
    else:
        tool, default_timeout = _require_tool(tool_name)
        selected = (tool,)
    rows: list[dict[str, Any]] = []
    for tool in selected:
        status = tool_status(tool, default_timeout=default_timeout)
        rows.append({
            "name": status["name"],
            "enabled": status["enabled"],
            "binary": status["binary"],
            "path": status["path"],
            "available": status["available"],
            "timeout": status["timeout"],
        })
    return rows


@thirdparty_group.command(
    name="run",
    context_settings={"ignore_unknown_options": True, "allow_extra_args": True},
)
@common_cli_options()
@click.option("--preset", default=None, help="Named argument preset from the tool configuration.")
@click.option(
    "--timeout",
    type=click.FloatRange(_MIN_TIMEOUT, MAX_THIRD_PARTY_TIMEOUT),
    default=None,
    help=f"Execution timeout in seconds (default: tool config or 30, max {MAX_THIRD_PARTY_TIMEOUT:g}).",
)
@click.argument("tool_name")
@click.argument("arguments", nargs=-1, type=click.UNPROCESSED)
def run_external_tool(
    tool_name: str,
    arguments: tuple[str, ...],
    preset: str | None,
    timeout: float | None,
) -> list[dict[str, Any]]:
    """Run a configured external tool with optional preset and arguments.

    Arguments are passed directly without a shell.  Use ``--preset`` for a
    named group and append program options normally, for example
    ``nadzoring thirdparty run nmap -sV example.com``.
    """
    tool, default_timeout = _require_tool(tool_name)
    try:
        result = run_tool(
            tool,
            arguments,
            preset=preset,
            timeout=timeout,
            default_timeout=default_timeout,
        )
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    return [result]
