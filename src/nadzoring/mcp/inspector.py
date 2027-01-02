"""Build and launch MCP Inspector sessions for Nadzoring."""

from __future__ import annotations

import shutil
import subprocess

from nadzoring.mcp.loopback import DEFAULT_MCP_HOST, DEFAULT_MCP_PORT, endpoint_url
from nadzoring.mcp.snippets import resolve_cli_command

INSPECTOR_PACKAGE: str = "@modelcontextprotocol/inspector"
INSPECTOR_MODES: tuple[str, ...] = ("web", "cli", "tui")
INSPECTOR_TRANSPORTS: tuple[str, ...] = ("stdio", "http")


class InspectorError(RuntimeError):
    """Raised when an MCP Inspector session cannot be started."""


def build_inspector_command(
    *,
    transport: str = "stdio",
    mode: str = "web",
    host: str = DEFAULT_MCP_HOST,
    port: int = DEFAULT_MCP_PORT,
    token: str | None = None,
    allow_mutating: bool = False,
    command: str | None = None,
    extra_args: tuple[str, ...] = (),
) -> list[str]:
    """Build the ``npx @modelcontextprotocol/inspector`` command line.

    Args:
        transport: ``stdio`` or ``http`` server connection mode.
        mode: Inspector interface: ``web``, ``cli`` or ``tui``.
        host: Loopback host used for HTTP connections.
        port: Loopback port used for HTTP connections.
        token: MCP-purpose bearer token required for HTTP connections.
        allow_mutating: Expose gated mutating tools in the stdio server.
        command: Optional override for the ``nadzoring`` executable path.
        extra_args: Additional arguments forwarded to Inspector.

    Returns:
        Argument vector suitable for ``subprocess.run``.

    Raises:
        InspectorError: When the transport, mode or HTTP token is invalid.
    """
    if mode not in INSPECTOR_MODES:
        raise InspectorError(f"Unsupported MCP Inspector mode: {mode}")
    if transport not in INSPECTOR_TRANSPORTS:
        raise InspectorError(f"Unsupported MCP transport: {transport}")
    args = ["npx", "--yes", INSPECTOR_PACKAGE, f"--{mode}"]
    if transport == "stdio":
        args.extend([command or resolve_cli_command(), "mcp", "serve"])
        if allow_mutating:
            args.append("--allow-write")
    else:
        credential = token.strip() if token else ""
        if not credential:
            raise InspectorError(
                "HTTP transport requires an MCP token; pass --token or set NADZORING_MCP_TOKEN"
            )
        args.extend([
            "--transport",
            "http",
            "--server-url",
            endpoint_url(host, port),
            "--header",
            f"Authorization: Bearer {credential}",
        ])
    args.extend(extra_args)
    return args


def run_inspector(
    *,
    transport: str = "stdio",
    mode: str = "web",
    host: str = DEFAULT_MCP_HOST,
    port: int = DEFAULT_MCP_PORT,
    token: str | None = None,
    allow_mutating: bool = False,
    command: str | None = None,
    extra_args: tuple[str, ...] = (),
) -> int:
    """Run MCP Inspector attached to a Nadzoring MCP server.

    Args:
        transport: ``stdio`` or ``http`` server connection mode.
        mode: Inspector interface: ``web``, ``cli`` or ``tui``.
        host: Loopback host used for HTTP connections.
        port: Loopback port used for HTTP connections.
        token: MCP-purpose bearer token required for HTTP connections.
        allow_mutating: Expose gated mutating tools in the stdio server.
        command: Optional override for the ``nadzoring`` executable path.
        extra_args: Additional arguments forwarded to Inspector.

    Returns:
        Inspector process exit code.

    Raises:
        InspectorError: When ``npx`` is unavailable or the process cannot start.
    """
    args = build_inspector_command(
        transport=transport,
        mode=mode,
        host=host,
        port=port,
        token=token,
        allow_mutating=allow_mutating,
        command=command,
        extra_args=extra_args,
    )
    if shutil.which("npx") is None:
        raise InspectorError(
            "MCP Inspector requires Node.js and npx; install Node.js and retry"
        )
    try:
        completed = subprocess.run(args, check=False)
    except OSError as exc:
        raise InspectorError(f"Cannot start MCP Inspector: {exc}") from exc
    return completed.returncode
