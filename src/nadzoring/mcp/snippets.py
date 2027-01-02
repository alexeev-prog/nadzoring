"""Ready-to-paste MCP client configuration snippets."""

from __future__ import annotations

import shutil
import sys
from pathlib import Path
from typing import Any

from nadzoring.mcp.loopback import DEFAULT_MCP_HOST, DEFAULT_MCP_PORT, endpoint_url

_TOKEN_PLACEHOLDER: str = "<MCP_TOKEN>"
_CLIENTS: tuple[str, ...] = ("claude_desktop", "cursor")


def resolve_cli_command() -> str:
    """Return an absolute path to the ``nadzoring`` executable when available.

    GUI MCP clients often launch servers without the project virtualenv on
    ``PATH``, so local snippets must point at the real executable.

    Returns:
        Resolved executable path, or ``"nadzoring"`` when it cannot be located.
    """
    found = shutil.which("nadzoring")
    if found:
        return str(Path(found).resolve())
    executable = "nadzoring.exe" if sys.platform == "win32" else "nadzoring"
    sibling = Path(sys.executable).with_name(executable)
    if sibling.is_file():
        return str(sibling.resolve())
    return "nadzoring"


def _http_headers(token: str | None) -> dict[str, str]:
    """Build the bearer authentication header for HTTP snippets."""
    credential = token.strip() if token and token.strip() else _TOKEN_PLACEHOLDER
    return {"Authorization": f"Bearer {credential}"}


def build_client_config(
    transport: str,
    *,
    host: str = DEFAULT_MCP_HOST,
    port: int = DEFAULT_MCP_PORT,
    command: str | None = None,
    token: str | None = None,
) -> dict[str, Any]:
    """Build one Claude Desktop/Cursor ``mcpServers`` configuration snippet.

    Args:
        transport: ``stdio`` or ``http``.
        host: Loopback host used in HTTP URLs.
        port: HTTP port used in HTTP URLs.
        command: Optional executable override for stdio snippets.
        token: Optional real MCP token; a placeholder is used when omitted.

    Returns:
        JSON-serialisable ``mcpServers`` fragment.

    Raises:
        ValueError: When the transport is not ``stdio`` or ``http``.
    """
    if transport == "stdio":
        executable = command or resolve_cli_command()
        server: dict[str, Any] = {"command": executable, "args": ["mcp", "serve"]}
    elif transport == "http":
        server = {
            "url": endpoint_url(host, port),
            "headers": _http_headers(token),
        }
    else:
        raise ValueError("transport must be 'stdio' or 'http'")
    return {"mcpServers": {"nadzoring": server}}


def build_opencode_config(
    transport: str,
    *,
    host: str = DEFAULT_MCP_HOST,
    port: int = DEFAULT_MCP_PORT,
    command: str | None = None,
    token: str | None = None,
) -> dict[str, Any]:
    """Build one OpenCode ``mcp.servers`` configuration snippet.

    Args:
        transport: ``stdio`` or ``http``.
        host: Loopback host used in HTTP URLs.
        port: HTTP port used in HTTP URLs.
        command: Optional executable override for local snippets.
        token: Optional real MCP token; a placeholder is used when omitted.

    Returns:
        JSON-serialisable ``mcp.servers`` fragment.

    Raises:
        ValueError: When the transport is not ``stdio`` or ``http``.
    """
    if transport == "stdio":
        executable = command or resolve_cli_command()
        server: dict[str, Any] = {"type": "local", "command": [executable, "mcp", "serve"]}
    elif transport == "http":
        server = {
            "type": "remote",
            "url": endpoint_url(host, port),
            "oauth": False,
            "headers": _http_headers(token),
        }
    else:
        raise ValueError("transport must be 'stdio' or 'http'")
    return {"mcp": {"servers": {"nadzoring": server}}}


def client_config_snippets(
    *,
    host: str = DEFAULT_MCP_HOST,
    port: int = DEFAULT_MCP_PORT,
    token: str | None = None,
) -> dict[str, dict[str, dict[str, Any]]]:
    """Build stdio and HTTP snippets for Claude Desktop, Cursor and OpenCode.

    Args:
        host: Loopback host used in HTTP URLs.
        port: HTTP port used in HTTP URLs.
        token: Optional real MCP token; a placeholder is used when omitted.

    Returns:
        Mapping with ``stdio`` and ``http`` sections keyed by client id.
    """
    command = resolve_cli_command()
    stdio = build_client_config("stdio", command=command)
    http = build_client_config("http", host=host, port=port, token=token)
    stdio_clients: dict[str, dict[str, Any]] = {
        client: {"mcpServers": dict(stdio["mcpServers"])} for client in _CLIENTS
    }
    http_clients: dict[str, dict[str, Any]] = {
        client: {"mcpServers": dict(http["mcpServers"])} for client in _CLIENTS
    }
    stdio_clients["opencode"] = build_opencode_config("stdio", command=command)
    http_clients["opencode"] = build_opencode_config("http", host=host, port=port, token=token)
    return {"stdio": stdio_clients, "http": http_clients}
