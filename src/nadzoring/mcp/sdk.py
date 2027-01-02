"""Optional MCP SDK availability helper."""

from __future__ import annotations

import importlib

MCP_SDK_MODULE: str = "mcp.server.mcpserver"


def mcp_sdk_installed() -> bool:
    """Return whether the optional MCP SDK is importable.

    Returns:
        ``True`` when ``mcp.server.mcpserver`` can be imported.
    """
    try:
        importlib.import_module(MCP_SDK_MODULE)
    except ModuleNotFoundError:
        return False
    return True
