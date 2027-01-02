"""Nadzoring MCP server package with lazy public exports.

Importing :mod:`nadzoring.mcp` never imports the optional MCP SDK; heavy
modules are resolved only when a public name is requested.
"""

from __future__ import annotations

from importlib import import_module
from types import MappingProxyType
from typing import Any

__all__: list[str] = [
    "available_tool_specs",
    "build_catalog_payload",
    "build_client_config",
    "build_opencode_config",
    "build_server",
    "client_config_snippets",
    "create_http_app",
    "invoke_tool",
    "prompt_catalog",
    "resource_content",
    "run_http",
    "run_stdio",
    "serve",
    "tool_catalog",
]

_EXPORTS: MappingProxyType[str, str] = MappingProxyType({
    "available_tool_specs": "tools",
    "invoke_tool": "tools",
    "tool_catalog": "tools",
    "build_catalog_payload": "resources",
    "prompt_catalog": "prompts",
    "resource_content": "resources",
    "build_client_config": "snippets",
    "build_opencode_config": "snippets",
    "client_config_snippets": "snippets",
    "build_server": "server",
    "create_http_app": "server",
    "run_http": "server",
    "run_stdio": "server",
    "serve": "server",
})


def __getattr__(name: str) -> Any:
    """Lazily import and return a public package attribute."""
    module_name = _EXPORTS.get(name)
    if module_name is None:
        raise AttributeError(f"module 'nadzoring.mcp' has no attribute {name!r}")
    module = import_module(f"nadzoring.mcp.{module_name}")
    return getattr(module, name)
