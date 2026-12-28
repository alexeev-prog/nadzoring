"""Dashboard editor for the ``[thirdparty]`` section of ``nadzoring.toml``."""

from __future__ import annotations

import json
import math
import re
import shutil
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

from nadzoring.config import resolve_config_path
from nadzoring.thirdparty.core import executable_path
from nadzoring.thirdparty.models import (
    DEFAULT_THIRD_PARTY_TIMEOUT,
    MAX_ARG_LENGTH,
    MAX_THIRD_PARTY_ARGS,
    MAX_THIRD_PARTY_TIMEOUT,
    ToolDefinition,
)
from nadzoring.utils.storage import atomic_write_text

_TOOL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_PRESET_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$")
_DESCRIPTION_LIMIT: int = 300
_MAX_BINARY_LENGTH: int = 512
_CONTROL_CHAR_LIMIT: int = 32
_CONFIG_FILE_MODE: int = 0o600


def _unescape(value: str) -> str:
    """Return a TOML basic-string literal for a Python string."""
    return json.dumps(value, ensure_ascii=False)


def _key(value: str) -> str:
    """Serialise a TOML bare or quoted key."""
    if _TOOL_NAME_RE.fullmatch(value) or _PRESET_NAME_RE.fullmatch(value):
        return value
    return _unescape(value)


def _string_list(raw: Any, field: str) -> list[str]:
    if not isinstance(raw, list):
        raise TypeError(f"{field} must be a list")
    if len(raw) > MAX_THIRD_PARTY_ARGS:
        raise ValueError(f"{field} supports at most {MAX_THIRD_PARTY_ARGS} entries")
    result: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item or "\x00" in item:
            raise ValueError(f"{field} must contain non-empty strings without NUL bytes")
        if len(item) > MAX_ARG_LENGTH:
            raise ValueError(f"{field} entries must be at most {MAX_ARG_LENGTH} characters")
        result.append(item)
    return result


def _tool_payload(tool: ToolDefinition, *, which: Callable[[str], str | None] = shutil.which) -> dict[str, Any]:
    """Convert one tool definition into the editable UI/API shape."""
    path = executable_path(tool.binary, which=which)
    return {
        "name": tool.name,
        "binary": tool.binary,
        "description": tool.description,
        "enabled": tool.enabled,
        "args": list(tool.default_args),
        "allowed_args": list(tool.allowed_args),
        "blocked_args": list(tool.blocked_args),
        "timeout": tool.timeout,
        "presets": {name: list(args) for name, args in tool.presets},
        "available": path is not None,
        "path": path or "",
    }


def editor_payload(
    tools: tuple[ToolDefinition, ...],
    default_timeout: float,
    *,
    which: Callable[[str], str | None] = shutil.which,
) -> dict[str, Any]:
    """Return effective third-party tool definitions for the editor."""
    return {
        "default_timeout": float(default_timeout),
        "tools": [_tool_payload(tool, which=which) for tool in tools],
    }


def _validate_tool_name(raw: dict[str, Any], position: int) -> str:
    """Validate a tool key."""
    name = raw.get("name")
    if not isinstance(name, str) or not _TOOL_NAME_RE.fullmatch(name):
        raise ValueError(f"Tool {position} has an invalid name: {name!r}")
    return name


def _validate_tool_binary(raw: dict[str, Any], name: str) -> str:
    """Validate a tool binary path or command name."""
    binary = raw.get("binary")
    if not isinstance(binary, str) or not binary.strip() or "\x00" in binary:
        raise ValueError(f"Tool {name} binary must be a non-empty string")
    binary = binary.strip()
    if len(binary) > _MAX_BINARY_LENGTH:
        raise ValueError(f"Tool {name} binary is too long")
    return binary


def _validate_tool_description(raw: dict[str, Any], name: str) -> str:
    """Validate a tool description string."""
    description = raw.get("description", "")
    if not isinstance(description, str):
        raise TypeError(f"Tool {name} description must be a string")
    description = description.strip()
    has_control_char = any(ord(char) < _CONTROL_CHAR_LIMIT and char != "\t" for char in description)
    if len(description) > _DESCRIPTION_LIMIT or has_control_char:
        raise ValueError(f"Tool {name} description is invalid")
    return description


def _validate_tool_timeout(raw: dict[str, Any], name: str) -> float | None:
    """Validate an optional tool timeout in seconds."""
    timeout = raw.get("timeout")
    if timeout is None:
        return None
    if isinstance(timeout, bool) or not isinstance(timeout, int | float):
        raise TypeError(f"Tool {name} timeout must be a number or null")
    if not math.isfinite(float(timeout)) or not 0 < float(timeout) <= MAX_THIRD_PARTY_TIMEOUT:
        raise ValueError(f"Tool {name} timeout must be between 0 and {MAX_THIRD_PARTY_TIMEOUT:g}")
    return float(timeout)


def _validate_tool_presets(raw: Any, name: str) -> dict[str, list[str]]:
    """Validate a tool preset mapping."""
    presets_raw = raw.get("presets", {})
    if not isinstance(presets_raw, dict):
        raise TypeError(f"Tool {name} presets must be an object")
    presets: dict[str, list[str]] = {}
    for preset_name, args in presets_raw.items():
        if not isinstance(preset_name, str) or not _PRESET_NAME_RE.fullmatch(preset_name):
            raise ValueError(f"Tool {name} has an invalid preset name: {preset_name!r}")
        presets[preset_name] = _string_list(args, f"Tool {name} preset {preset_name}")
    return presets


def _validate_tool(raw: Any, position: int) -> dict[str, Any]:
    """Validate one editable tool configuration object."""
    if not isinstance(raw, dict):
        raise TypeError(f"Tool {position} must be an object")
    allowed = {
        "name", "binary", "description", "enabled", "args", "allowed_args",
        "blocked_args", "timeout", "presets", "available", "path", "id",
    }
    unknown = set(raw) - allowed
    if unknown:
        raise ValueError(f"Tool {position} has an unknown field: {min(unknown)}")
    name = _validate_tool_name(raw, position)
    enabled = raw.get("enabled", True)
    if not isinstance(enabled, bool):
        raise TypeError(f"Tool {name} enabled must be a boolean")
    return {
        "name": name,
        "binary": _validate_tool_binary(raw, name),
        "description": _validate_tool_description(raw, name),
        "enabled": enabled,
        "args": _string_list(raw.get("args", []), f"Tool {name} args"),
        "allowed_args": _string_list(raw.get("allowed_args", []), f"Tool {name} allowed_args"),
        "blocked_args": _string_list(raw.get("blocked_args", []), f"Tool {name} blocked_args"),
        "timeout": _validate_tool_timeout(raw, name),
        "presets": _validate_tool_presets(raw, name),
    }


def _validate_default_timeout(payload: dict[str, Any]) -> float:
    """Validate the editor's default timeout value."""
    timeout_raw = payload.get("default_timeout", DEFAULT_THIRD_PARTY_TIMEOUT)
    if isinstance(timeout_raw, bool) or not isinstance(timeout_raw, int | float):
        raise TypeError("default_timeout must be a number")
    timeout = float(timeout_raw)
    if not math.isfinite(timeout) or not 0 < timeout <= MAX_THIRD_PARTY_TIMEOUT:
        raise ValueError(f"default_timeout must be between 0 and {MAX_THIRD_PARTY_TIMEOUT:g}")
    return timeout


def validate_editor_payload(payload: Any) -> tuple[list[dict[str, Any]], float]:
    """Validate an editor save payload and return clean tools and timeout."""
    if not isinstance(payload, dict):
        raise TypeError("'thirdparty' must be an object")
    unknown = set(payload) - {"tools", "default_timeout"}
    if unknown:
        raise ValueError(f"Unknown thirdparty field: {min(unknown)}")
    tools_raw = payload.get("tools")
    if not isinstance(tools_raw, list):
        raise TypeError("'tools' must be a list")
    if len(tools_raw) > 100:
        raise ValueError("At most 100 third-party tools are supported")
    timeout = _validate_default_timeout(payload)
    tools: list[dict[str, Any]] = []
    seen: set[str] = set()
    for position, raw in enumerate(tools_raw, start=1):
        tool = _validate_tool(raw, position)
        if tool["name"] in seen:
            raise ValueError(f"Duplicate tool name: {tool['name']}")
        seen.add(tool["name"])
        tools.append(tool)
    return tools, timeout


def render_thirdparty_section(tools: list[dict[str, Any]], default_timeout: float) -> str:
    """Render the managed ``[thirdparty]`` TOML section."""
    lines = [
        "[thirdparty]",
        f"default_timeout = {default_timeout:g}",
    ]
    for tool in tools:
        lines.extend([
            "",
            f"[thirdparty.tools.{_key(tool['name'])}]",
            f"binary = {_unescape(tool['binary'])}",
        ])
        if tool["description"]:
            lines.append(f"description = {_unescape(tool['description'])}")
        enabled_value = "true" if tool["enabled"] else "false"
        lines.append(f"enabled = {enabled_value}")
        if tool["args"]:
            lines.append(f"args = {json.dumps(tool['args'], ensure_ascii=False)}")
        if tool["allowed_args"]:
            lines.append(f"allowed_args = {json.dumps(tool['allowed_args'], ensure_ascii=False)}")
        if tool["blocked_args"]:
            lines.append(f"blocked_args = {json.dumps(tool['blocked_args'], ensure_ascii=False)}")
        if tool["timeout"] is not None:
            lines.append(f"timeout = {tool['timeout']:g}")
        if tool["presets"]:
            lines.extend(["", f"[thirdparty.tools.{_key(tool['name'])}.presets]"])
            for preset_name, args in tool["presets"].items():
                lines.append(f"{_key(preset_name)} = {json.dumps(args, ensure_ascii=False)}")
    return "{}\n".format("\n".join(lines))


def replace_thirdparty_section(existing: str, section: str) -> str:
    """Replace an existing ``[thirdparty]`` block or append a new section."""
    kept: list[str] = []
    skipping = False
    for line in existing.splitlines():
        stripped = line.strip()
        header = stripped.split("#", 1)[0].strip()
        if header.startswith("[") and header.endswith("]"):
            skipping = header == "[thirdparty]" or header.startswith("[thirdparty.")
        if not skipping:
            kept.append(line)
    prefix = "\n".join(kept).strip("\n")
    result = f"{prefix}\n\n{section}" if prefix else section
    tomllib.loads(result)
    return result


def save_editor_payload(payload: Any, *, config_path: str | Path | None = None) -> dict[str, Any]:
    """Validate, merge and atomically persist third-party editor changes."""
    tools, default_timeout = validate_editor_payload(payload)
    destination = resolve_config_path() if config_path is None else Path(config_path).expanduser()
    try:
        existing = destination.read_text(encoding="utf-8")
    except FileNotFoundError:
        existing = ""
    section = render_thirdparty_section(tools, default_timeout)
    text = replace_thirdparty_section(existing, section)
    atomic_write_text(destination, text, mode=_CONFIG_FILE_MODE)
    return {"tools": tools, "default_timeout": default_timeout, "config_file": str(destination)}
