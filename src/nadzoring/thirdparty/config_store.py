"""Strict validation and TOML persistence for the thirdparty editor."""

from __future__ import annotations

import json
import math
import re
import tomllib
from pathlib import Path
from typing import Any

from nadzoring.config import load_config
from nadzoring.thirdparty.models import (
    DEFAULT_THIRD_PARTY_TIMEOUT,
    MAX_ARG_LENGTH,
    MAX_THIRD_PARTY_ARGS,
    MAX_THIRD_PARTY_TIMEOUT,
    PRESET_NAME_PATTERN,
    TOOL_NAME_PATTERN,
    ToolDefinition,
)
from nadzoring.utils.storage import atomic_write_text

MAX_TOOLS: int = 100
_TOOL_NAME_RE = re.compile(TOOL_NAME_PATTERN)
_PRESET_NAME_RE = re.compile(PRESET_NAME_PATTERN)
_BARE_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _validate_string_list(value: Any, label: str) -> tuple[str, ...]:
    """Validate a list of non-empty program arguments."""
    if value is None:
        return ()
    if not isinstance(value, list):
        raise TypeError(f"{label} must be a list")
    if len(value) > MAX_THIRD_PARTY_ARGS:
        raise ValueError(f"{label} accepts at most {MAX_THIRD_PARTY_ARGS} values")
    items: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item:
            raise ValueError(f"{label} entries must be non-empty strings")
        if len(item) > MAX_ARG_LENGTH or "\x00" in item:
            raise ValueError(f"{label} contains an unsafe argument")
        items.append(item)
    return tuple(items)


def _validate_tool(raw: Any, position: int) -> ToolDefinition:
    """Validate one tool editor record."""
    if not isinstance(raw, dict):
        raise TypeError(f"Tool {position} must be an object")
    name = raw.get("name")
    if not isinstance(name, str) or not _TOOL_NAME_RE.fullmatch(name):
        raise ValueError(f"Tool {position} has an invalid name: {name}")
    binary = raw.get("binary")
    if not isinstance(binary, str) or not binary.strip() or "\x00" in binary:
        raise ValueError(f"Tool {position} binary is required")
    binary = binary.strip()
    description = raw.get("description", "")
    if not isinstance(description, str):
        raise TypeError(f"Tool {position} description must be a string")
    description = description.strip()
    enabled = raw.get("enabled", True)
    if not isinstance(enabled, bool):
        raise TypeError(f"Tool {position} enabled must be a boolean")
    default_args = _validate_string_list(raw.get("args"), f"Tool {position} args")
    allowed_args = _validate_string_list(raw.get("allowed_args"), f"Tool {position} allowed_args")
    blocked_args = _validate_string_list(raw.get("blocked_args"), f"Tool {position} blocked_args")
    timeout_raw = raw.get("timeout")
    timeout: float | None
    if timeout_raw is None:
        timeout = None
    elif (
        isinstance(timeout_raw, bool)
        or not isinstance(timeout_raw, int | float)
        or not math.isfinite(float(timeout_raw))
        or not 0 < float(timeout_raw) <= MAX_THIRD_PARTY_TIMEOUT
    ):
        raise ValueError(f"Tool {position} timeout must be a number from 0 to {MAX_THIRD_PARTY_TIMEOUT:g} seconds")
    else:
        timeout = float(timeout_raw)
    raw_presets = raw.get("presets", {})
    if raw_presets is None:
        raw_presets = {}
    if not isinstance(raw_presets, dict):
        raise TypeError(f"Tool {position} presets must be an object")
    presets: list[tuple[str, tuple[str, ...]]] = []
    for preset_name, preset_args in raw_presets.items():
        if not isinstance(preset_name, str) or not _PRESET_NAME_RE.fullmatch(preset_name):
            raise ValueError(f"Tool {position} has an invalid preset name: {preset_name}")
        if any(existing == preset_name for existing, _ in presets):
            raise ValueError(f"Tool {position} has a duplicate preset: {preset_name}")
        presets.append((preset_name, _validate_string_list(preset_args, f"Tool {position} preset {preset_name}")))
    return ToolDefinition(
        name=name,
        binary=binary,
        description=description,
        enabled=enabled,
        default_args=default_args,
        allowed_args=allowed_args,
        blocked_args=blocked_args,
        timeout=timeout,
        presets=tuple(presets),
    )


def validate_tools_payload(payload: Any) -> tuple[list[ToolDefinition], float]:
    """Validate a full thirdparty editor payload.

    Args:
        payload: Object with ``tools`` list and optional ``default_timeout``.

    Returns:
        Validated tool definitions and default timeout.

    Raises:
        TypeError: When a container or scalar has the wrong type.
        ValueError: When a field is invalid or duplicated.
    """
    if not isinstance(payload, dict):
        raise TypeError("'thirdparty' must be an object")
    unknown = set(payload) - {"tools", "default_timeout"}
    if unknown:
        raise ValueError(f"Unknown thirdparty field: {sorted(unknown)[0]}")
    raw_tools = payload.get("tools")
    if not isinstance(raw_tools, list):
        raise TypeError("tools must be a list")
    if len(raw_tools) > MAX_TOOLS:
        raise ValueError(f"At most {MAX_TOOLS} tools are supported")
    timeout_raw = payload.get("default_timeout", DEFAULT_THIRD_PARTY_TIMEOUT)
    if (
        isinstance(timeout_raw, bool)
        or not isinstance(timeout_raw, int | float)
        or not math.isfinite(float(timeout_raw))
        or not 0 < float(timeout_raw) <= MAX_THIRD_PARTY_TIMEOUT
    ):
        raise ValueError(f"default_timeout must be a number from 0 to {MAX_THIRD_PARTY_TIMEOUT:g} seconds")
    tools: list[ToolDefinition] = []
    names: set[str] = set()
    for position, raw in enumerate(raw_tools, start=1):
        tool = _validate_tool(raw, position)
        if tool.name in names:
            raise ValueError(f"Duplicate thirdparty tool name: {tool.name}")
        names.add(tool.name)
        tools.append(tool)
    return tools, float(timeout_raw)


def tool_to_dict(tool: ToolDefinition) -> dict[str, Any]:
    """Convert a tool definition into the editable payload shape."""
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
    }


def _tool_table(tool: ToolDefinition) -> dict[str, Any]:
    """Build the compact TOML table for one tool."""
    table: dict[str, Any] = {
        "binary": tool.binary,
        "enabled": tool.enabled,
    }
    if tool.description:
        table["description"] = tool.description
    if tool.default_args:
        table["args"] = list(tool.default_args)
    if tool.allowed_args:
        table["allowed_args"] = list(tool.allowed_args)
    if tool.blocked_args:
        table["blocked_args"] = list(tool.blocked_args)
    if tool.timeout is not None:
        table["timeout"] = tool.timeout
    if tool.presets:
        table["presets"] = {name: list(args) for name, args in tool.presets}
    return table


def _toml_key(key: str) -> str:
    """Quote a TOML key when it is not a bare key."""
    return key if _BARE_KEY_RE.fullmatch(key) else json.dumps(key, ensure_ascii=False)


def _toml_value(value: Any) -> str:
    """Serialise a scalar, list or inline table value to TOML."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    if isinstance(value, dict):
        return "{" + ", ".join(f"{_toml_key(str(key))} = {_toml_value(item)}" for key, item in value.items()) + "}"
    raise TypeError(f"Unsupported TOML value type: {type(value).__name__}")


def _serialise_table(data: dict[str, Any], prefix: str, lines: list[str]) -> None:
    """Serialise a mapping recursively into TOML lines."""
    for key, value in data.items():
        if isinstance(value, dict):
            continue
        lines.append(f"{_toml_key(str(key))} = {_toml_value(value)}")
    for key, value in data.items():
        if not isinstance(value, dict):
            continue
        table_name = f"{prefix}.{_toml_key(str(key))}" if prefix else _toml_key(str(key))
        if lines and lines[-1] != "":
            lines.append("")
        lines.append(f"[{table_name}]")
        _serialise_table(value, table_name, lines)


def serialise_toml(data: dict[str, Any]) -> str:
    """Serialise a configuration mapping to stable TOML text."""
    lines: list[str] = []
    _serialise_table(data, "", lines)
    return "\n".join(lines).rstrip() + "\n"


def _read_raw_config(path: Path) -> dict[str, Any]:
    """Read an existing TOML config, refusing to overwrite malformed files."""
    try:
        with path.open("rb") as handle:
            data = tomllib.load(handle)
    except FileNotFoundError:
        return {}
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(f"Cannot read configuration {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Configuration {path} must be a TOML table")
    return data


def load_editor_payload(path: str | Path) -> dict[str, Any]:
    """Return the effective thirdparty tools in editor payload form."""
    destination = Path(path).expanduser()
    config = load_config(destination)
    return {
        "tools": [tool_to_dict(tool) for tool in config.thirdparty_tools],
        "default_timeout": config.thirdparty_default_timeout,
        "config_file": str(destination),
    }


def save_editor_payload(path: str | Path, payload: Any) -> dict[str, Any]:
    """Validate and atomically persist thirdparty tools into nadzoring.toml."""
    tools, default_timeout = validate_tools_payload(payload)
    destination = Path(path).expanduser()
    data = _read_raw_config(destination)
    section: dict[str, Any] = {"default_timeout": default_timeout}
    disabled = [tool.name for tool in tools if not tool.enabled]
    if disabled:
        section["disabled"] = disabled
    section["tools"] = {tool.name: _tool_table(tool) for tool in tools}
    data["thirdparty"] = section
    atomic_write_text(destination, serialise_toml(data), mode=0o600)
    return {
        "tools": [tool_to_dict(tool) for tool in tools],
        "default_timeout": default_timeout,
        "config_file": str(destination),
    }
