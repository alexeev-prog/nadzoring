"""Configuration models for externally managed third-party programs."""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import Any

DEFAULT_THIRD_PARTY_TIMEOUT: float = 30.0
MAX_THIRD_PARTY_TIMEOUT: float = 3600.0
MAX_THIRD_PARTY_ARGS: int = 128
MAX_ARG_LENGTH: int = 4096

TOOL_NAME_PATTERN: str = r"^[a-z0-9][a-z0-9_-]{0,31}$"
PRESET_NAME_PATTERN: str = r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$"
_TOOL_NAME_RE = re.compile(TOOL_NAME_PATTERN)
_PRESET_NAME_RE = re.compile(PRESET_NAME_PATTERN)


@dataclass(frozen=True)
class ToolDefinition:
    """A configured external program and its execution policy.

    Attributes:
        name: Stable tool key used on the command line.
        binary: Executable name or absolute/relative path.
        description: Human-readable purpose of the program.
        enabled: Whether the tool may be executed.
        default_args: Arguments prepended to every invocation.
        allowed_args: Optional option allowlist; empty allows every option.
        blocked_args: Option prefixes that are always rejected.
        timeout: Optional per-tool timeout override in seconds.
        presets: Named argument groups selectable with ``--preset``.
    """

    name: str
    binary: str
    description: str = ""
    enabled: bool = True
    default_args: tuple[str, ...] = ()
    allowed_args: tuple[str, ...] = ()
    blocked_args: tuple[str, ...] = ()
    timeout: float | None = None
    presets: tuple[tuple[str, tuple[str, ...]], ...] = ()

    def preset_map(self) -> dict[str, tuple[str, ...]]:
        """Return presets as a mapping for lookup and reporting.

        Returns:
            Mapping of preset names to argument tuples.
        """
        return dict(self.presets)


DEFAULT_TOOL_DEFINITIONS: tuple[ToolDefinition, ...] = (
    ToolDefinition(
        name="nmap",
        binary="nmap",
        description="Network port scanner and service/OS fingerprinting utility",
    ),
    ToolDefinition(
        name="ssh",
        binary="ssh",
        description="OpenSSH remote login and remote command client",
    ),
    ToolDefinition(
        name="curl",
        binary="curl",
        description="HTTP/HTTPS/FTP transfer and API probing client",
    ),
    ToolDefinition(
        name="wget",
        binary="wget",
        description="Non-interactive network downloader",
    ),
    ToolDefinition(
        name="ping",
        binary="ping",
        description="ICMP echo reachability probe",
    ),
    ToolDefinition(
        name="ifconfig",
        binary="ifconfig",
        description="Legacy network interface configuration utility",
    ),
    ToolDefinition(
        name="ip",
        binary="ip",
        description="Linux iproute2 utility for addresses, links and routes",
        presets=(
            ("addr", ("addr",)),
            ("route", ("route",)),
            ("link", ("link",)),
        ),
    ),
    ToolDefinition(
        name="dig",
        binary="dig",
        description="DNS lookup and delegation diagnostics utility",
    ),
    ToolDefinition(
        name="traceroute",
        binary="traceroute",
        description="Network path and hop-latency probe",
    ),
)


def _text(value: Any, default: str) -> str:
    """Return a stripped non-empty string or a fallback."""
    if isinstance(value, str) and value.strip():
        return value.strip()
    return default


def _flag(value: Any, *, default: bool) -> bool:
    """Return a boolean override or a fallback."""
    return value if isinstance(value, bool) else default


def _arg_list(value: Any) -> tuple[str, ...] | None:
    """Validate a TOML string array, returning ``None`` when malformed."""
    if not isinstance(value, list):
        return None
    result: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item or "\x00" in item:
            return None
        result.append(item)
    return tuple(result)


def _timeout(value: Any, default: float | None) -> float | None:
    """Validate an optional positive timeout."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return default
    numeric = float(value)
    if not 0 < numeric <= MAX_THIRD_PARTY_TIMEOUT:
        return default
    return numeric


def _presets(
    raw: Any,
    base: tuple[tuple[str, tuple[str, ...]], ...],
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Parse a preset mapping, preserving existing entries when malformed."""
    if not isinstance(raw, dict):
        return base
    parsed: dict[str, tuple[str, ...]] = {}
    for name, value in raw.items():
        if not isinstance(name, str) or not _PRESET_NAME_RE.fullmatch(name):
            continue
        args = _arg_list(value)
        if args is None:
            continue
        parsed[name] = args
    return tuple(parsed.items())


def _override(base: ToolDefinition, raw: dict[str, Any]) -> ToolDefinition:
    """Merge one tool table with a base definition."""
    binary = _text(raw.get("binary"), base.binary)
    default_args = _arg_list(raw.get("args"))
    if default_args is None:
        default_args = base.default_args
    allowed_args = _arg_list(raw.get("allowed_args"))
    if allowed_args is None:
        allowed_args = base.allowed_args
    blocked_args = _arg_list(raw.get("blocked_args"))
    if blocked_args is None:
        blocked_args = base.blocked_args
    presets = _presets(raw.get("presets"), base.presets)
    timeout = _timeout(raw.get("timeout"), base.timeout)
    return ToolDefinition(
        name=base.name,
        binary=binary,
        description=_text(raw.get("description"), base.description),
        enabled=_flag(raw.get("enabled"), default=base.enabled),
        default_args=default_args,
        allowed_args=allowed_args,
        blocked_args=blocked_args,
        timeout=timeout,
        presets=presets,
    )


def _disabled_tool_names(section: dict[str, Any]) -> set[str]:
    """Return disabled tool names from configuration."""
    disabled_raw = section.get("disabled")
    if isinstance(disabled_raw, list):
        return {item for item in disabled_raw if isinstance(item, str)}
    return set()


def _custom_tool_definitions(
    tables: dict[str, Any],
    disabled: set[str],
    seen: set[str],
) -> list[ToolDefinition]:
    """Build custom tool definitions not present among built-ins."""
    tools: list[ToolDefinition] = []
    for name, raw in sorted(tables.items()):
        if not isinstance(name, str) or name in seen or not _TOOL_NAME_RE.fullmatch(name):
            continue
        if not isinstance(raw, dict):
            continue
        raw_binary = raw.get("binary")
        if not isinstance(raw_binary, str) or not raw_binary.strip():
            continue
        binary = raw_binary.strip()
        base = ToolDefinition(name=name, binary=binary)
        overrides = {key: value for key, value in raw.items() if key != "binary"}
        custom = _override(base, overrides)
        if name in disabled:
            custom = replace(custom, enabled=False)
        tools.append(custom)
    return tools


def parse_tool_definitions(section: dict[str, Any]) -> tuple[ToolDefinition, ...]:
    """Build validated tool definitions from the ``[thirdparty]`` section.

    Built-in tools are overridden by matching ``[thirdparty.tools.<name>]``
    tables and custom tools can be added the same way.  Malformed entries are
    ignored so a partial configuration never breaks a command.

    Args:
        section: Parsed ``[thirdparty]`` TOML mapping.

    Returns:
        Ordered tuple of validated tool definitions.
    """
    raw_tools = section.get("tools")
    tables = raw_tools if isinstance(raw_tools, dict) else {}
    disabled = _disabled_tool_names(section)

    tools: list[ToolDefinition] = []
    seen: set[str] = set()
    for definition in DEFAULT_TOOL_DEFINITIONS:
        raw = tables.get(definition.name)
        updated = _override(definition, raw) if isinstance(raw, dict) else definition
        if definition.name in disabled:
            updated = replace(updated, enabled=False)
        tools.append(updated)
        seen.add(definition.name)
    tools.extend(_custom_tool_definitions(tables, disabled, seen))
    return tuple(tools)


def find_tool(tools: tuple[ToolDefinition, ...], name: str) -> ToolDefinition | None:
    """Find a tool definition by its key.

    Args:
        tools: Configured tool definitions.
        name: Tool key to find.

    Returns:
        Matching definition or ``None``.
    """
    return next((tool for tool in tools if tool.name == name), None)
