"""Introspection of the Click command tree for the web dashboard.

The dashboard builds command forms dynamically from Click metadata, so new
commands appear without changing the frontend or duplicating argument lists.
"""

from __future__ import annotations

import inspect
import operator
from collections.abc import Mapping
from functools import lru_cache
from types import MappingProxyType
from typing import Any

import click

_UNSET = getattr(click.core, "UNSET", object())
_DESCRIPTION = "description"
_ICON = "icon"

_HIDDEN_UI_PARAMS: frozenset[str] = frozenset((
    "output",
    "save",
    "no_color",
    "verbose",
    "quiet",
    "watch",
    "proxy",
))

REPORT_FORMATS: tuple[str, ...] = ("html", "html_table", "json", "csv", "markdown")

_GROUP_METADATA: Mapping[str, Mapping[str, str]] = MappingProxyType({
    "dns": {_DESCRIPTION: "DNS lookup, trace, comparison and poisoning diagnostics", _ICON: "layers"},
    "network-base": {_DESCRIPTION: "Core network diagnostics, routing, ports and latency probes", _ICON: "activity"},
    "security": {_DESCRIPTION: "OWASP self-audit, TLS, headers, email and certificate checks", _ICON: "shield"},
    "infosec": {_DESCRIPTION: "Cryptographic policy, TLS posture and offline hashing", _ICON: "shield"},
    "crypto": {_DESCRIPTION: "Symmetric/asymmetric crypto, keys, certificates and signatures", _ICON: "graph"},
    "pentest": {_DESCRIPTION: "Safe authorized reconnaissance and exposure checks", _ICON: "activity"},
    "networking": {_DESCRIPTION: "Subnet, MAC, IP and port-service utilities", _ICON: "network"},
    "arp": {_DESCRIPTION: "ARP cache inspection and spoofing monitoring", _ICON: "command"},
    "block": {_DESCRIPTION: "Blocking diagnostics via DNS, TCP, TLS, HTTP and QUIC", _ICON: "server"},
    "monitor": {_DESCRIPTION: "Continuous monitoring with logs, history and alerts", _ICON: "activity"},
    "http": {_DESCRIPTION: "HTTP status, headers, methods, TLS and sitemaps", _ICON: "terminal"},
    "history": {_DESCRIPTION: "Stored observations, summaries and trends", _ICON: "history"},
    "asn": {_DESCRIPTION: "ASN and announced-prefix lookups", _ICON: "layers"},
    "isitup": {_DESCRIPTION: "Availability checks with local history", _ICON: "activity"},
    "config": {_DESCRIPTION: "Inspect or create nadzoring.toml configuration", _ICON: "server"},
    "trace": {_DESCRIPTION: "Traceroute and network path diagnostics", _ICON: "activity"},
    "core": {_DESCRIPTION: "Version, changelog, updates and release helpers", _ICON: "layers"},
    "completion": {_DESCRIPTION: "Shell completion script generation", _ICON: "command"},
    "thirdparty": {_DESCRIPTION: "Manage and run external tools with argument policies", _ICON: "tool"},
    "pipeline": {_DESCRIPTION: "Portable pipelines, templates, versions and CI/CD export", _ICON: "pipeline"},
    "mcp": {_DESCRIPTION: "Model Context Protocol server, client config and tool catalogue", _ICON: "graph"},
    "general": {_DESCRIPTION: "Top-level utility commands", _ICON: "command"},
})


_LONG_RUNNING_NAMES: frozenset[str] = frozenset(("monitor", "monitor-spoofing", "watch-ssl"))
_MONITORING_NAMES: frozenset[str] = frozenset(("latency-trend", "dns-leak-test", "is-down"))
_PARAM_TYPE_KINDS: tuple[tuple[type[click.ParamType], str], ...] = (
    (click.types.IntParamType, "int"),
    (click.types.FloatParamType, "float"),
    (click.types.BoolParamType, "bool"),
)


def _type_spec(param_type: click.ParamType) -> dict[str, Any]:
    """Describe a Click parameter type for the frontend."""
    if isinstance(param_type, click.Choice):
        return {
            "kind": "choice",
            "choices": list(param_type.choices),
            "case_sensitive": param_type.case_sensitive,
        }
    if isinstance(param_type, click.IntRange | click.FloatRange):
        kind = "int" if isinstance(param_type, click.IntRange) else "float"
        return {"kind": kind, "min": param_type.min, "max": param_type.max}
    if isinstance(param_type, click.Path):
        return {
            "kind": "path",
            "exists": param_type.exists,
            "dir_okay": param_type.dir_okay,
            "file_okay": param_type.file_okay,
        }
    kind = "str"
    for param_class, kind_name in _PARAM_TYPE_KINDS:
        if isinstance(param_type, param_class):
            kind = kind_name
            break
    return {"kind": kind}


def _normalise_default(default: Any) -> Any:
    """Convert Click sentinel and tuple defaults into JSON-friendly values."""
    if default is _UNSET or default is None or callable(default):
        return None
    if isinstance(default, tuple):
        return list(default)
    return default


def _option_spec(param: click.Option) -> dict[str, Any]:
    """Describe one Click option."""
    spec = {
        "name": param.name,
        "kind": "option",
        "opts": list(param.opts),
        "long_opt": next((opt for opt in param.opts if opt.startswith("--")), param.opts[0]),
        "secondary_opts": list(param.secondary_opts),
        "secondary_long_opt": next((opt for opt in param.secondary_opts if opt.startswith("--")), None),
        "help": param.help or "",
        "required": bool(param.required),
        "is_flag": bool(param.is_flag),
        "multiple": bool(param.multiple),
        "count": bool(param.count),
        "nargs": param.nargs,
        "default": _normalise_default(param.default),
        "metavar": param.metavar,
        "hidden": bool(param.hidden) or param.name in _HIDDEN_UI_PARAMS,
        "secret": param.name in {"secret", "password", "passphrase", "token"},
        "type": _type_spec(param.type),
    }
    if param.is_flag and spec["default"] is None:
        spec["default"] = False
    return spec


def _argument_spec(param: click.Argument) -> dict[str, Any]:
    """Describe one Click positional argument."""
    return {
        "name": param.name,
        "kind": "argument",
        "opts": [],
        "long_opt": None,
        "help": "",
        "required": bool(param.required),
        "is_flag": False,
        "multiple": param.nargs == -1,
        "count": False,
        "nargs": param.nargs,
        "default": None,
        "metavar": param.metavar,
        "hidden": False,
        "secret": param.name in {"secret", "password", "passphrase", "token"},
        "type": _type_spec(param.type),
    }


def _param_spec(param: click.Parameter) -> dict[str, Any] | None:
    """Describe a parameter, or return ``None`` for unsupported entries."""
    if isinstance(param, click.Option):
        return _option_spec(param)
    if isinstance(param, click.Argument):
        return _argument_spec(param)
    return None


def _command_entry(command: click.Command, path: list[str]) -> dict[str, Any]:
    """Build a catalog entry for one leaf command."""
    params = [spec for param in command.params if (spec := _param_spec(param)) is not None]
    output_param = next((param for param in params if param["name"] == "output"), None)
    output_formats: list[str] = []
    if output_param and output_param["type"]["kind"] == "choice":
        output_formats = [str(item) for item in output_param["type"].get("choices", [])]
    supports_save = any(param["name"] == "save" for param in params)
    report_formats = [fmt for fmt in output_formats if fmt in REPORT_FORMATS]
    name = path[-1]
    return {
        "id": " ".join(path),
        "group": path[0] if len(path) > 1 else "general",
        "path": path,
        "name": name,
        "help": inspect.cleandoc(command.help or command.short_help or ""),
        "short_help": command.short_help or "",
        "params": params,
        "supports_json": "json" in output_formats,
        "supports_output": output_param is not None,
        "output_formats": output_formats,
        "supports_save": supports_save,
        "supports_reports": supports_save and bool(report_formats),
        "report_formats": report_formats,
        "long_running": name in _LONG_RUNNING_NAMES
        or (path[0] == "monitor" and name in {"http", "tcp", "cert", "run"}),
        "monitoring": path[0] == "monitor" or name in _MONITORING_NAMES or name in _LONG_RUNNING_NAMES,
        "dangerous": name == "update",
        "hidden": False,
    }


def _walk_group(
    group: click.Group,
    path: list[str],
    entries: list[dict[str, Any]],
    seen_groups: set[int],
) -> None:
    """Recurse through groups, collecting leaf commands."""
    if id(group) in seen_groups and path:
        return
    seen_groups.add(id(group))
    for name, child in group.commands.items():
        child_path = [*path, name]
        if child_path[0] == "web":
            continue
        if isinstance(child, click.Group):
            _walk_group(child, child_path, entries, seen_groups)
        else:
            entries.append(_command_entry(child, child_path))


def _collect_catalog(root_group: click.Group) -> list[dict[str, Any]]:
    """Collect sorted leaf command entries from one Click root group."""
    entries: list[dict[str, Any]] = []
    seen_groups: set[int] = set()
    _walk_group(root_group, [], entries, seen_groups)
    return sorted(entries, key=operator.itemgetter("id"))


@lru_cache(maxsize=1)
def _default_catalog() -> tuple[dict[str, Any], ...]:
    """Build and cache the installed CLI catalog as an immutable tuple."""
    from nadzoring.cli import cli

    return tuple(_collect_catalog(cli))


def _reset_catalog_cache() -> None:
    """Clear process-wide catalog caches (used by tests and benchmarks)."""
    _default_catalog.cache_clear()
    _default_index.cache_clear()
    _default_groups.cache_clear()


def build_catalog(root: click.Group | None = None) -> list[dict[str, Any]]:
    """Return every leaf command in the CLI tree.

    Args:
        root: Root Click group.  Defaults to the installed ``nadzoring`` CLI.

    Returns:
        Alphabetically sorted command entries.  Alias groups and the web
        command itself are skipped to avoid duplicate or recursive entries.
    """
    if root is None:
        return list(_default_catalog())
    return _collect_catalog(root)


@lru_cache(maxsize=1)
def _default_index() -> dict[str, dict[str, Any]]:
    """Build and cache the default command index."""
    return {entry["id"]: entry for entry in _default_catalog()}


def catalog_index(entries: list[dict[str, Any]] | None = None) -> dict[str, dict[str, Any]]:
    """Index catalog entries by command id.

    Args:
        entries: Catalog list; built automatically when omitted.

    Returns:
        Mapping from command id to its entry.
    """
    if entries is None:
        return dict(_default_index())
    return {entry["id"]: entry for entry in entries}


def _groups_from_entries(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build group summaries for a catalog entry list."""
    groups: dict[str, dict[str, Any]] = {}
    for entry in items:
        group = str(entry["group"])
        metadata = _GROUP_METADATA.get(group, {})
        row = groups.setdefault(
            group,
            {
                "name": group,
                "count": 0,
                "commands": [],
                _DESCRIPTION: metadata.get(_DESCRIPTION, f"{group} commands"),
                _ICON: metadata.get(_ICON, "command"),
            },
        )
        row["count"] += 1
        row["commands"].append(entry["id"])
    return sorted(groups.values(), key=lambda row: str(row["name"]))


@lru_cache(maxsize=1)
def _default_groups() -> tuple[dict[str, Any], ...]:
    """Build and cache default group summaries."""
    return tuple(_groups_from_entries(list(_default_catalog())))


def catalog_groups(entries: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Summarise command groups for navigation.

    Args:
        entries: Catalog list; built automatically when omitted.

    Returns:
        One row per group with its command count and description.
    """
    if entries is None:
        return [dict(group) for group in _default_groups()]
    return _groups_from_entries(entries)
