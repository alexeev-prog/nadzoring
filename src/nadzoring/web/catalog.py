"""Introspection of the Click command tree for the web dashboard.

The dashboard builds command forms dynamically from Click metadata, so new
commands appear without changing the frontend or duplicating argument lists.
"""

from __future__ import annotations

import inspect
import operator
from typing import Any

import click
import click.core

_UNSET = getattr(click.core, "UNSET", object())

_HIDDEN_UI_PARAMS: frozenset[str] = frozenset({
    "output",
    "save",
    "no_color",
    "verbose",
    "quiet",
    "watch",
    "proxy",
})

REPORT_FORMATS: tuple[str, ...] = ("html", "html_table", "json", "csv", "markdown")

_LONG_RUNNING_NAMES: frozenset[str] = frozenset({"monitor", "monitor-spoofing", "watch-ssl"})
_MONITORING_NAMES: frozenset[str] = frozenset({"latency-trend", "dns-leak-test", "is-down"})


def _type_spec(param_type: click.ParamType) -> dict[str, Any]:
    """Describe a Click parameter type for the frontend."""
    if isinstance(param_type, click.Choice):
        return {
            "kind": "choice",
            "choices": list(param_type.choices),
            "case_sensitive": param_type.case_sensitive,
        }
    if isinstance(param_type, click.IntRange):
        kind = "int"
        bounds: dict[str, Any] = {"min": param_type.min, "max": param_type.max}
    elif isinstance(param_type, click.FloatRange):
        kind = "float"
        bounds = {"min": param_type.min, "max": param_type.max}
    elif isinstance(param_type, click.types.IntParamType):
        kind = "int"
        bounds = {}
    elif isinstance(param_type, click.types.FloatParamType):
        kind = "float"
        bounds = {}
    elif isinstance(param_type, click.types.BoolParamType):
        kind = "bool"
        bounds = {}
    elif isinstance(param_type, click.Path):
        kind = "path"
        bounds = {
            "exists": param_type.exists,
            "dir_okay": param_type.dir_okay,
            "file_okay": param_type.file_okay,
        }
    else:
        kind = "str"
        bounds = {}
    return {"kind": kind, **bounds}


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
        "help": param.help or "",
        "required": bool(param.required),
        "is_flag": bool(param.is_flag),
        "multiple": bool(param.multiple),
        "count": bool(param.count),
        "nargs": param.nargs,
        "default": _normalise_default(param.default),
        "metavar": param.metavar,
        "hidden": bool(param.hidden) or param.name in _HIDDEN_UI_PARAMS,
        "secret": param.name in {"secret", "password", "token"},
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
        "secret": param.name in {"secret", "password", "token"},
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


def build_catalog(root: click.Group | None = None) -> list[dict[str, Any]]:
    """Return every leaf command in the CLI tree.

    Args:
        root: Root Click group.  Defaults to the installed ``nadzoring`` CLI.

    Returns:
        Alphabetically sorted command entries.  Alias groups and the web
        command itself are skipped to avoid duplicate or recursive entries.
    """
    if root is None:
        from nadzoring.cli import cli

        root_group = cli
    else:
        root_group = root
    entries: list[dict[str, Any]] = []
    seen_groups: set[int] = set()

    def walk(group: click.Group, path: list[str]) -> None:
        """Recurse through groups, collecting leaf commands."""
        if id(group) in seen_groups and path:
            return
        seen_groups.add(id(group))
        for name, child in group.commands.items():
            child_path = [*path, name]
            if child_path[0] == "web":
                continue
            if isinstance(child, click.Group):
                walk(child, child_path)
            else:
                entries.append(_command_entry(child, child_path))

    walk(root_group, [])
    return sorted(entries, key=operator.itemgetter("id"))


def catalog_index(entries: list[dict[str, Any]] | None = None) -> dict[str, dict[str, Any]]:
    """Index catalog entries by command id.

    Args:
        entries: Catalog list; built automatically when omitted.

    Returns:
        Mapping from command id to its entry.
    """
    return {entry["id"]: entry for entry in (entries if entries is not None else build_catalog())}


def catalog_groups(entries: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Summarise command groups for navigation.

    Args:
        entries: Catalog list; built automatically when omitted.

    Returns:
        One row per group with its command count and description.
    """
    items = entries if entries is not None else build_catalog()
    groups: dict[str, dict[str, Any]] = {}
    for entry in items:
        group = str(entry["group"])
        row = groups.setdefault(group, {"name": group, "count": 0, "commands": []})
        row["count"] += 1
        row["commands"].append(entry["id"])
    return sorted(groups.values(), key=lambda row: str(row["name"]))
