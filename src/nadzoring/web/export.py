"""Convert structured dashboard results to exportable formats.

Supported outputs include Prometheus text exposition, a Grafana dashboard
model, JSON, CSV, Markdown and YAML.  Conversion is deterministic and works
offline without external services.
"""

from __future__ import annotations

import csv
import io
import json
import math
import re
from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import Any

from nadzoring._native import dispatch
from nadzoring.utils.yaml_compat import safe_dump as yaml_safe_dump

EXPORT_FORMATS: tuple[str, ...] = ("json", "csv", "markdown", "yaml", "prometheus", "grafana")

_CONTENT_TYPES: Mapping[str, str] = MappingProxyType({
    "json": "application/json; charset=utf-8",
    "csv": "text/csv; charset=utf-8",
    "markdown": "text/markdown; charset=utf-8",
    "yaml": "text/yaml; charset=utf-8",
    "prometheus": "text/plain; version=0.0.4; charset=utf-8",
    "grafana": "application/json; charset=utf-8",
})
_EXTENSIONS: Mapping[str, str] = MappingProxyType({
    "json": "json",
    "csv": "csv",
    "markdown": "md",
    "yaml": "yaml",
    "prometheus": "prom",
    "grafana": "grafana.json",
})
_LABEL_KEYS: tuple[str, ...] = (
    "kind",
    "target",
    "domain",
    "host",
    "hostname",
    "name",
    "status",
    "type",
    "record_type",
    "port",
    "url",
    "interface",
    "provider",
    "protocol",
)
_INFO_LIMIT: int = 8
_METRIC_LIMIT: int = 80
_MAX_FLATTEN_DEPTH: int = 5
_LABEL_LIMIT: int = 200
_MAX_TABLE_COLUMNS: int = 20
_ROW_PREVIEW_LIMIT: int = 1000
_UID_LIMIT: int = 32

type _LabelPair = tuple[str, str]
type _SampleKey = tuple[str, tuple[_LabelPair, ...]]
type _GroupedSample = tuple[dict[str, str], int | float]
type _Renderer = Callable[[Mapping[str, Any]], str]


def _sanitize_name_python(value: str, default: str = "value") -> str:
    """Convert arbitrary text into a safe Prometheus identifier (Python fallback)."""
    normalized = re.sub(r"[^a-zA-Z0-9_]+", "_", value.strip().lower()).strip("_")
    if not normalized:
        normalized = default
    if normalized[0].isdigit():
        normalized = f"_{normalized}"
    return normalized[:_METRIC_LIMIT]


def _sanitize_name(value: str, default: str = "value") -> str:
    """Convert arbitrary text into a safe Prometheus identifier."""
    return dispatch("sanitize_name", _sanitize_name_python, value, default)


def _is_number(value: Any) -> bool:
    """Return whether a value is a finite non-boolean number."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return False
    return math.isfinite(float(value))


def _escape_label_python(text: str) -> str:
    """Escape label text with the pure-Python fallback."""
    limited = text[:_LABEL_LIMIT].replace("\r", "")
    return limited.replace("\x5c", r"\\").replace("\n", r"\n").replace('"', r'\"')


def escape_label(value: Any) -> str:
    """Serialise and escape a Prometheus label value.

    Args:
        value: Arbitrary label value.

    Returns:
        Escaped label text bounded to 200 characters.
    """
    return dispatch("escape_label", _escape_label_python, str(value))


def format_number(value: int | float) -> str:
    """Format a finite number for Prometheus exposition text.

    Args:
        value: Integer or float metric value.

    Returns:
        Compact decimal representation.
    """
    if isinstance(value, int):
        return str(value)
    if float(value).is_integer():
        return str(int(value))
    return f"{float(value):.12g}"


def _label_value(value: Any) -> str:
    """Backward-compatible private alias for :func:`escape_label`."""
    return escape_label(value)


def _format_number(value: int | float) -> str:
    """Backward-compatible private alias for :func:`format_number`."""
    return format_number(value)


def _collect_labels(row: Mapping[str, Any]) -> dict[str, str]:
    """Extract bounded identifier labels from a result row."""
    labels: dict[str, str] = {}
    for key in _LABEL_KEYS:
        value = row.get(key)
        if isinstance(value, str | int | float | bool):
            text = str(value).strip()
            if text:
                labels[key] = text[:_LABEL_LIMIT]
    return labels


def _info_labels(row: Mapping[str, Any]) -> dict[str, str]:
    """Build bounded labels from scalar fields for info-style metrics."""
    labels: dict[str, str] = {}
    for key, value in row.items():
        if len(labels) >= _INFO_LIMIT:
            break
        if value is None or isinstance(value, dict | list | tuple):
            continue
        text = str(value).strip()
        if not text:
            continue
        labels[_sanitize_name(str(key), "field")] = text[:_LABEL_LIMIT]
    return labels


def _flatten_row(
    row: Mapping[str, Any],
    prefix: str = "",
    depth: int = 0,
) -> dict[str, int | float | bool]:
    """Flatten nested numeric mappings into metric-friendly keys."""
    flattened: dict[str, int | float | bool] = {}
    if depth >= _MAX_FLATTEN_DEPTH:
        return flattened
    for key, value in row.items():
        name = f"{prefix}_{key}" if prefix else str(key)
        if isinstance(value, Mapping):
            flattened.update(_flatten_row(value, name, depth + 1))
        elif _is_number(value) or isinstance(value, bool):
            flattened[name] = value
    return flattened


def _cell_text(value: Any) -> str:
    """Render a value for CSV/Markdown tables."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return value
    if isinstance(value, int | float):
        return str(value)
    return json.dumps(value, ensure_ascii=False, default=str)


def _collect_table_headers(items: list[Any]) -> list[str]:
    """Collect ordered table headers from mapping rows."""
    headers: list[str] = []
    seen: set[Any] = set()
    for item in items:
        keys = item if isinstance(item, Mapping) else ()
        for key in keys:
            if key in seen:
                continue
            seen.add(key)
            headers.append(key)
            if len(headers) >= _MAX_TABLE_COLUMNS:
                return headers
    return headers


def _rows_from_data(data: Any) -> tuple[list[str], list[list[str]]]:
    """Normalise arbitrary result data into table headers and rows."""
    if isinstance(data, list):
        if not data:
            return [], []
        if isinstance(data[0], Mapping):
            headers = _collect_table_headers(data)
            rows = [
                [_cell_text(item.get(key)) if isinstance(item, Mapping) else "" for key in headers]
                for item in data
            ]
            return headers, rows
        return ["value"], [[_cell_text(item)] for item in data]
    if isinstance(data, Mapping):
        return ["key", "value"], [[_cell_text(key), _cell_text(value)] for key, value in data.items()]
    if data is None:
        return [], []
    return ["value"], [[_cell_text(data)]]


def _markdown_escape(value: str) -> str:
    """Escape markdown table cells."""
    return value.replace("\x5c", r"\\").replace("|", r"\|").replace("\n", " ")


def _markdown_row(cells: list[str]) -> str:
    """Render one Markdown table row."""
    escaped = " | ".join(_markdown_escape(item) for item in cells)
    return f"| {escaped} |"


def _export_markdown(result: Mapping[str, Any]) -> str:
    """Render result data as a Markdown table."""
    headers, rows = _rows_from_data(result.get("data"))
    if not headers:
        return "_No data._\n"
    separator = "| {} |".format(" | ".join("---" for _ in headers))
    lines = [
        _markdown_row(headers),
        separator,
    ]
    lines.extend(_markdown_row(row) for row in rows[:_ROW_PREVIEW_LIMIT])
    if len(rows) > _ROW_PREVIEW_LIMIT:
        lines.append(f"\n_Showing {_ROW_PREVIEW_LIMIT} of {len(rows)} rows._")
    joined = "\n".join(lines)
    return f"{joined}\n"


def _export_csv(result: Mapping[str, Any]) -> str:
    """Render result data as CSV text."""
    headers, rows = _rows_from_data(result.get("data"))
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    if headers:
        writer.writerow(headers)
        writer.writerows(rows)
    return buffer.getvalue()


class _PrometheusBuilder:
    """Accumulate metric samples and render Prometheus exposition text."""

    def __init__(self, command: str) -> None:
        self.command = command
        self.base = f"nadzoring_{_sanitize_name(command)}"
        self.samples: dict[_SampleKey, int | float] = {}
        self._sanitized: dict[str, str] = {}

    def add(self, name: str, labels: Mapping[str, str], *, value: int | float | bool) -> None:
        """Add one gauge sample with command and identifier labels."""
        all_labels = {"command": self.command, **{key: str(item) for key, item in labels.items()}}
        numeric = float(value)
        if not math.isfinite(numeric):
            return
        stored: int | float = int(numeric) if isinstance(value, bool | int) else numeric
        self.samples[name, tuple(sorted(all_labels.items()))] = stored

    def render(self, result: Mapping[str, Any]) -> str:
        """Render all collected metrics with HELP and TYPE headers."""
        self._add_meta(result)
        self._add_data(result.get("data"))
        grouped: dict[str, list[_GroupedSample]] = {}
        for (name, label_items), value in self.samples.items():
            grouped.setdefault(name, []).append((dict(label_items), value))
        lines: list[str] = []
        for name in sorted(grouped):
            lines.extend((f"# HELP {name} Nadzoring result metric {name}.", f"# TYPE {name} gauge"))
            for label_map, value in grouped[name]:
                rendered = ",".join(f'{key}="{_label_value(item)}"' for key, item in label_map.items())
                lines.append(f"{name}{{{rendered}}} {_format_number(value)}")
        joined = "\n".join(lines)
        return f"{joined}\n"

    def _add_row(self, row: Mapping[str, Any], index: int) -> None:
        """Convert one result row into probes, numeric metrics or info metric."""
        observation = isinstance(row.get("kind"), str) and isinstance(row.get("target"), str) and (
            "latency_ms" in row or "status" in row
        )
        labels = _collect_labels(row)
        if observation:
            status = str(row.get("status") or "")
            if _is_number(row.get("latency_ms")):
                self.add("nadzoring_probe_latency_milliseconds", labels, value=row["latency_ms"])
            if status:
                self.add(
                    "nadzoring_probe_success",
                    labels,
                    value=1.0 if status.lower() in {"ok", "up"} else float(0),
                )
            rest = {key: value for key, value in row.items() if key not in {"latency_ms", "status", "timestamp"}}
            flattened = _flatten_row(rest)
        else:
            flattened = _flatten_row(row)
        if not flattened and not observation:
            info = _info_labels(row) or {"row": str(index)}
            self.add(f"{self.base}_info", info, value=1.0)
            return
        for key, value in flattened.items():
            key_text = str(key)
            suffix = self._sanitized.get(key_text)
            if suffix is None:
                suffix = _sanitize_name(key_text)
                self._sanitized[key_text] = suffix
            metric_name = f"{self.base}_{suffix}"
            metric_labels = labels or {"row": str(index)}
            self.add(metric_name, metric_labels, value=value)

    def _add_data(self, data: Any) -> None:
        """Add samples for list, mapping or scalar result data."""
        if isinstance(data, list):
            for index, item in enumerate(data):
                self._add_row(item if isinstance(item, Mapping) else {"value": item}, index)
        elif isinstance(data, Mapping):
            self._add_row(data, 0)
        elif data is not None:
            self._add_row({"value": data}, 0)

    def _add_meta(self, result: Mapping[str, Any]) -> None:
        """Add command-level success, duration, exit code and timeout gauges."""
        self.add("nadzoring_command_success", {}, value=1.0 if bool(result.get("ok")) else float(0))
        if _is_number(result.get("duration_ms")):
            self.add("nadzoring_command_duration_milliseconds", {}, value=result["duration_ms"])
        exit_code = result.get("exit_code")
        if isinstance(exit_code, int) and not isinstance(exit_code, bool):
            self.add("nadzoring_command_exit_code", {}, value=exit_code)
        if "timed_out" in result:
            self.add("nadzoring_command_timed_out", {}, value=1.0 if bool(result.get("timed_out")) else float(0))


def render_prometheus(result: Mapping[str, Any]) -> str:
    """Render a dashboard result in Prometheus text exposition format.

    Args:
        result: Dashboard command result with ``command``, ``ok``, ``data`` and
            optional timing fields.

    Returns:
        Prometheus exposition text ending with a newline.
    """
    command = str(result.get("command") or "result")
    return _PrometheusBuilder(command).render(result)


def render_grafana(result: Mapping[str, Any]) -> str:
    """Render a Grafana-importable dashboard JSON for this result.

    Args:
        result: Dashboard command result.

    Returns:
        Pretty-printed Grafana dashboard model JSON.
    """
    command = str(result.get("command") or "result")
    escaped = _label_value(command)
    markdown = _export_markdown(result)
    uid_command = _sanitize_name(command)[:_UID_LIMIT]
    uid = f"nadzoring-{uid_command}"
    selector = f'command="{escaped}"'
    dashboard: dict[str, Any] = {
        "annotations": {"list": []},
        "editable": True,
        "fiscalYearStartMonth": 0,
        "graphTooltip": 0,
        "id": None,
        "links": [],
        "panels": [
            {
                "datasource": {"type": "prometheus", "uid": "${DS_PROMETHEUS}"},
                "fieldConfig": {"defaults": {"unit": "none"}, "overrides": []},
                "gridPos": {"h": 4, "w": 8, "x": 0, "y": 0},
                "id": 1,
                "options": {"colorMode": "value", "graphMode": "none", "reduceOptions": {"calcs": ["lastNotNull"]}},
                "targets": [{"expr": f"nadzoring_command_success{{{selector}}}", "instant": True, "refId": "A"}],
                "title": "Command success",
                "type": "stat",
            },
            {
                "datasource": {"type": "prometheus", "uid": "${DS_PROMETHEUS}"},
                "fieldConfig": {"defaults": {"unit": "ms"}, "overrides": []},
                "gridPos": {"h": 4, "w": 8, "x": 8, "y": 0},
                "id": 2,
                "options": {"colorMode": "value", "graphMode": "none", "reduceOptions": {"calcs": ["lastNotNull"]}},
                "targets": [{
                    "expr": f"nadzoring_command_duration_milliseconds{{{selector}}}",
                    "instant": True,
                    "refId": "A",
                }],
                "title": "Command duration",
                "type": "stat",
            },
            {
                "datasource": {"type": "prometheus", "uid": "${DS_PROMETHEUS}"},
                "fieldConfig": {"defaults": {}, "overrides": []},
                "gridPos": {"h": 4, "w": 8, "x": 16, "y": 0},
                "id": 3,
                "options": {"colorMode": "value", "graphMode": "none", "reduceOptions": {"calcs": ["lastNotNull"]}},
                "targets": [{
                    "expr": f"nadzoring_command_exit_code{{{selector}}}",
                    "instant": True,
                    "refId": "A",
                }],
                "title": "Exit code",
                "type": "stat",
            },
            {
                "datasource": {"type": "prometheus", "uid": "${DS_PROMETHEUS}"},
                "fieldConfig": {"defaults": {}, "overrides": []},
                "gridPos": {"h": 10, "w": 24, "x": 0, "y": 4},
                "id": 4,
                "options": {"legend": {"displayMode": "list", "placement": "bottom"}, "tooltip": {"mode": "multi"}},
                "targets": [{
                    "expr": f'{{__name__=~"nadzoring_.*",{selector}}}',
                    "legendFormat": "{{__name__}}",
                    "refId": "A",
                }],
                "title": "Nadzoring metrics",
                "type": "timeseries",
            },
            {
                "datasource": {"type": "grafana", "uid": "-- Grafana --"},
                "gridPos": {"h": 12, "w": 24, "x": 0, "y": 14},
                "id": 5,
                "options": {"code": {"language": "markdown"}, "content": markdown, "mode": "markdown"},
                "title": "Result preview",
                "type": "text",
            },
        ],
        "refresh": "30s",
        "schemaVersion": 39,
        "tags": ["nadzoring", command],
        "templating": {
            "list": [{
                "current": {},
                "hide": 0,
                "includeAll": False,
                "label": "Prometheus",
                "multi": False,
                "name": "DS_PROMETHEUS",
                "options": [],
                "query": "prometheus",
                "refresh": 1,
                "regex": "",
                "skipUrlSync": False,
                "type": "datasource",
            }],
        },
        "time": {"from": "now-6h", "to": "now"},
        "timepicker": {},
        "timezone": "browser",
        "title": f"Nadzoring — {command}",
        "uid": uid,
        "version": 1,
        "weekStart": "",
    }
    rendered = json.dumps(dashboard, indent=2, ensure_ascii=False)
    return f"{rendered}\n"


def _render_json(result: Mapping[str, Any]) -> str:
    """Render a result mapping as formatted JSON."""
    rendered = json.dumps(dict(result), indent=2, ensure_ascii=False, default=str)
    return f"{rendered}\n"


def _render_yaml(result: Mapping[str, Any]) -> str:
    """Render the result data as YAML."""
    return yaml_safe_dump(result.get("data"))


_EXPORTERS: Mapping[str, _Renderer] = MappingProxyType({
    "csv": _export_csv,
    "markdown": _export_markdown,
    "prometheus": render_prometheus,
    "grafana": render_grafana,
})


def export_result(fmt: str, result: Mapping[str, Any]) -> dict[str, str]:
    """Convert one dashboard result into the requested export format.

    Args:
        fmt: One of :data:`EXPORT_FORMATS`.
        result: Dashboard result mapping containing at least ``command``.

    Returns:
        Dictionary with ``format``, ``filename``, ``content_type`` and
        ``content``.

    Raises:
        TypeError: When ``result`` is not a mapping.
        ValueError: When ``fmt`` is unsupported or ``command`` is missing.
    """
    if not isinstance(result, Mapping):
        raise TypeError("'result' must be an object")
    if fmt not in EXPORT_FORMATS:
        raise ValueError(f"Unsupported export format: {fmt}")
    command = result.get("command")
    if not isinstance(command, str) or not command.strip():
        raise ValueError("'result.command' is required")
    if fmt == "json":
        content = _render_json(result)
    elif fmt == "yaml":
        content = _render_yaml(result)
    else:
        content = _EXPORTERS[fmt](result)
    safe = _sanitize_name(command, "result").replace("_", "-")
    return {
        "format": fmt,
        "filename": f"nadzoring-{safe}.{_EXTENSIONS[fmt]}",
        "content_type": _CONTENT_TYPES[fmt],
        "content": content,
    }
