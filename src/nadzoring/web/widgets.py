"""Persistent network monitoring chart widgets.

Widgets describe a monitoring probe that should run on an interval, the chart
layout (order and group) and the history observations produced by the probe.
Observations are stored in the normal dashboard history file with
``details.widget_id`` so charts stay deterministic and can be filtered.
"""

from __future__ import annotations

import json
import math
import secrets
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any

from nadzoring.history import Observation, utc_now
from nadzoring.logger import get_logger
from nadzoring.web.catalog import catalog_index
from nadzoring.web.runner import CommandResult, validate_values
from nadzoring.web.storage import atomic_write_json

logger = get_logger(__name__)

MONITORABLE_COMMANDS: tuple[str, ...] = (
    "network-base http-ping",
    "network-base ping",
    "network-base latency-trend",
    "network-base bandwidth-test",
    "monitor http",
    "monitor tcp",
    "monitor cert",
)
DEFAULT_GROUP: str = "General"
CHART_TYPES: tuple[str, ...] = ("line", "area", "bar")
WIDGET_INTERVAL_MIN: int = 5
WIDGET_INTERVAL_MAX: int = 3600
MAX_WIDGETS: int = 50
_MAX_TITLE: int = 80
_MAX_GROUP: int = 40
_CONTROL_CHAR_LIMIT: int = 32
_DEFAULT_INTERVAL_SECONDS: int = 30
_MAX_WIDGET_ID: int = 64
_WIDGET_FILE_MODE: int = 0o600
_KIND_LIMIT: int = 32
_HTTP_OK_MIN: int = 200
_HTTP_REDIRECT_MAX: int = 400
_HTTP_CLIENT_ERROR_MAX: int = 500
_MISSING: object = object()

_STRIP_PARAMS: frozenset[str] = frozenset((
    "cycles",
    "interval",
    "no_history",
    "watch",
    "output",
    "save",
    "no_color",
    "proxy",
    "quiet",
    "verbose",
))
_FORBIDDEN_PARAMS: frozenset[str] = frozenset((
    "history_file",
    "log_file",
    "webhook_url",
    "config_file",
))
_CREATE_FIELDS: frozenset[str] = frozenset((
    "command",
    "values",
    "title",
    "interval_seconds",
    "group",
    "enabled",
    "chart_type",
))
_UPDATE_FIELDS: frozenset[str] = frozenset((
    "values",
    "title",
    "interval_seconds",
    "group",
    "enabled",
    "chart_type",
))
_TARGET_KEYS: tuple[str, ...] = (
    "url",
    "target",
    "address",
    "host",
    "hostname",
    "domain",
    "name",
    "ip",
    "ip_address",
    "endpoint",
)
_VALUE_TARGET_KEYS: tuple[str, ...] = (
    "urls",
    "addresses",
    "hosts",
    "url",
    "target",
    "host",
    "domain",
)
_LATENCY_KEYS: tuple[str, ...] = (
    "latency_ms",
    "total_ms",
    "avg_ms",
    "median_ms",
    "p95_ms",
    "ttfb_ms",
    "duration_ms",
)
_KIND_BY_COMMAND: Mapping[str, str] = MappingProxyType({
    "network-base http-ping": "http",
    "network-base ping": "ping",
    "network-base latency-trend": "latency",
    "network-base bandwidth-test": "bandwidth",
    "monitor http": "http",
    "monitor tcp": "tcp",
    "monitor cert": "cert",
})


@dataclass(frozen=True)
class MonitoringWidget:
    """One persistent network monitoring chart definition.

    Attributes:
        id: Stable widget identifier.
        title: Display title.
        command: Catalog command id that is executed periodically.
        values: Validated command argument values.
        interval_seconds: Delay between scheduled samples (5-3600 seconds).
        group: Chart group used by the dashboard layout.
        enabled: Whether the scheduler should execute the widget.
        created_at: ISO-8601 creation timestamp.
        chart_type: Chart rendering style (``line``, ``area`` or ``bar``).
    """

    id: str
    title: str
    command: str
    values: dict[str, Any]
    interval_seconds: int
    group: str
    enabled: bool
    created_at: str
    chart_type: str = "line"

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serialisable representation."""
        return {
            "id": self.id,
            "title": self.title,
            "command": self.command,
            "values": self.values,
            "interval_seconds": self.interval_seconds,
            "group": self.group,
            "enabled": self.enabled,
            "created_at": self.created_at,
            "chart_type": self.chart_type,
        }


def monitoring_path(log_file: str | Path) -> Path:
    """Return the widget store next to the dashboard event log.

    Args:
        log_file: Configured dashboard event log path.

    Returns:
        Path to ``monitoring_widgets.json``.
    """
    return Path(log_file).expanduser().parent / "monitoring_widgets.json"


def _command_value(payload: dict[str, Any], entries: dict[str, dict[str, Any]]) -> str:
    """Validate a monitorable command id."""
    command = payload.get("command")
    if not isinstance(command, str) or not command:
        raise ValueError("'command' is required")
    if command not in MONITORABLE_COMMANDS:
        raise ValueError(f"Command is not available for monitoring charts: {command}")
    if command not in entries:
        raise ValueError(f"Command is unavailable in this catalog: {command}")
    return command


def _string_value(
    payload: dict[str, Any],
    key: str,
    *,
    current: str,
    default: str,
    max_length: int,
) -> str:
    """Validate an optional trimmed text field."""
    if key not in payload:
        return current
    value = payload[key]
    if not isinstance(value, str):
        raise TypeError(f"{key} must be a string")
    text = value.strip()
    if not text:
        return default
    if len(text) > max_length:
        raise ValueError(f"{key} must be at most {max_length} characters")
    if any(ord(character) < _CONTROL_CHAR_LIMIT for character in text):
        raise ValueError(f"{key} contains control characters")
    return text


def _interval_value(payload: dict[str, Any], current: int) -> int:
    """Validate the interval between widget runs."""
    if "interval_seconds" not in payload:
        return current
    value = payload["interval_seconds"]
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("interval_seconds must be an integer")
    if not WIDGET_INTERVAL_MIN <= value <= WIDGET_INTERVAL_MAX:
        raise ValueError(
            f"interval_seconds must be between {WIDGET_INTERVAL_MIN} and {WIDGET_INTERVAL_MAX}",
        )
    return value


def _enabled_value(payload: dict[str, Any], *, current: bool) -> bool:
    """Validate the enabled flag."""
    if "enabled" not in payload:
        return current
    value = payload["enabled"]
    if not isinstance(value, bool):
        raise TypeError("enabled must be a boolean")
    return value


def _default_title(command: str, values: dict[str, Any]) -> str:
    """Build a readable default title from a command and its target."""
    target = ""
    for key in _VALUE_TARGET_KEYS:
        raw = values.get(key)
        if isinstance(raw, list | tuple) and raw:
            target = str(raw[0])
        elif isinstance(raw, str) and raw.strip():
            target = raw.strip()
        if target:
            break
    base = f"{command} · {target}" if target else command
    return base[:_MAX_TITLE]


def _title_value(
    payload: dict[str, Any],
    command: str,
    values: dict[str, Any],
    current: str,
) -> str:
    """Validate a widget title, falling back to a generated target title."""
    fallback = _default_title(command, values)
    return _string_value(payload, "title", current=current, default=fallback, max_length=_MAX_TITLE)


def _chart_type_value(payload: dict[str, Any], current: str) -> str:
    """Validate the chart rendering style."""
    if "chart_type" not in payload:
        return current
    value = payload["chart_type"]
    if not isinstance(value, str):
        raise TypeError("chart_type must be a string")
    if value not in CHART_TYPES:
        chart_types = ", ".join(CHART_TYPES)
        raise ValueError(f"chart_type must be one of: {chart_types}")
    return value


def _widget_values(
    payload: dict[str, Any],
    command: str,
    entries: dict[str, dict[str, Any]],
    *,
    current: dict[str, Any] | None,
) -> dict[str, Any]:
    """Validate and clean command values stored on a widget."""
    raw_value = payload.get("values", _MISSING)
    if raw_value is _MISSING:
        if current is not None:
            return current
        raw: dict[str, Any] = {}
    else:
        if not isinstance(raw_value, dict):
            raise TypeError("'values' must be an object")
        raw = raw_value
    for forbidden_key in _FORBIDDEN_PARAMS:
        value = raw.get(forbidden_key)
        if value not in (None, "", [], False):
            raise ValueError(f"{forbidden_key} is not allowed in monitoring widgets")
    cleaned = {
        param_key: value
        for param_key, value in raw.items()
        if param_key not in _STRIP_PARAMS and param_key not in _FORBIDDEN_PARAMS
    }
    return validate_values(entries[command], cleaned)


def _parse_fields(
    payload: dict[str, Any],
    entries: dict[str, dict[str, Any]],
    *,
    current: MonitoringWidget | None = None,
) -> dict[str, Any]:
    """Validate editable widget fields for create, update and load."""
    current_title: str | None = None
    if current is None:
        command = _command_value(payload, entries)
        current_values = None
        interval = _DEFAULT_INTERVAL_SECONDS
        group = DEFAULT_GROUP
        enabled = True
        chart_type = "line"
    else:
        command = current.command
        current_values = current.values
        current_title = current.title
        interval = current.interval_seconds
        group = current.group
        enabled = current.enabled
        chart_type = current.chart_type
    values = _widget_values(payload, command, entries, current=current_values)
    title_default = _default_title(command, values)
    return {
        "title": _title_value(
            payload,
            command,
            values,
            title_default if current_title is None else current_title,
        ),
        "command": command,
        "values": values,
        "interval_seconds": _interval_value(payload, interval),
        "group": _string_value(
            payload,
            "group",
            current=group,
            default=DEFAULT_GROUP,
            max_length=_MAX_GROUP,
        ),
        "enabled": _enabled_value(payload, current=enabled),
        "chart_type": _chart_type_value(payload, chart_type),
    }


def create_widget(payload: Any, entries: list[dict[str, Any]]) -> MonitoringWidget:
    """Validate a create payload and build a new widget.

    Args:
        payload: Mapping with ``command``, ``values`` and optional display fields.
        entries: Dashboard command catalog.

    Returns:
        Newly created widget with a generated id and timestamp.

    Raises:
        TypeError: When the payload or a field has the wrong type.
        ValueError: When a field is unknown or invalid.
    """
    if not isinstance(payload, dict):
        raise TypeError("'widget' must be an object")
    unknown = set(payload) - _CREATE_FIELDS
    if unknown:
        raise ValueError(f"Unknown widget field: {min(unknown)}")
    index = catalog_index(entries)
    fields = _parse_fields(payload, index)
    return MonitoringWidget(
        id=secrets.token_hex(6),
        created_at=utc_now(),
        **fields,
    )


def update_widget(
    widget: MonitoringWidget,
    payload: Any,
    entries: list[dict[str, Any]],
) -> MonitoringWidget:
    """Validate an update payload for an existing widget.

    Args:
        widget: Existing widget.
        payload: Mapping with one or more editable fields.
        entries: Dashboard command catalog.

    Returns:
        Updated widget copy.

    Raises:
        TypeError: When the payload or a field has the wrong type.
        ValueError: When a field is unknown or invalid.
    """
    if not isinstance(payload, dict):
        raise TypeError("'widget' must be an object")
    unknown = set(payload) - _UPDATE_FIELDS
    if unknown:
        raise ValueError(f"Unknown widget field: {min(unknown)}")
    index = catalog_index(entries)
    fields = _parse_fields(payload, index, current=widget)
    return replace(widget, **fields)


def load_widgets(
    path: str | Path,
    *,
    entries: list[dict[str, Any]] | None = None,
) -> list[MonitoringWidget]:
    """Load persisted widgets, skipping invalid entries.

    Args:
        path: Widget JSON file.
        entries: Optional catalog; built automatically when omitted.

    Returns:
        Valid widgets in stored order.
    """
    destination = Path(path).expanduser()
    try:
        raw = json.loads(destination.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        logger.warning("Cannot read monitoring widgets %s: %s", destination, exc)
        return []
    items = raw.get("widgets") if isinstance(raw, dict) else None
    if not isinstance(items, list):
        logger.warning("Invalid monitoring widgets file %s", destination)
        return []
    index = catalog_index(entries)
    widgets: list[MonitoringWidget] = []
    seen: set[str] = set()
    for item in items:
        if len(widgets) >= MAX_WIDGETS:
            break
        if not isinstance(item, dict):
            logger.warning("Skipping invalid monitoring widget entry in %s", destination)
            continue
        widget_id = item.get("id")
        created_at = item.get("created_at")
        if (
            not isinstance(widget_id, str)
            or not widget_id
            or len(widget_id) > _MAX_WIDGET_ID
            or widget_id in seen
        ):
            logger.warning("Skipping malformed monitoring widget entry in %s", destination)
            continue
        if not isinstance(created_at, str) or not created_at:
            logger.warning("Skipping malformed monitoring widget entry in %s", destination)
            continue
        try:
            fields = _parse_fields(item, index)
        except (TypeError, ValueError, KeyError) as exc:
            logger.warning("Skipping invalid monitoring widget %s: %s", widget_id, exc)
            continue
        widgets.append(MonitoringWidget(id=widget_id, created_at=created_at, **fields))
        seen.add(widget_id)
    return widgets


def save_widgets(widgets: list[MonitoringWidget], path: str | Path) -> Path:
    """Atomically persist widgets with owner-only permissions.

    Args:
        widgets: Widgets to save.
        path: Destination JSON path.

    Returns:
        Written path.
    """
    return atomic_write_json(
        Path(path).expanduser(),
        {"version": 1, "widgets": [widget.to_dict() for widget in widgets]},
        mode=_WIDGET_FILE_MODE,
    )


def reorder_widgets(widgets: list[MonitoringWidget], payload: Any) -> list[MonitoringWidget]:
    """Apply a saved chart order and group layout.

    Args:
        widgets: Current widgets.
        payload: Mapping containing a ``widgets`` list with ``id`` and optional
            ``group`` entries.

    Returns:
        Reordered widgets with updated groups.

    Raises:
        TypeError: When the layout payload is malformed.
        ValueError: When ids are unknown, duplicated or missing.
    """
    if not isinstance(payload, dict):
        raise TypeError("'layout' must be an object")
    items = payload.get("widgets")
    if not isinstance(items, list):
        raise TypeError("'widgets' must be a list")
    by_id = {widget.id: widget for widget in widgets}
    if len(items) != len(widgets):
        raise ValueError("Layout must include every monitoring widget exactly once")
    ordered: list[MonitoringWidget] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            raise TypeError("Layout entries must be objects")
        widget_id = item.get("id")
        if not isinstance(widget_id, str) or widget_id not in by_id or widget_id in seen:
            raise ValueError("Layout contains an unknown or duplicate widget id")
        widget = by_id[widget_id]
        ordered.append(
            replace(
                widget,
                group=_string_value(
                    item,
                    "group",
                    current=widget.group,
                    default=DEFAULT_GROUP,
                    max_length=_MAX_GROUP,
                ),
            )
        )
        seen.add(widget_id)
    return ordered


def reset_layout(widgets: list[MonitoringWidget]) -> list[MonitoringWidget]:
    """Reset chart grouping and restore a stable alphabetical order.

    Args:
        widgets: Current widgets.

    Returns:
        Widgets grouped in ``General`` and sorted by title.
    """
    return sorted(
        (replace(widget, group=DEFAULT_GROUP) for widget in widgets),
        key=lambda widget: (widget.title.lower(), widget.id),
    )


def execution_values(widget: MonitoringWidget, entry: dict[str, Any]) -> dict[str, Any]:
    """Build values for one scheduled sample run.

    Long-running CLI commands are forced to a single cycle and history writes
    are disabled because the web scheduler records normalized observations.
    """
    values = dict(widget.values)
    names = {str(param["name"]) for param in entry["params"]}
    if "cycles" in names:
        values["cycles"] = 1
    if "interval" in names:
        values["interval"] = float(0)
    if "no_history" in names:
        values["no_history"] = True
    for key in _FORBIDDEN_PARAMS:
        values.pop(key, None)
    return values


def _finite_number(value: Any) -> float | None:
    """Parse a finite number from a numeric or numeric-string value."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        number = float(value)
    elif isinstance(value, str):
        try:
            number = float(value.strip())
        except ValueError:
            return None
    else:
        return None
    return number if math.isfinite(number) else None


def _http_status(code: int) -> str:
    """Map an HTTP status code to an observation status."""
    if _HTTP_OK_MIN <= code < _HTTP_REDIRECT_MAX:
        return "ok"
    if _HTTP_REDIRECT_MAX <= code < _HTTP_CLIENT_ERROR_MAX:
        return "degraded"
    return "down"


def _status_for_row(row: dict[str, Any], result: CommandResult) -> str:
    """Derive a normalized observation status from a command result row."""
    if not result.ok:
        return "error"
    raw = row.get("status")
    if isinstance(raw, int | float) and not isinstance(raw, bool):
        return _http_status(int(raw))
    text = str(raw or "").strip().lower()
    if not text:
        return "ok"
    if text.isdigit():
        return _http_status(int(text))
    if text in {"ok", "up", "yes", "true", "healthy", "success"}:
        return "ok"
    if text in {"degraded", "warn", "warning"}:
        return "degraded"
    return "down"


def _target_for_row(row: dict[str, Any], widget: MonitoringWidget) -> str:
    """Derive a target label for one observation row."""
    for key in _TARGET_KEYS:
        raw = row.get(key)
        if isinstance(raw, str) and raw.strip():
            target = raw.strip()
            if key == "host" and ":" not in target and row.get("port") is not None:
                target = f"{target}:{row['port']}"
            return target
    for key in _VALUE_TARGET_KEYS:
        raw = widget.values.get(key)
        if isinstance(raw, list | tuple) and raw:
            return str(raw[0])
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    return widget.command


def _latency_for_row(row: dict[str, Any], result: CommandResult) -> float | None:
    """Extract latency from a result row, falling back to command duration."""
    for key in _LATENCY_KEYS:
        number = _finite_number(row.get(key))
        if number is not None:
            return number
    if result.ok:
        return _finite_number(result.duration_ms)
    return None


def _kind_for_row(row: dict[str, Any], widget: MonitoringWidget) -> str:
    """Return the observation kind for a result row."""
    raw = row.get("kind")
    if isinstance(raw, str) and raw.strip():
        return raw.strip()[:_KIND_LIMIT]
    return _KIND_BY_COMMAND.get(widget.command, "network")


def extract_observations(result: CommandResult, widget: MonitoringWidget) -> list[Observation]:
    """Convert one widget command result into normalized history records.

    Args:
        result: Result returned by the command runner.
        widget: Widget that produced the result.

    Returns:
        Observations tagged with ``details.widget_id``.
    """
    data = result.data
    if isinstance(data, list):
        rows = [row for row in data if isinstance(row, dict)]
    elif isinstance(data, dict):
        rows = [data]
    else:
        rows = []
    if not rows:
        rows = [{}]
    timestamp = utc_now()
    return [
        Observation(
            timestamp=timestamp,
            kind=_kind_for_row(row, widget),
            target=_target_for_row(row, widget),
            status=_status_for_row(row, result),
            latency_ms=_latency_for_row(row, result),
            details={"widget_id": widget.id, "command": widget.command},
        )
        for row in rows
    ]
