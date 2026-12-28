"""Persistent alert rules and alert evaluation for the dashboard."""

from __future__ import annotations

import json
import math
import secrets
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from nadzoring.history import utc_now
from nadzoring.web.storage import atomic_write_json

ALERT_KINDS: tuple[str, ...] = ("pipeline_failure", "monitoring_failure", "latency_threshold")
ALERT_SEVERITIES: tuple[str, ...] = ("info", "warning", "critical")
_ALERT_KINDS_TEXT: str = ", ".join(ALERT_KINDS)
LATENCY_OPERATORS: tuple[str, ...] = (">=", ">", "<=", "<")
MAX_ALERTS: int = 100
_NAME_LIMIT: int = 80
_TARGET_LIMIT: int = 128
_DESCRIPTION_LIMIT: int = 240
_MAX_COOLDOWN: int = 86_400
_DEFAULT_COOLDOWN_SECONDS: int = 300
_PRINTABLE_CHAR_MIN: int = 32
_PRIVATE_FILE_MODE: int = 0o600
_FIELDS = frozenset((
    "name",
    "kind",
    "target",
    "threshold",
    "enabled",
    "notify_telegram",
    "cooldown_seconds",
    "severity",
    "operator",
    "description",
))


def alerts_path(log_file: str | Path) -> Path:
    """Return the alert rules store path next to the event log."""
    return Path(log_file).expanduser().parent / "alerts.json"


def _timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _parse_record(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict) or not isinstance(raw.get("id"), str):
        return None
    try:
        fields = _parse_fields(raw)
    except (TypeError, ValueError):
        return None
    return {
        "id": raw["id"],
        "created_at": str(raw.get("created_at") or utc_now()),
        "updated_at": str(raw.get("updated_at") or utc_now()),
        "last_triggered_at": raw.get("last_triggered_at") if isinstance(raw.get("last_triggered_at"), str) else None,
        **fields,
    }


def migrate_legacy_alert(raw: Any) -> dict[str, Any] | None:
    """Convert a legacy metric-based alert rule to the current alert schema."""
    if not isinstance(raw, dict):
        return None
    if "kind" in raw:
        return raw
    metric = raw.get("metric")
    if metric not in {"status", "latency_ms", "ok", "duration_ms", "exit_code"}:
        return None
    threshold = raw.get("threshold")
    threshold_value: float | None = None
    if (
        metric == "latency_ms"
        and isinstance(threshold, int | float)
        and not isinstance(threshold, bool)
        and math.isfinite(float(threshold))
        and float(threshold) > 0
    ):
        kind = "latency_threshold"
        threshold_value = float(threshold)
    else:
        kind = "pipeline_failure" if raw.get("source") == "runs" else "monitoring_failure"
    operator = raw.get("operator") if raw.get("operator") in LATENCY_OPERATORS else ">="
    cooldown_minutes = raw.get("cooldown_minutes", 5)
    cooldown_seconds = 300
    if isinstance(cooldown_minutes, int) and not isinstance(cooldown_minutes, bool):
        cooldown_seconds = max(0, min(_MAX_COOLDOWN, cooldown_minutes * 60))
    severity = raw.get("severity") if raw.get("severity") in ALERT_SEVERITIES else "warning"
    enabled = raw.get("enabled") if isinstance(raw.get("enabled"), bool) else True
    target = raw.get("target")
    description = raw.get("description")
    return {
        "id": raw.get("id"),
        "name": raw.get("name"),
        "kind": kind,
        "target": target if isinstance(target, str) else "",
        "threshold": threshold_value,
        "enabled": enabled,
        "notify_telegram": True,
        "cooldown_seconds": cooldown_seconds,
        "severity": severity,
        "operator": operator,
        "description": description if isinstance(description, str) else "",
        "created_at": raw.get("created") or raw.get("created_at") or "",
        "updated_at": raw.get("updated") or raw.get("updated_at") or "",
        "last_triggered_at": raw.get("last_triggered_at") if isinstance(raw.get("last_triggered_at"), str) else None,
    }


def load_alerts(path: str | Path) -> list[dict[str, Any]]:
    """Load valid alert rules from disk, migrating legacy list-based stores."""
    destination = Path(path).expanduser()
    try:
        raw = json.loads(destination.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError):
        return []
    if isinstance(raw, list):
        items: Any = [migrate_legacy_alert(item) for item in raw]
    else:
        items = raw.get("alerts") if isinstance(raw, dict) else None
    if not isinstance(items, list):
        return []
    alerts: list[dict[str, Any]] = []
    for item in items:
        record = _parse_record(item)
        if record is not None and len(alerts) < MAX_ALERTS:
            alerts.append(record)
    return alerts


def save_alerts(alerts: list[dict[str, Any]], path: str | Path) -> Path:
    """Persist alert rules atomically with owner-only permissions."""
    return atomic_write_json(Path(path).expanduser(), {"version": 1, "alerts": alerts}, mode=_PRIVATE_FILE_MODE)


def _name_value(value: Any) -> str:
    if not isinstance(value, str):
        raise TypeError("name must be a string")
    name = value.strip()
    if not name or len(name) > _NAME_LIMIT or any(ord(char) < _PRINTABLE_CHAR_MIN for char in name):
        raise ValueError(f"name must be 1-{_NAME_LIMIT} printable characters")
    return name


def _target_value(value: Any) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise TypeError("target must be a string")
    target = value.strip()
    if len(target) > _TARGET_LIMIT or any(ord(char) < _PRINTABLE_CHAR_MIN for char in target):
        raise ValueError(f"target must be at most {_TARGET_LIMIT} printable characters")
    return target


def _description_value(value: Any) -> str:
    """Validate an optional human-readable alert description."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise TypeError("description must be a string")
    description = value.strip()
    has_control = any(
        ord(char) < _PRINTABLE_CHAR_MIN and char not in {"\n", "\t"}
        for char in description
    )
    if len(description) > _DESCRIPTION_LIMIT or has_control:
        raise ValueError(f"description must be at most {_DESCRIPTION_LIMIT} printable characters")
    return description


def _threshold_value(value: Any, kind: str) -> float | None:
    if kind != "latency_threshold":
        return None
    if value is None:
        raise ValueError("threshold is required for latency_threshold alerts")
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise TypeError("threshold must be a number")
    numeric = float(value)
    if not math.isfinite(numeric) or numeric <= 0:
        raise ValueError("threshold must be a positive finite number")
    return numeric


def _int_value(value: Any, key: str, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{key} must be an integer")
    if not minimum <= value <= maximum:
        raise ValueError(f"{key} must be between {minimum} and {maximum}")
    return value


def _source_bool(source: dict[str, Any], key: str, *, current: bool) -> bool:
    """Validate an optional boolean field from an update payload."""
    if key not in source:
        return current
    value = source[key]
    if not isinstance(value, bool):
        raise TypeError(f"{key} must be a boolean")
    return value


def _source_choice(source: dict[str, Any], key: str, allowed: tuple[str, ...], current: str) -> str:
    """Validate an optional choice field from an update payload."""
    if key not in source:
        return current
    value = source[key]
    if value not in allowed:
        allowed_text = " ".join(allowed)
        raise ValueError(f"{key} must be one of: {allowed_text}")
    return str(value)


def _parse_fields(payload: dict[str, Any], *, current: dict[str, Any] | None = None) -> dict[str, Any]:
    """Validate alert fields for create, update and load."""
    if not isinstance(payload, dict):
        raise TypeError("'alert' must be an object")
    metadata = {"created_at", "updated_at", "last_triggered_at", "id"}
    allowed = _FIELDS | metadata if current is None and "kind" in payload else _FIELDS
    unknown = (set(payload) - allowed) if current is None else (set(payload) - _FIELDS)
    if unknown:
        raise ValueError(f"Unknown alert field: {min(unknown)}")
    if current is None:
        current_values: dict[str, Any] = {
            "kind": None,
            "name": None,
            "target": "",
            "description": "",
            "threshold": None,
            "enabled": True,
            "notify_telegram": True,
            "cooldown_seconds": _DEFAULT_COOLDOWN_SECONDS,
            "severity": "warning",
            "operator": ">=",
        }
    else:
        current_values = current
    kind_raw = payload.get("kind", current_values["kind"])
    if kind_raw not in ALERT_KINDS:
        raise ValueError(f"kind must be one of: {_ALERT_KINDS_TEXT}")
    kind = str(kind_raw)
    name_raw = payload.get("name", current_values["name"])
    target_raw = payload.get("target", current_values["target"])
    description_raw = payload.get("description", current_values.get("description", ""))
    threshold_raw = payload.get("threshold", current_values["threshold"])
    enabled = _source_bool(payload, "enabled", current=current_values["enabled"])
    notify = _source_bool(payload, "notify_telegram", current=current_values["notify_telegram"])
    cooldown = current_values["cooldown_seconds"]
    if "cooldown_seconds" in payload:
        cooldown = _int_value(payload.get("cooldown_seconds"), "cooldown_seconds", minimum=0, maximum=_MAX_COOLDOWN)
    severity = _source_choice(payload, "severity", ALERT_SEVERITIES, current_values["severity"])
    operator = _source_choice(payload, "operator", LATENCY_OPERATORS, current_values["operator"])
    return {
        "name": _name_value(name_raw),
        "kind": kind,
        "target": _target_value(target_raw),
        "description": _description_value(description_raw),
        "threshold": _threshold_value(threshold_raw, kind),
        "enabled": enabled,
        "notify_telegram": notify,
        "cooldown_seconds": cooldown,
        "severity": severity,
        "operator": operator,
    }


def create_alert(payload: Any, existing: list[dict[str, Any]]) -> dict[str, Any]:
    """Validate and create a new alert rule record."""
    if not isinstance(payload, dict):
        raise TypeError("'alert' must be an object")
    if len(existing) >= MAX_ALERTS:
        raise ValueError(f"Alert limit of {MAX_ALERTS} reached")
    unknown = set(payload) - _FIELDS
    if unknown:
        raise ValueError(f"Unknown alert field: {min(unknown)}")
    fields = _parse_fields(payload)
    now = utc_now()
    return {
        "id": secrets.token_hex(6),
        "created_at": now,
        "updated_at": now,
        "last_triggered_at": None,
        **fields,
    }


def update_alert(alert: dict[str, Any], payload: Any) -> dict[str, Any]:
    """Update an existing alert rule with partial fields."""
    fields = _parse_fields(payload, current=alert)
    return {**alert, **fields, "updated_at": utc_now()}


def _cooldown_ready(alert: dict[str, Any], now: datetime) -> bool:
    last = _timestamp(alert.get("last_triggered_at"))
    if last is None:
        return True
    return (now - last).total_seconds() >= int(alert.get("cooldown_seconds") or 0)


def _target_matches(rule_target: str, *values: str) -> bool:
    if not rule_target:
        return True
    return any(value and (rule_target == value or rule_target in value) for value in values)


def _trigger(alert: dict[str, Any], message: str, now: datetime) -> dict[str, Any]:
    alert["last_triggered_at"] = now.replace(microsecond=0).isoformat()
    return {
        "id": alert["id"],
        "name": alert["name"],
        "kind": alert["kind"],
        "message": message,
        "notify_telegram": bool(alert.get("notify_telegram")),
        "severity": str(alert.get("severity") or "warning"),
    }


def evaluate_pipeline_alerts(
    alerts: list[dict[str, Any]],
    *,
    pipeline_id: str,
    pipeline_name: str,
    ok: bool,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Evaluate pipeline completion alerts and update cooldown timestamps."""
    if ok:
        return []
    current = now or datetime.now(UTC)
    triggered: list[dict[str, Any]] = []
    for alert in alerts:
        if not alert.get("enabled") or alert.get("kind") != "pipeline_failure":
            continue
        if not _target_matches(str(alert.get("target") or ""), pipeline_id, pipeline_name):
            continue
        if _cooldown_ready(alert, current):
            pipeline_label = pipeline_name or pipeline_id
            triggered.append(_trigger(alert, f"Pipeline {pipeline_label} failed", current))
    return triggered


def evaluate_monitoring_alerts(
    alerts: list[dict[str, Any]],
    *,
    widget_id: str,
    title: str,
    status: str,
    ok: bool,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Evaluate monitoring widget health alerts."""
    if ok and status not in {"error", "down", "degraded"}:
        return []
    current = now or datetime.now(UTC)
    triggered: list[dict[str, Any]] = []
    for alert in alerts:
        if not alert.get("enabled") or alert.get("kind") != "monitoring_failure":
            continue
        if not _target_matches(str(alert.get("target") or ""), widget_id, title):
            continue
        if _cooldown_ready(alert, current):
            title_label = title or widget_id
            triggered.append(_trigger(alert, f"Monitoring {title_label} status: {status}", current))
    return triggered


def _latency_candidates(
    alert: dict[str, Any],
    latest: dict[tuple[str, str], dict[str, Any]],
) -> list[dict[str, Any]]:
    """Select latest observations matching an alert target."""
    target = str(alert.get("target") or "")
    if not target:
        return list(latest.values())
    return [
        record
        for (kind, record_target), record in latest.items()
        if _target_matches(target, kind, record_target)
    ]


def _latency_trigger(
    alert: dict[str, Any],
    record: dict[str, Any],
    now: datetime,
) -> dict[str, Any] | None:
    """Evaluate one latency observation against an alert rule."""
    latency = record.get("latency_ms")
    threshold = alert.get("threshold")
    if isinstance(latency, bool) or not isinstance(latency, int | float):
        return None
    if isinstance(threshold, bool) or not isinstance(threshold, int | float):
        return None
    operator = str(alert.get("operator") or ">=")
    matched = {
        ">=": latency >= threshold,
        ">": latency > threshold,
        "<=": latency <= threshold,
        "<": latency < threshold,
    }.get(operator, latency >= threshold)
    if not matched or not _cooldown_ready(alert, now):
        return None
    return _trigger(
        alert,
        f"Latency {kind_label(record)} is {latency:.2f} ms ({operator} threshold {threshold:.2f} ms)",
        now,
    )


def evaluate_history_alerts(
    alerts: list[dict[str, Any]],
    records: list[dict[str, Any]],
    *,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Evaluate latency threshold alerts against the latest observations."""
    current = now or datetime.now(UTC)
    latest: dict[tuple[str, str], dict[str, Any]] = {}
    for record in records:
        if not isinstance(record, dict):
            continue
        kind = str(record.get("kind") or "")
        if not kind:
            continue
        latest[kind, str(record.get("target") or "")] = record
    triggered: list[dict[str, Any]] = []
    for alert in alerts:
        if not alert.get("enabled") or alert.get("kind") != "latency_threshold":
            continue
        for record in _latency_candidates(alert, latest):
            item = _latency_trigger(alert, record, current)
            if item is not None:
                triggered.append(item)
                break
    return triggered


def kind_label(record: dict[str, Any]) -> str:
    """Return a compact label for an observation record."""
    kind = str(record.get("kind") or "observation")
    target = str(record.get("target") or "")
    return f"{kind} {target}".strip()
