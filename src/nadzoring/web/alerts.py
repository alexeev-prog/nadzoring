"""Alert rules, evaluation and persistence for dashboard monitoring."""

from __future__ import annotations

import json
import math
import re
import secrets
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from nadzoring.history import utc_now
from nadzoring.logger import get_logger
from nadzoring.web.storage import atomic_write_json

logger = get_logger(__name__)

MAX_ALERTS: int = 100
NAME_LIMIT: int = 80
TARGET_LIMIT: int = 200
SOURCE_CHOICES: tuple[str, ...] = ("history", "runs")
METRIC_CHOICES: tuple[str, ...] = ("status", "latency_ms", "ok", "duration_ms", "exit_code")
OPERATOR_CHOICES: tuple[str, ...] = (">", ">=", "<", "<=", "==", "!=", "contains", "not_contains")
SEVERITY_CHOICES: tuple[str, ...] = ("info", "warning", "critical")
_SOURCE_METRICS: dict[str, tuple[str, ...]] = {
    "history": ("status", "latency_ms"),
    "runs": ("ok", "duration_ms", "exit_code"),
}
_NUMERIC_METRICS: frozenset[str] = frozenset({"latency_ms", "duration_ms", "exit_code"})
_RULE_ID_RE = re.compile(r"^[0-9a-f]{12}$")
_RULE_FIELDS: frozenset[str] = frozenset({
    "name",
    "enabled",
    "source",
    "metric",
    "target",
    "operator",
    "threshold",
    "severity",
    "cooldown_minutes",
})


@dataclass(frozen=True)
class AlertRule:
    """One user-defined alert rule and its last-trigger metadata."""

    id: str
    name: str
    enabled: bool
    source: str
    metric: str
    target: str
    operator: str
    threshold: Any
    severity: str
    cooldown_minutes: int
    created: str
    updated: str
    last_triggered_at: str | None = None
    last_value: Any = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable rule record."""
        return {
            "id": self.id,
            "name": self.name,
            "enabled": self.enabled,
            "source": self.source,
            "metric": self.metric,
            "target": self.target,
            "operator": self.operator,
            "threshold": self.threshold,
            "severity": self.severity,
            "cooldown_minutes": self.cooldown_minutes,
            "created": self.created,
            "updated": self.updated,
            "last_triggered_at": self.last_triggered_at,
            "last_value": self.last_value,
        }


def alerts_path(log_file: str | Path) -> Path:
    """Return the alert-rules store path next to the dashboard event log."""
    return Path(log_file).expanduser().parent / "alerts.json"


def _text_field(payload: dict[str, Any], key: str, current: str, *, required: bool, limit: int) -> str:
    """Read and validate an optional/required trimmed text field."""
    if key in payload:
        value = payload[key]
        if not isinstance(value, str):
            raise TypeError(f"{key} must be a string")
    else:
        value = current
    cleaned = value.strip()
    if required and not cleaned:
        raise ValueError(f"{key} is required")
    if len(cleaned) > limit:
        raise ValueError(f"{key} must be at most {limit} characters")
    if any(ord(character) < 32 or ord(character) == 127 for character in cleaned):
        raise ValueError(f"{key} contains control characters")
    return cleaned


def _choice_from_payload(payload: dict[str, Any], key: str, current: str, choices: tuple[str, ...]) -> str:
    """Validate an optional string choice field."""
    if key not in payload:
        return current
    value = payload[key]
    if not isinstance(value, str) or value not in choices:
        raise ValueError(f"{key} must be one of: {', '.join(choices)}")
    return value


def _bool_from_payload(payload: dict[str, Any], key: str, current: bool) -> bool:
    """Validate an optional boolean field."""
    if key not in payload:
        return current
    value = payload[key]
    if not isinstance(value, bool):
        raise TypeError(f"{key} must be a boolean")
    return value


def _threshold_for_metric(metric: str, payload: dict[str, Any], current: Any) -> Any:
    """Validate a threshold value for the selected metric."""
    present = "threshold" in payload
    value = payload["threshold"] if present else current
    if value is None and not present and current is None:
        raise ValueError("threshold is required")
    if metric in _NUMERIC_METRICS:
        if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(float(value)):
            raise ValueError(f"threshold for {metric} must be a finite number")
        return float(value)
    if metric == "ok":
        if not isinstance(value, bool):
            raise TypeError("threshold for ok must be a boolean")
        return value
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > 100:
        raise ValueError("threshold for status must be a string from 1 to 100 characters")
    cleaned = value.strip()
    if any(ord(character) < 32 or ord(character) == 127 for character in cleaned):
        raise ValueError("threshold contains control characters")
    return cleaned


def _build_rule(payload: Any, *, current: AlertRule | None = None) -> dict[str, Any]:
    """Validate rule fields from a create/update payload."""
    if not isinstance(payload, dict):
        raise TypeError("'rule' must be an object")
    unknown = set(payload) - _RULE_FIELDS
    if unknown:
        raise ValueError(f"Unknown alert field: {sorted(unknown)[0]}")
    name = _text_field(payload, "name", current.name if current else "", required=True, limit=NAME_LIMIT)
    enabled = _bool_from_payload(payload, "enabled", current.enabled if current else True)
    source = _choice_from_payload(payload, "source", current.source if current else "history", SOURCE_CHOICES)
    default_metric = current.metric if current else _SOURCE_METRICS[source][0]
    metric = _choice_from_payload(payload, "metric", default_metric, METRIC_CHOICES)
    allowed_metrics = _SOURCE_METRICS[source]
    if metric not in allowed_metrics:
        raise ValueError(f"metric for {source} must be one of: {', '.join(allowed_metrics)}")
    target = _text_field(payload, "target", current.target if current else "", required=False, limit=TARGET_LIMIT)
    operator = _choice_from_payload(payload, "operator", current.operator if current else "==", OPERATOR_CHOICES)
    threshold = _threshold_for_metric(metric, payload, current.threshold if current else None)
    if metric in _NUMERIC_METRICS and operator not in {">", ">=", "<", "<=", "==", "!="}:
        raise ValueError(f"operator for {metric} must be one of: >, >=, <, <=, ==, !=")
    if metric == "status" and operator not in {"==", "!=", "contains", "not_contains"}:
        raise ValueError("operator for status must be one of: ==, !=, contains, not_contains")
    if metric == "ok" and operator not in {"==", "!="}:
        raise ValueError("operator for ok must be one of: ==, !=")
    severity = _choice_from_payload(payload, "severity", current.severity if current else "warning", SEVERITY_CHOICES)
    cooldown_current = current.cooldown_minutes if current else 15
    cooldown_value = payload.get("cooldown_minutes", cooldown_current)
    if (
        isinstance(cooldown_value, bool)
        or not isinstance(cooldown_value, int)
        or not 0 <= cooldown_value <= 1440
    ):
        raise ValueError("cooldown_minutes must be an integer from 0 to 1440")
    return {
        "name": name,
        "enabled": enabled,
        "source": source,
        "metric": metric,
        "target": target,
        "operator": operator,
        "threshold": threshold,
        "severity": severity,
        "cooldown_minutes": cooldown_value,
    }


def create_rule(payload: Any, *, now: str | None = None) -> AlertRule:
    """Validate and construct a new alert rule."""
    fields = _build_rule(payload)
    timestamp = now or utc_now()
    return AlertRule(id=secrets.token_hex(6), created=timestamp, updated=timestamp, **fields)


def update_rule(rule: AlertRule, payload: Any, *, now: str | None = None) -> AlertRule:
    """Validate a partial update for an existing alert rule."""
    fields = _build_rule(payload, current=rule)
    return replace(rule, updated=now or utc_now(), **fields)


def _record_to_rule(raw: Any) -> AlertRule | None:
    """Validate one stored alert record."""
    if not isinstance(raw, dict):
        return None
    rule_id = raw.get("id")
    created = raw.get("created")
    updated = raw.get("updated")
    if not isinstance(rule_id, str) or not _RULE_ID_RE.fullmatch(rule_id):
        return None
    if not isinstance(created, str) or not created or not isinstance(updated, str) or not updated:
        return None
    payload = {key: raw[key] for key in _RULE_FIELDS if key in raw}
    try:
        fields = _build_rule(payload)
    except (TypeError, ValueError):
        return None
    last_triggered_at = raw.get("last_triggered_at")
    if last_triggered_at is not None and not isinstance(last_triggered_at, str):
        return None
    return AlertRule(
        id=rule_id,
        created=created,
        updated=updated,
        last_triggered_at=last_triggered_at,
        last_value=raw.get("last_value"),
        **fields,
    )


def load_rules(path: str | Path) -> list[AlertRule]:
    """Load valid alert rules, ignoring corrupt records and files."""
    destination = Path(path).expanduser()
    try:
        raw = json.loads(destination.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        logger.warning("Cannot read alert rules %s: %s", destination, exc)
        return []
    if not isinstance(raw, list):
        return []
    return [rule for item in raw if (rule := _record_to_rule(item)) is not None]


def save_rules(rules: list[AlertRule], path: str | Path) -> Path:
    """Atomically persist alert rules with owner-only permissions."""
    return atomic_write_json(
        Path(path).expanduser(),
        [rule.to_dict() for rule in rules],
        mode=0o600,
    )


def _latest_value(rule: AlertRule, history_records: list[dict[str, Any]], runs: list[dict[str, Any]]) -> tuple[bool, Any]:
    """Extract the latest value matching a rule's source, target and metric."""
    if rule.source == "history":
        for record in reversed(history_records):
            if not isinstance(record, dict):
                continue
            if rule.target and record.get("target") != rule.target:
                continue
            if rule.metric == "status":
                raw = record.get("status")
                if isinstance(raw, str) and raw:
                    return True, raw
                continue
            raw = record.get("latency_ms")
            if isinstance(raw, int | float) and not isinstance(raw, bool) and math.isfinite(float(raw)):
                return True, float(raw)
        return False, None
    for record in runs:
        if not isinstance(record, dict):
            continue
        if rule.target and record.get("command") != rule.target:
            continue
        if rule.metric == "ok":
            raw = record.get("ok")
            if isinstance(raw, bool):
                return True, raw
            continue
        if rule.metric == "duration_ms":
            raw = record.get("duration_ms")
            if isinstance(raw, int | float) and not isinstance(raw, bool) and math.isfinite(float(raw)):
                return True, float(raw)
            continue
        raw = record.get("exit_code")
        if isinstance(raw, int | float) and not isinstance(raw, bool) and math.isfinite(float(raw)):
            return True, float(raw)
    return False, None


def _matches(value: Any, rule: AlertRule) -> bool:
    """Apply a rule's operator and threshold to a value."""
    if rule.metric in _NUMERIC_METRICS:
        left = float(value)
        right = float(rule.threshold)
        if rule.operator == ">":
            return left > right
        if rule.operator == ">=":
            return left >= right
        if rule.operator == "<":
            return left < right
        if rule.operator == "<=":
            return left <= right
        if rule.operator == "==":
            return left == right
        return left != right
    if rule.metric == "ok":
        same = bool(value) == bool(rule.threshold)
        return same if rule.operator == "==" else not same
    left_text = str(value).casefold()
    right_text = str(rule.threshold).casefold()
    if rule.operator == "==":
        return left_text == right_text
    if rule.operator == "!=":
        return left_text != right_text
    if rule.operator == "contains":
        return right_text in left_text
    return right_text not in left_text


def _cooldown_active(rule: AlertRule, current: datetime) -> bool:
    """Return whether a rule was triggered within its cooldown window."""
    if rule.cooldown_minutes <= 0 or not rule.last_triggered_at:
        return False
    try:
        previous = datetime.fromisoformat(rule.last_triggered_at)
    except ValueError:
        return False
    if previous.tzinfo is None:
        previous = previous.replace(tzinfo=UTC)
    return current < previous + timedelta(minutes=rule.cooldown_minutes)


def evaluate_alerts(
    rules: list[AlertRule],
    history_records: list[dict[str, Any]],
    runs: list[dict[str, Any]],
    *,
    now: datetime | None = None,
) -> tuple[list[AlertRule], list[dict[str, Any]]]:
    """Evaluate rules against latest observations/runs, honoring cooldowns."""
    current = now or datetime.now(UTC)
    if current.tzinfo is None:
        current = current.replace(tzinfo=UTC)
    triggered_at = current.astimezone(UTC).replace(microsecond=0).isoformat()
    updated_rules: list[AlertRule] = []
    events: list[dict[str, Any]] = []
    for rule in rules:
        if not rule.enabled or _cooldown_active(rule, current):
            updated_rules.append(rule)
            continue
        found, value = _latest_value(rule, history_records, runs)
        if not found or not _matches(value, rule):
            updated_rules.append(rule)
            continue
        event = {
            "rule_id": rule.id,
            "name": rule.name,
            "severity": rule.severity,
            "source": rule.source,
            "metric": rule.metric,
            "operator": rule.operator,
            "threshold": rule.threshold,
            "value": value,
            "target": rule.target,
            "message": f"{rule.name}: {rule.metric} {rule.operator} {rule.threshold} (observed {value})",
            "triggered_at": triggered_at,
        }
        events.append(event)
        updated_rules.append(replace(rule, last_triggered_at=triggered_at, last_value=value))
    return updated_rules, events


def parse_rule_records(records: Any) -> list[AlertRule]:
    """Strictly parse alert-rule records, raising on invalid backup entries."""
    if not isinstance(records, list):
        raise TypeError("'alerts' must be a list")
    if len(records) > MAX_ALERTS:
        raise ValueError(f"At most {MAX_ALERTS} alert rules are supported")
    rules: list[AlertRule] = []
    seen: set[str] = set()
    for position, item in enumerate(records, start=1):
        rule = _record_to_rule(item)
        if rule is None:
            raise ValueError(f"Invalid alert rule at position {position}")
        if rule.id in seen:
            raise ValueError(f"Duplicate alert rule id: {rule.id}")
        rules.append(rule)
        seen.add(rule.id)
    return rules
