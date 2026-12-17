"""Persistent user preferences for the local web dashboard."""

from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from nadzoring.logger import get_logger
from nadzoring.web.export import EXPORT_FORMATS
from nadzoring.web.storage import atomic_write_json

logger = get_logger(__name__)

ALLOWED_VIEWS: tuple[str, ...] = (
    "dashboard",
    "console",
    "monitoring",
    "pipelines",
    "reports",
    "history",
    "logs",
    "alerts",
    "thirdparty",
    "help",
    "settings",
)
TABLE_ROW_CHOICES: tuple[int, ...] = (50, 100, 250, 500)
HISTORY_HOUR_CHOICES: tuple[int, ...] = (1, 6, 24, 72, 168)
LOG_LIMIT_CHOICES: tuple[int, ...] = (50, 100, 200, 500)
CHART_POINT_CHOICES: tuple[int, ...] = (60, 120, 240, 480)
REPORT_FORMAT_CHOICES: tuple[str, ...] = ("html", "html_table", "json", "csv", "markdown")
_THEMES: tuple[str, ...] = ("dark", "light")
ACCENT_CHOICES: tuple[str, ...] = ("default", "blue", "teal", "violet", "amber", "rose")
LANGUAGE_CHOICES: tuple[str, ...] = ("en", "ru")
TELEGRAM_EVENTS: tuple[str, ...] = ("pipeline_failed", "pipeline_passed", "command_failed", "alert_triggered")
_ACCENT_HEX_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
_TELEGRAM_TOKEN_RE = re.compile(r"^\d+:[A-Za-z0-9_-]{10,}$")
_TELEGRAM_CHAT_RE = re.compile(r"^(-?\d+|@[A-Za-z0-9_]{4,})$")
_UI_STRING_LIMITS: dict[str, int] = {
    "console_selected_command": 100,
    "console_picker_group": 100,
    "console_picker_filter": 200,
    "selected_pipeline_id": 100,
}
_UI_CHOICE_VALUES: dict[str, tuple[str, ...]] = {
    "console_list_mode": ("all", "favorites", "recent"),
}
_UI_INT_LIMITS: dict[str, tuple[int, int]] = {
    "console_scroll": (0, 2_000_000),
    "console_column_width": (220, 600),
    "pipeline_column_width": (220, 500),
    "monitor_column_width": (200, 500),
}
_UI_LIST_LIMITS: dict[str, tuple[int, int]] = {
    "favorite_commands": (50, 100),
    "recent_commands": (30, 100),
    "open_sections": (50, 100),
}
_UI_STATE_KEYS: frozenset[str] = frozenset(
    {*_UI_STRING_LIMITS, *_UI_CHOICE_VALUES, *_UI_INT_LIMITS, *_UI_LIST_LIMITS},
)


@dataclass(frozen=True)
class DashboardPreferences:
    """User-adjustable dashboard behaviour and appearance.

    Attributes:
        theme: Initial colour theme (``dark`` or ``light``).
        accent: Accent colour preset (``default``, ``blue``, ``teal``,
            ``violet``, ``amber`` or ``rose``) or a custom ``#RRGGBB`` colour.
        language: Interface language (``en`` or ``ru``).
        default_view: View opened when no hash is present.
        run_timeout: Default command timeout in seconds (1-600).
        auto_refresh_seconds: Automatic refresh interval; ``0`` disables it.
        table_rows: Maximum rows rendered in result tables.
        compact: Use denser spacing and smaller table rows.
        show_charts: Show chart cards in overview/history views.
        default_export_format: Preselected format in export controls.
        monitoring_history_hours: Time window for network monitoring charts (1-168 hours).
        monitoring_refresh_seconds: Live chart refresh interval; ``0`` disables it.
        history_default_hours: Default time window for the history view.
        logs_default_limit: Default number of activity events shown.
        default_report_format: Preselected report format.
        confirm_destructive: Ask before deleting stored objects in the UI.
        chart_points: Maximum points retained per chart series.
        reduce_motion: Disable transitions and animations.
        retention_runs: Number of pipeline runs retained in history (1-1000).
        retention_artifact_days: Age in days after which pipeline artifacts are pruned.
        retention_report_days: Age in days after which generated reports are pruned.
        telegram_enabled: Send configured event notifications through Telegram.
        telegram_bot_token: Telegram Bot API token.
        telegram_chat_id: Target Telegram chat id or public channel handle.
        telegram_events: Notification event names enabled for Telegram.
        ui_state: Persisted UI state (console, layout, favorites and column sizes).
    """

    theme: str = "dark"
    accent: str = "default"
    language: str = "en"
    default_view: str = "dashboard"
    run_timeout: float = 120.0
    auto_refresh_seconds: int = 0
    table_rows: int = 250
    compact: bool = False
    show_charts: bool = True
    default_export_format: str = "json"
    monitoring_history_hours: int = 24
    monitoring_refresh_seconds: int = 5
    history_default_hours: int = 24
    logs_default_limit: int = 200
    default_report_format: str = "html"
    confirm_destructive: bool = True
    chart_points: int = 120
    reduce_motion: bool = False
    retention_runs: int = 100
    retention_artifact_days: int = 30
    retention_report_days: int = 30
    telegram_enabled: bool = False
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    telegram_events: list[str] = field(default_factory=lambda: ["pipeline_failed", "alert_triggered"])
    ui_state: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serialisable representation."""
        return {
            "theme": self.theme,
            "accent": self.accent,
            "language": self.language,
            "default_view": self.default_view,
            "run_timeout": self.run_timeout,
            "auto_refresh_seconds": self.auto_refresh_seconds,
            "table_rows": self.table_rows,
            "compact": self.compact,
            "show_charts": self.show_charts,
            "default_export_format": self.default_export_format,
            "monitoring_history_hours": self.monitoring_history_hours,
            "monitoring_refresh_seconds": self.monitoring_refresh_seconds,
            "history_default_hours": self.history_default_hours,
            "logs_default_limit": self.logs_default_limit,
            "default_report_format": self.default_report_format,
            "confirm_destructive": self.confirm_destructive,
            "chart_points": self.chart_points,
            "reduce_motion": self.reduce_motion,
            "retention_runs": self.retention_runs,
            "retention_artifact_days": self.retention_artifact_days,
            "retention_report_days": self.retention_report_days,
            "telegram_enabled": self.telegram_enabled,
            "telegram_bot_token": self.telegram_bot_token,
            "telegram_chat_id": self.telegram_chat_id,
            "telegram_events": list(self.telegram_events),
            "ui_state": copy.deepcopy(self.ui_state),
        }


def preferences_path(log_file: str | Path) -> Path:
    """Return the preferences file next to the dashboard event log.

    Args:
        log_file: Configured dashboard event log path.

    Returns:
        Path to ``preferences.json``.
    """
    return Path(log_file).expanduser().parent / "preferences.json"


def default_preferences(*, run_timeout: float = 120.0) -> DashboardPreferences:
    """Return built-in defaults with a custom command timeout.

    Args:
        run_timeout: Default command timeout in seconds.

    Returns:
        Default dashboard preferences.
    """
    return DashboardPreferences(run_timeout=float(run_timeout))


def _accent_value(payload: dict[str, Any], current: str) -> str:
    """Validate a preset accent name or a custom hex colour."""
    if "accent" not in payload:
        return current
    value = payload["accent"]
    if not isinstance(value, str) or not value.strip():
        raise ValueError(
            f"accent must be one of: {', '.join(ACCENT_CHOICES)} or a #RRGGBB colour",
        )
    normalized = value.strip()
    if normalized in ACCENT_CHOICES:
        return normalized
    if _ACCENT_HEX_RE.fullmatch(normalized):
        return normalized.lower()
    raise ValueError(
        f"accent must be one of: {', '.join(ACCENT_CHOICES)} or a #RRGGBB colour",
    )


def _bounded_int_value(
    payload: dict[str, Any],
    key: str,
    current: int,
    minimum: int,
    maximum: int,
) -> int:
    """Validate an optional integer in an inclusive range."""
    if key not in payload:
        return current
    value = payload[key]
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValueError(f"{key} must be an integer from {minimum} to {maximum}")
    return value


def _telegram_text_value(
    payload: dict[str, Any],
    key: str,
    current: str,
    *,
    max_length: int,
    pattern: re.Pattern[str],
    error: str,
) -> str:
    """Validate an optional Telegram string field."""
    if key not in payload:
        return current
    value = payload[key]
    if not isinstance(value, str):
        raise TypeError(f"{key} must be a string")
    text = value.strip()
    if len(text) > max_length:
        raise ValueError(f"{key} must be at most {max_length} characters")
    if text and not pattern.fullmatch(text):
        raise ValueError(error)
    return text


def _telegram_events_value(payload: dict[str, Any], current: list[str]) -> list[str]:
    """Validate the enabled Telegram notification event names."""
    if "telegram_events" not in payload:
        return list(current)
    value = payload["telegram_events"]
    if not isinstance(value, list):
        raise TypeError("telegram_events must be a list")
    if len(value) > len(TELEGRAM_EVENTS):
        raise ValueError("telegram_events contains too many entries")
    events: list[str] = []
    for item in value:
        if not isinstance(item, str) or item not in TELEGRAM_EVENTS:
            raise ValueError(f"telegram_events entries must be one of: {', '.join(TELEGRAM_EVENTS)}")
        if item in events:
            raise ValueError("telegram_events must not contain duplicates")
        events.append(item)
    return events


def _ui_state_value(payload: Any, current: dict[str, Any]) -> dict[str, Any]:
    """Validate a partial UI-state patch and merge it into the current state."""
    if not isinstance(payload, dict):
        raise TypeError("'ui_state' must be an object")
    merged: dict[str, Any] = copy.deepcopy(current)
    for key, value in payload.items():
        if key not in _UI_STATE_KEYS:
            raise ValueError(f"Unknown ui_state key: {key}")
        if key in _UI_STRING_LIMITS:
            limit = _UI_STRING_LIMITS[key]
            if not isinstance(value, str):
                raise TypeError(f"ui_state.{key} must be a string")
            if len(value) > limit:
                raise ValueError(f"ui_state.{key} must be at most {limit} characters")
            if any(ord(character) < 32 or ord(character) == 127 for character in value):
                raise ValueError(f"ui_state.{key} contains control characters")
            merged[key] = value
        elif key in _UI_CHOICE_VALUES:
            choices = _UI_CHOICE_VALUES[key]
            if not isinstance(value, str) or value not in choices:
                raise ValueError(f"ui_state.{key} must be one of: {', '.join(choices)}")
            merged[key] = value
        elif key in _UI_INT_LIMITS:
            minimum, maximum = _UI_INT_LIMITS[key]
            if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
                raise ValueError(f"ui_state.{key} must be an integer from {minimum} to {maximum}")
            merged[key] = value
        else:
            limit_count, limit_length = _UI_LIST_LIMITS[key]
            if not isinstance(value, list):
                raise TypeError(f"ui_state.{key} must be a list")
            if len(value) > limit_count:
                raise ValueError(f"ui_state.{key} must contain at most {limit_count} entries")
            items: list[str] = []
            for item in value:
                if not isinstance(item, str):
                    raise TypeError(f"ui_state.{key} entries must be strings")
                if not item or len(item) > limit_length:
                    raise ValueError(f"ui_state.{key} entries must be 1-{limit_length} characters")
                if any(ord(character) < 32 or ord(character) == 127 for character in item):
                    raise ValueError(f"ui_state.{key} entries contain control characters")
                if item not in items:
                    items.append(item)
            merged[key] = items
    return merged


def update_ui_state(current: DashboardPreferences, payload: Any) -> DashboardPreferences:
    """Merge and validate a partial UI-state patch into preferences.

    Args:
        current: Existing dashboard preferences.
        payload: Partial UI-state mapping.

    Returns:
        Updated preferences preserving every other setting.

    Raises:
        TypeError: When the patch has an invalid container or scalar type.
        ValueError: When a key is unknown or a value is out of bounds.
    """
    return replace(current, ui_state=_ui_state_value(payload, current.ui_state))


def _choice_value(payload: dict[str, Any], key: str, current: str, allowed: tuple[str, ...]) -> str:
    """Validate an optional string choice field."""
    if key not in payload:
        return current
    value = payload[key]
    if not isinstance(value, str) or value not in allowed:
        raise ValueError(f"{key} must be one of: {', '.join(allowed)}")
    return value


def _bool_value(payload: dict[str, Any], key: str, *, current: bool) -> bool:
    """Validate an optional boolean field."""
    if key not in payload:
        return current
    value = payload[key]
    if not isinstance(value, bool):
        raise TypeError(f"{key} must be a boolean")
    return value


def _timeout_value(payload: dict[str, Any], current: float) -> float:
    """Validate the default command timeout."""
    if "run_timeout" not in payload:
        return current
    value = payload["run_timeout"]
    if isinstance(value, bool) or not isinstance(value, int | float) or not 1 <= float(value) <= 600:
        raise ValueError("run_timeout must be a number from 1 to 600 seconds")
    return float(value)


def _auto_refresh_value(payload: dict[str, Any], current: int) -> int:
    """Validate the auto-refresh interval in seconds."""
    if "auto_refresh_seconds" not in payload:
        return current
    value = payload["auto_refresh_seconds"]
    if isinstance(value, bool) or not isinstance(value, int) or not (value == 0 or 5 <= value <= 300):
        raise ValueError("auto_refresh_seconds must be 0 (disabled) or an integer from 5 to 300")
    return value


def _int_choice_value(
    payload: dict[str, Any],
    key: str,
    current: int,
    choices: tuple[int, ...],
) -> int:
    """Validate an optional integer field constrained to fixed choices."""
    if key not in payload:
        return current
    value = payload[key]
    if isinstance(value, bool) or not isinstance(value, int) or value not in choices:
        raise ValueError(f"{key} must be one of: {', '.join(str(item) for item in choices)}")
    return value


def _table_rows_value(payload: dict[str, Any], current: int) -> int:
    """Validate the result table row limit."""
    return _int_choice_value(payload, "table_rows", current, TABLE_ROW_CHOICES)


def _monitoring_hours_value(payload: dict[str, Any], current: int) -> int:
    """Validate the network monitoring chart history window."""
    if "monitoring_history_hours" not in payload:
        return current
    value = payload["monitoring_history_hours"]
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 168:
        raise ValueError("monitoring_history_hours must be an integer from 1 to 168")
    return value


def _monitoring_refresh_value(payload: dict[str, Any], current: int) -> int:
    """Validate the live monitoring chart refresh interval."""
    if "monitoring_refresh_seconds" not in payload:
        return current
    value = payload["monitoring_refresh_seconds"]
    if isinstance(value, bool) or not isinstance(value, int) or not (value == 0 or 5 <= value <= 300):
        raise ValueError("monitoring_refresh_seconds must be 0 (disabled) or an integer from 5 to 300")
    return value


def update_preferences(current: DashboardPreferences, payload: Any) -> DashboardPreferences:
    """Merge a partial settings payload into current preferences.

    Args:
        current: Existing preferences.
        payload: Mapping containing one or more preference keys.

    Returns:
        Validated updated preferences.

    Raises:
        TypeError: When ``payload`` is not a mapping.
        ValueError: When a key is unknown or a value is invalid.
    """
    if not isinstance(payload, dict):
        raise TypeError("'settings' must be an object")
    allowed = set(current.to_dict())
    for key in payload:
        if key not in allowed:
            raise ValueError(f"Unknown setting: {key}")
    theme = _choice_value(payload, "theme", current.theme, _THEMES)
    accent = _accent_value(payload, current.accent)
    language = _choice_value(payload, "language", current.language, LANGUAGE_CHOICES)
    telegram_enabled = _bool_value(payload, "telegram_enabled", current=current.telegram_enabled)
    telegram_token = _telegram_text_value(
        payload,
        "telegram_bot_token",
        current.telegram_bot_token,
        max_length=256,
        pattern=_TELEGRAM_TOKEN_RE,
        error="telegram_bot_token must look like '<bot_id>:<secret>'",
    )
    telegram_chat = _telegram_text_value(
        payload,
        "telegram_chat_id",
        current.telegram_chat_id,
        max_length=100,
        pattern=_TELEGRAM_CHAT_RE,
        error="telegram_chat_id must be a numeric chat id or @channel",
    )
    if telegram_enabled and (not telegram_token or not telegram_chat):
        raise ValueError("telegram_bot_token and telegram_chat_id are required when Telegram notifications are enabled")
    return DashboardPreferences(
        theme=theme,
        accent=accent,
        language=language,
        default_view=_choice_value(payload, "default_view", current.default_view, ALLOWED_VIEWS),
        run_timeout=_timeout_value(payload, current.run_timeout),
        auto_refresh_seconds=_auto_refresh_value(payload, current.auto_refresh_seconds),
        table_rows=_table_rows_value(payload, current.table_rows),
        compact=_bool_value(payload, "compact", current=current.compact),
        show_charts=_bool_value(payload, "show_charts", current=current.show_charts),
        default_export_format=_choice_value(
            payload,
            "default_export_format",
            current.default_export_format,
            EXPORT_FORMATS,
        ),
        monitoring_history_hours=_monitoring_hours_value(payload, current.monitoring_history_hours),
        monitoring_refresh_seconds=_monitoring_refresh_value(payload, current.monitoring_refresh_seconds),
        history_default_hours=_int_choice_value(
            payload,
            "history_default_hours",
            current.history_default_hours,
            HISTORY_HOUR_CHOICES,
        ),
        logs_default_limit=_int_choice_value(
            payload,
            "logs_default_limit",
            current.logs_default_limit,
            LOG_LIMIT_CHOICES,
        ),
        default_report_format=_choice_value(
            payload,
            "default_report_format",
            current.default_report_format,
            REPORT_FORMAT_CHOICES,
        ),
        confirm_destructive=_bool_value(payload, "confirm_destructive", current=current.confirm_destructive),
        chart_points=_int_choice_value(payload, "chart_points", current.chart_points, CHART_POINT_CHOICES),
        reduce_motion=_bool_value(payload, "reduce_motion", current=current.reduce_motion),
        retention_runs=_bounded_int_value(payload, "retention_runs", current.retention_runs, 1, 1000),
        retention_artifact_days=_bounded_int_value(payload, "retention_artifact_days", current.retention_artifact_days, 1, 365),
        retention_report_days=_bounded_int_value(payload, "retention_report_days", current.retention_report_days, 1, 365),
        telegram_enabled=telegram_enabled,
        telegram_bot_token=telegram_token,
        telegram_chat_id=telegram_chat,
        telegram_events=_telegram_events_value(payload, current.telegram_events),
        ui_state=_ui_state_value(payload["ui_state"], current.ui_state) if "ui_state" in payload else copy.deepcopy(current.ui_state),
    )


def load_preferences(path: str | Path, *, default_run_timeout: float = 120.0) -> DashboardPreferences:
    """Load preferences, falling back to defaults for missing/corrupt files.

    Args:
        path: Preferences JSON path.
        default_run_timeout: Default command timeout used when not stored.

    Returns:
        Loaded or default preferences.
    """
    base = default_preferences(run_timeout=default_run_timeout)
    destination = Path(path).expanduser()
    try:
        raw = json.loads(destination.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return base
    except (OSError, ValueError) as exc:
        logger.warning("Cannot read dashboard preferences %s: %s", destination, exc)
        return base
    try:
        return update_preferences(base, raw)
    except (TypeError, ValueError) as exc:
        logger.warning("Invalid dashboard preferences %s: %s", destination, exc)
        return base


def save_preferences(preferences: DashboardPreferences, path: str | Path) -> Path:
    """Atomically persist dashboard preferences.

    Args:
        preferences: Preferences to write.
        path: Destination JSON path.

    Returns:
        Written path.
    """
    return atomic_write_json(Path(path).expanduser(), preferences.to_dict(), mode=0o600)
