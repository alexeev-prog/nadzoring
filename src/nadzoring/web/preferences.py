"""Persistent user preferences for the local web dashboard."""

from __future__ import annotations

import json
from dataclasses import dataclass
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


@dataclass(frozen=True)
class DashboardPreferences:
    """User-adjustable dashboard behaviour and appearance.

    Attributes:
        theme: Initial colour theme (``dark`` or ``light``).
        accent: Accent colour preset (``default``, ``blue``, ``teal``,
            ``violet``, ``amber`` or ``rose``).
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
    """

    theme: str = "dark"
    accent: str = "default"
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

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serialisable representation."""
        return {
            "theme": self.theme,
            "accent": self.accent,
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
    return DashboardPreferences(
        theme=_choice_value(payload, "theme", current.theme, _THEMES),
        accent=_choice_value(payload, "accent", current.accent, ACCENT_CHOICES),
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
