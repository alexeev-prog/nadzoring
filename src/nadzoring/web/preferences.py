"""Persistent user preferences for the local web dashboard."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, cast

from nadzoring.config import (
    SUPPORTED_EC_CURVES,
    SUPPORTED_HASHES,
    SUPPORTED_KEY_ALGORITHMS,
    SUPPORTED_SSH_ALGORITHMS,
    SUPPORTED_SYMMETRIC_CIPHERS,
    TLS_VERSION_CHOICES,
)
from nadzoring.logger import get_logger
from nadzoring.web.export import EXPORT_FORMATS
from nadzoring.web.storage import atomic_write_json

logger = get_logger(__name__)

ALLOWED_VIEWS: tuple[str, ...] = (
    "dashboard",
    "console",
    "monitoring",
    "crypto",
    "pipelines",
    "reports",
    "history",
    "logs",
    "owasp",
    "help",
    "tools",
    "automation",
    "settings",
)
TABLE_ROW_CHOICES: tuple[int, ...] = (50, 100, 250, 500)
HISTORY_HOUR_CHOICES: tuple[int, ...] = (1, 6, 24, 72, 168)
LOG_LIMIT_CHOICES: tuple[int, ...] = (50, 100, 200, 500)
CHART_POINT_CHOICES: tuple[int, ...] = (60, 120, 240, 480)
REPORT_FORMAT_CHOICES: tuple[str, ...] = ("html", "html_table", "json", "csv", "markdown")
RSA_BITS_CHOICES: tuple[int, ...] = (2048, 3072, 4096, 8192)
_THEMES: tuple[str, ...] = ("dark", "light")
ACCENT_CHOICES: tuple[str, ...] = ("default", "blue", "teal", "violet", "amber", "rose", "emerald", "indigo")
UI_SCALE_CHOICES: tuple[int, ...] = (90, 100, 110, 120)
CORNER_STYLE_CHOICES: tuple[str, ...] = ("sharp", "default", "round")
LANGUAGE_CHOICES: tuple[str, ...] = ("en", "ru")
_HEX_ACCENT_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
_MAX_UI_STATE_BYTES: int = 65_536
_MAX_UI_STATE_KEYS: int = 200
_LEGACY_KEYS: frozenset[str] = frozenset((
    "retention_runs",
    "retention_artifact_days",
    "retention_report_days",
    "telegram_enabled",
    "telegram_bot_token",
    "telegram_chat_id",
    "telegram_events",
))
_LEGACY_VIEW_MAP: Mapping[str, str] = MappingProxyType({"alerts": "automation", "thirdparty": "tools"})
_LEGACY_TELEGRAM_EVENTS: Mapping[str, str] = MappingProxyType({
    "pipeline_failed": "pipeline_failure",
    "command_failed": "command_failure",
    "alert_triggered": "alert",
})
_MAX_RETENTION_DAYS: int = 3650
_MAX_RUN_TIMEOUT_SECONDS: int = 600
_MAX_REFRESH_SECONDS: int = 300
_MAX_MONITORING_HOURS: int = 168
_MAX_ARTIFACT_MB: int = 10240
_MAX_KEY_BITS: int = 16384
_FILE_MODE: int = 0o600


@dataclass(frozen=True)
class DashboardPreferences:
    """User-adjustable dashboard behaviour and appearance.

    Attributes:
        theme: Initial colour theme (``dark`` or ``light``).
        accent: Accent colour preset (``default``, ``blue``, ``teal``,
            ``violet``, ``amber`` or ``rose``) or a custom ``#rrggbb`` hex.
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
        retention_days: Delete stored observations, events, reports, runs and
            artifacts older than this many days; ``0`` disables age pruning.
        max_pipeline_runs: Maximum pipeline run records retained.
        max_artifact_mb: Maximum total size of stored pipeline artifacts in MiB.
        crypto_mode: Enable strict dashboard cryptographic security headers.
        crypto_symmetric_cipher: Default authenticated symmetric cipher.
        crypto_key_algorithm: Default asymmetric key algorithm.
        crypto_rsa_bits: Default RSA key size in bits.
        crypto_ec_curve: Default elliptic curve.
        crypto_hash_algorithm: Default hash for certificates and signatures.
        crypto_cert_days: Default self-signed certificate validity in days.
        crypto_tls_min_version: Minimum accepted TLS version for policy audits.
        crypto_require_pfs: Require forward-secret cipher suites in policy audits.
        crypto_min_key_bits: Minimum RSA/DSA key size for policy audits.
        crypto_allowed_hashes: Allowed certificate signature hashes.
        crypto_ssh_algorithm: Default SSH key algorithm.
        ui_scale: Interface scale percentage (90, 100, 110 or 120).
        corner_style: Corner radius style (``sharp``, ``default`` or ``round``).
        sidebar_collapsed: Start with a compact icon-only sidebar.
        ui_animations: Enable cascading transitions and graph animations.
        show_header_tabs: Show the header workspace tab bar.
        encrypt_pipelines: Encrypt stored pipelines, versions, runs and artifacts.
        encrypt_results: Automatically store command results encrypted at rest.
        ui_state: Persisted per-dashboard UI state (filters, layout, favorites).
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
    retention_days: int = 0
    max_pipeline_runs: int = 100
    max_artifact_mb: int = 100
    crypto_mode: bool = False
    crypto_symmetric_cipher: str = "aes-256-gcm"
    crypto_key_algorithm: str = "rsa"
    crypto_rsa_bits: int = 2048
    crypto_ec_curve: str = "secp256r1"
    crypto_hash_algorithm: str = "sha256"
    crypto_cert_days: int = 365
    crypto_tls_min_version: str = "1.2"
    crypto_require_pfs: bool = True
    crypto_min_key_bits: int = 2048
    crypto_allowed_hashes: tuple[str, ...] = SUPPORTED_HASHES
    crypto_ssh_algorithm: str = "ed25519"
    ui_scale: int = 100
    corner_style: str = "default"
    sidebar_collapsed: bool = False
    ui_animations: bool = True
    show_header_tabs: bool = True
    encrypt_pipelines: bool = False
    encrypt_results: bool = False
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
            "retention_days": self.retention_days,
            "max_pipeline_runs": self.max_pipeline_runs,
            "max_artifact_mb": self.max_artifact_mb,
            "crypto_mode": self.crypto_mode,
            "crypto_symmetric_cipher": self.crypto_symmetric_cipher,
            "crypto_key_algorithm": self.crypto_key_algorithm,
            "crypto_rsa_bits": self.crypto_rsa_bits,
            "crypto_ec_curve": self.crypto_ec_curve,
            "crypto_hash_algorithm": self.crypto_hash_algorithm,
            "crypto_cert_days": self.crypto_cert_days,
            "crypto_tls_min_version": self.crypto_tls_min_version,
            "crypto_require_pfs": self.crypto_require_pfs,
            "crypto_min_key_bits": self.crypto_min_key_bits,
            "crypto_allowed_hashes": list(self.crypto_allowed_hashes),
            "crypto_ssh_algorithm": self.crypto_ssh_algorithm,
            "ui_scale": self.ui_scale,
            "corner_style": self.corner_style,
            "sidebar_collapsed": self.sidebar_collapsed,
            "ui_animations": self.ui_animations,
            "show_header_tabs": self.show_header_tabs,
            "encrypt_pipelines": self.encrypt_pipelines,
            "encrypt_results": self.encrypt_results,
            "ui_state": self.ui_state,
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


def migrate_preferences_payload(payload: Any) -> Any:
    """Translate legacy preference keys and view names to the current schema."""
    if not isinstance(payload, dict):
        return payload
    migrated = {key: value for key, value in payload.items() if key not in _LEGACY_KEYS}
    default_view = migrated.get("default_view")
    if isinstance(default_view, str) and default_view in _LEGACY_VIEW_MAP:
        migrated["default_view"] = _LEGACY_VIEW_MAP[default_view]
    retention_runs = payload.get("retention_runs")
    if (
        "max_pipeline_runs" not in migrated
        and isinstance(retention_runs, int)
        and not isinstance(retention_runs, bool)
    ):
        migrated["max_pipeline_runs"] = max(1, min(1000, retention_runs))
    artifact_days = payload.get("retention_artifact_days")
    if (
        "retention_days" not in migrated
        and isinstance(artifact_days, int)
        and not isinstance(artifact_days, bool)
    ):
        migrated["retention_days"] = max(0, min(_MAX_RETENTION_DAYS, artifact_days))
    return migrated


def legacy_telegram_payload(path: str | Path) -> dict[str, Any] | None:
    """Extract legacy Telegram settings from an old preferences file, if present."""
    destination = Path(path).expanduser()
    try:
        raw = json.loads(destination.read_text(encoding="utf-8"))
    except (FileNotFoundError, OSError, ValueError):
        return None
    if not isinstance(raw, dict):
        return None
    token = raw.get("telegram_bot_token")
    chat_id = raw.get("telegram_chat_id")
    if not isinstance(token, str) or not token.strip():
        return None
    if not isinstance(chat_id, str) or not chat_id.strip():
        return None
    enabled_raw = raw.get("telegram_enabled")
    raw_events = raw.get("telegram_events")
    events: list[str] = []
    if isinstance(raw_events, list):
        for item in raw_events:
            mapped = _LEGACY_TELEGRAM_EVENTS.get(item) if isinstance(item, str) else None
            if mapped is not None and mapped not in events:
                events.append(mapped)
    if not events:
        events = ["pipeline_failure", "monitoring_failure", "alert"]
    return {
        "telegram_enabled": bool(enabled_raw),
        "telegram_bot_token": token.strip(),
        "telegram_chat_id": chat_id.strip(),
        "events": events,
    }


def _choice_value(payload: dict[str, Any], key: str, current: str, allowed: tuple[str, ...]) -> str:
    """Validate an optional string choice field."""
    if key not in payload:
        return current
    value = payload[key]
    if not isinstance(value, str) or value not in allowed:
        allowed_text = ", ".join(allowed)
        raise ValueError(f"{key} must be one of: {allowed_text}")
    return value


def _accent_value(payload: dict[str, Any], current: str) -> str:
    """Validate an accent preset name or custom hex colour."""
    if "accent" not in payload:
        return current
    value = payload["accent"]
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in ACCENT_CHOICES:
            return normalized
        if _HEX_ACCENT_RE.fullmatch(normalized):
            return normalized
    allowed = ", ".join(ACCENT_CHOICES)
    raise ValueError(f"accent must be one of: {allowed} or a #RRGGBB colour")


def _ui_state_value(payload: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Validate bounded JSON-compatible UI state."""
    if "ui_state" not in payload:
        return current
    value = payload["ui_state"]
    if not isinstance(value, dict):
        raise TypeError("ui_state must be an object")
    if len(value) > _MAX_UI_STATE_KEYS:
        raise ValueError(f"ui_state supports at most {_MAX_UI_STATE_KEYS} keys")
    try:
        encoded = json.dumps(value, ensure_ascii=False, allow_nan=False)
    except TypeError as exc:
        raise TypeError("ui_state must contain JSON-compatible values") from exc
    except ValueError as exc:
        raise ValueError("ui_state must contain finite numbers") from exc
    if len(encoded.encode("utf-8")) > _MAX_UI_STATE_BYTES:
        raise ValueError(f"ui_state must be at most {_MAX_UI_STATE_BYTES} bytes")
    return cast(dict[str, Any], json.loads(encoded))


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
    if (
        isinstance(value, bool)
        or not isinstance(value, int | float)
        or not 1 <= float(value) <= _MAX_RUN_TIMEOUT_SECONDS
    ):
        raise ValueError("run_timeout must be a number from 1 to 600 seconds")
    return float(value)


def _auto_refresh_value(payload: dict[str, Any], current: int) -> int:
    """Validate the auto-refresh interval in seconds."""
    if "auto_refresh_seconds" not in payload:
        return current
    value = payload["auto_refresh_seconds"]
    if isinstance(value, bool) or not isinstance(value, int) or not (value == 0 or 5 <= value <= _MAX_REFRESH_SECONDS):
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
        choices_text = ", ".join(str(item) for item in choices)
        raise ValueError(f"{key} must be one of: {choices_text}")
    return value


def _int_range_value(
    payload: dict[str, Any],
    key: str,
    current: int,
    *,
    minimum: int,
    maximum: int,
) -> int:
    """Validate an optional bounded integer setting."""
    if key not in payload:
        return current
    value = payload[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{key} must be an integer from {minimum} to {maximum}")
    if not minimum <= value <= maximum:
        raise ValueError(f"{key} must be an integer from {minimum} to {maximum}")
    return value


def _table_rows_value(payload: dict[str, Any], current: int) -> int:
    """Validate the result table row limit."""
    return _int_choice_value(payload, "table_rows", current, TABLE_ROW_CHOICES)


def _monitoring_hours_value(payload: dict[str, Any], current: int) -> int:
    """Validate the network monitoring chart history window."""
    if "monitoring_history_hours" not in payload:
        return current
    value = payload["monitoring_history_hours"]
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= _MAX_MONITORING_HOURS:
        raise ValueError("monitoring_history_hours must be an integer from 1 to 168")
    return value


def _hash_list_value(payload: dict[str, Any], current: tuple[str, ...]) -> tuple[str, ...]:
    """Validate the allowed certificate signature hash list."""
    if "crypto_allowed_hashes" not in payload:
        return current
    value = payload["crypto_allowed_hashes"]
    if not isinstance(value, list):
        raise TypeError("crypto_allowed_hashes must be a list of hash algorithms")
    allowed_text = ", ".join(SUPPORTED_HASHES)
    selected: list[str] = []
    for item in value:
        if not isinstance(item, str) or item not in SUPPORTED_HASHES:
            raise ValueError(f"crypto_allowed_hashes must be a non-empty subset of: {allowed_text}")
        if item not in selected:
            selected.append(item)
    if not selected:
        raise ValueError(f"crypto_allowed_hashes must be a non-empty subset of: {allowed_text}")
    return tuple(selected)


def _monitoring_refresh_value(payload: dict[str, Any], current: int) -> int:
    """Validate the live monitoring chart refresh interval."""
    if "monitoring_refresh_seconds" not in payload:
        return current
    value = payload["monitoring_refresh_seconds"]
    if isinstance(value, bool) or not isinstance(value, int) or not (value == 0 or 5 <= value <= _MAX_REFRESH_SECONDS):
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
        accent=_accent_value(payload, current.accent),
        language=_choice_value(payload, "language", current.language, LANGUAGE_CHOICES),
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
        retention_days=_int_range_value(
            payload,
            "retention_days",
            current.retention_days,
            minimum=0,
            maximum=_MAX_RETENTION_DAYS,
        ),
        max_pipeline_runs=_int_range_value(
            payload,
            "max_pipeline_runs",
            current.max_pipeline_runs,
            minimum=1,
            maximum=1000,
        ),
        max_artifact_mb=_int_range_value(
            payload,
            "max_artifact_mb",
            current.max_artifact_mb,
            minimum=1,
            maximum=_MAX_ARTIFACT_MB,
        ),
        crypto_mode=_bool_value(payload, "crypto_mode", current=current.crypto_mode),
        crypto_symmetric_cipher=_choice_value(
            payload,
            "crypto_symmetric_cipher",
            current.crypto_symmetric_cipher,
            SUPPORTED_SYMMETRIC_CIPHERS,
        ),
        crypto_key_algorithm=_choice_value(
            payload,
            "crypto_key_algorithm",
            current.crypto_key_algorithm,
            SUPPORTED_KEY_ALGORITHMS,
        ),
        crypto_rsa_bits=_int_choice_value(payload, "crypto_rsa_bits", current.crypto_rsa_bits, RSA_BITS_CHOICES),
        crypto_ec_curve=_choice_value(payload, "crypto_ec_curve", current.crypto_ec_curve, SUPPORTED_EC_CURVES),
        crypto_hash_algorithm=_choice_value(
            payload,
            "crypto_hash_algorithm",
            current.crypto_hash_algorithm,
            SUPPORTED_HASHES,
        ),
        crypto_cert_days=_int_range_value(
            payload,
            "crypto_cert_days",
            current.crypto_cert_days,
            minimum=1,
            maximum=_MAX_RETENTION_DAYS,
        ),
        crypto_tls_min_version=_choice_value(
            payload,
            "crypto_tls_min_version",
            current.crypto_tls_min_version,
            TLS_VERSION_CHOICES,
        ),
        crypto_require_pfs=_bool_value(payload, "crypto_require_pfs", current=current.crypto_require_pfs),
        crypto_min_key_bits=_int_range_value(
            payload,
            "crypto_min_key_bits",
            current.crypto_min_key_bits,
            minimum=1024,
            maximum=_MAX_KEY_BITS,
        ),
        crypto_allowed_hashes=_hash_list_value(payload, current.crypto_allowed_hashes),
        crypto_ssh_algorithm=_choice_value(
            payload,
            "crypto_ssh_algorithm",
            current.crypto_ssh_algorithm,
            SUPPORTED_SSH_ALGORITHMS,
        ),
        ui_scale=_int_choice_value(payload, "ui_scale", current.ui_scale, UI_SCALE_CHOICES),
        corner_style=_choice_value(payload, "corner_style", current.corner_style, CORNER_STYLE_CHOICES),
        sidebar_collapsed=_bool_value(payload, "sidebar_collapsed", current=current.sidebar_collapsed),
        ui_animations=_bool_value(payload, "ui_animations", current=current.ui_animations),
        show_header_tabs=_bool_value(payload, "show_header_tabs", current=current.show_header_tabs),
        encrypt_pipelines=_bool_value(payload, "encrypt_pipelines", current=current.encrypt_pipelines),
        encrypt_results=_bool_value(payload, "encrypt_results", current=current.encrypt_results),
        ui_state=_ui_state_value(payload, current.ui_state),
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
        return update_preferences(base, migrate_preferences_payload(raw))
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
    return atomic_write_json(Path(path).expanduser(), preferences.to_dict(), mode=_FILE_MODE)
