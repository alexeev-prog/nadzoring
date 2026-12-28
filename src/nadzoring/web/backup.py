"""Backup export and restore for dashboard preferences, pipelines and state."""

from __future__ import annotations

import base64
import binascii
import operator
import re
import secrets
import shutil
from pathlib import Path
from typing import Any

from nadzoring import __version__
from nadzoring.history import utc_now
from nadzoring.pipeline.schema import MAX_PIPELINES, export_pipeline_document, normalise_pipeline
from nadzoring.pipeline.store import (
    artifacts_dir,
    load_pipelines,
    load_runs,
    runs_path,
    save_pipelines,
    save_runs,
)
from nadzoring.pipeline.versions import (
    MAX_VERSIONS,
    load_version_store,
    save_version_store,
    versions_path,
)
from nadzoring.security.at_rest import (
    decode_storage_bytes,
    encode_storage_bytes,
    load_storage_key,
    storage_key_path,
)
from nadzoring.utils.storage import atomic_write_text
from nadzoring.web.alerts import (
    MAX_ALERTS,
    alerts_path,
    create_alert,
    migrate_legacy_alert,
    save_alerts,
)
from nadzoring.web.notifications import (
    NotificationConfig,
    notifications_path,
    save_notification_config,
    update_notification_config,
)
from nadzoring.web.preferences import (
    DashboardPreferences,
    default_preferences,
    migrate_preferences_payload,
    preferences_path,
    save_preferences,
    update_preferences,
)
from nadzoring.web.thirdparty_editor import (
    save_editor_payload,
    validate_editor_payload,
)
from nadzoring.web.tokens import (
    load_tokens,
    parse_token_record,
    save_tokens,
    tokens_path,
)
from nadzoring.web.widgets import (
    MAX_WIDGETS,
    MonitoringWidget,
    create_widget,
    monitoring_path,
    save_widgets,
)

BACKUP_FORMAT: str = "nadzoring-backup"
BACKUP_VERSION: int = 1
_PIPELINE_ID_RE = re.compile(r"^[a-f0-9]{12}$")
_WIDGET_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_ARTIFACT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,96}$")
_MAX_BACKUP_ARTIFACT_BYTES: int = 5 * 1024 * 1024
_MAX_BACKUP_ARTIFACTS_BYTES: int = 100 * 1024 * 1024
_MAX_BACKUP_TOKENS: int = 100
_MAX_BACKUP_RUNS: int = 10_000
_MAX_EXPORT_RUNS: int = 1_000_000
_MAX_TIMESTAMP_LENGTH: int = 64
_BASE64_SLACK: int = 64
_DEFAULT_THIRDPARTY_TIMEOUT: float = 30.0
_PRIVATE_FILE_MODE: int = 0o600


def collect_backup(
    settings: Any,
    *,
    preferences: DashboardPreferences,
    widgets: list[MonitoringWidget],
    alerts: list[dict[str, Any]],
    notifications: NotificationConfig,
    thirdparty: dict[str, Any],
) -> dict[str, Any]:
    """Build a full portable backup bundle for the dashboard state."""
    artifacts: dict[str, str] = {}
    root = artifacts_dir(settings.pipelines_file)
    key_file = storage_key_path(settings.pipelines_file)
    key = load_storage_key(key_file, create=False) if key_file.exists() else None
    if root.is_dir():
        for item in sorted(root.rglob("*")):
            if item.is_symlink() or not item.is_file():
                continue
            relative = item.relative_to(root)
            data = item.read_bytes()
            if len(relative.parts) == 2:
                run_id, name = relative.parts
                data = decode_storage_bytes(data, key=key, aad=f"artifact:{run_id}:{name}")
            if len(data) > _MAX_BACKUP_ARTIFACT_BYTES:
                continue
            artifacts[relative.as_posix()] = base64.b64encode(data).decode("ascii")
    return {
        "format": BACKUP_FORMAT,
        "version": BACKUP_VERSION,
        "exported_at": utc_now(),
        "app_version": __version__,
        "preferences": preferences.to_dict(),
        "pipelines": load_pipelines(settings.pipelines_file),
        "pipeline_versions": load_version_store(settings.pipelines_file),
        "pipeline_runs": load_runs(settings.pipelines_file, limit=_MAX_EXPORT_RUNS),
        "widgets": [widget.to_dict() for widget in widgets],
        "alerts": alerts,
        "notifications": notifications.public_dict(),
        "tokens": load_tokens(tokens_path(settings.log_file)),
        "thirdparty": thirdparty,
        "artifacts": artifacts,
    }


def _pipeline_id(raw: Any, used: set[str]) -> str:
    candidate = raw if isinstance(raw, str) and _PIPELINE_ID_RE.fullmatch(raw) else ""
    if not candidate or candidate in used:
        candidate = secrets.token_hex(6)
    used.add(candidate)
    return candidate


def _normalise_pipelines(
    payload: Any,
    entries: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    if not isinstance(payload, list):
        raise TypeError("Backup pipelines must be a list")
    if len(payload) > MAX_PIPELINES:
        raise ValueError(f"Backup contains more than {MAX_PIPELINES} pipelines")
    index = {str(item["id"]): item for item in entries}
    used: set[str] = set()
    pipelines: list[dict[str, Any]] = []
    id_map: dict[str, str] = {}
    for raw in payload:
        if not isinstance(raw, dict):
            raise TypeError("Backup pipeline entries must be objects")
        source = raw.get("document", raw)
        if not isinstance(source, dict):
            raise TypeError("Backup pipeline document must be an object")
        normalised = normalise_pipeline(source, index)
        now = utc_now()
        raw_id = raw.get("id")
        final_id = _pipeline_id(raw_id, used)
        if isinstance(raw_id, str) and raw_id not in id_map:
            id_map[raw_id] = final_id
        pipelines.append({
            "id": final_id,
            **normalised,
            "created": str(raw.get("created") or now),
            "updated": str(raw.get("updated") or now),
        })
    return pipelines, id_map


def _version_record_fields(
    record: Any,
    seen_versions: set[int],
) -> tuple[int, str, dict[str, Any]]:
    """Validate one stored pipeline version record."""
    if not isinstance(record, dict):
        raise TypeError("Backup pipeline version entries must be objects")
    version = record.get("version")
    created = record.get("created_at")
    document = record.get("document")
    if isinstance(version, bool) or not isinstance(version, int) or version <= 0:
        raise ValueError("Backup pipeline version number must be a positive integer")
    if version in seen_versions:
        raise ValueError(f"Backup contains duplicate pipeline version: {version}")
    if not isinstance(created, str) or not created.strip() or len(created) > _MAX_TIMESTAMP_LENGTH:
        raise ValueError("Backup pipeline version created_at is invalid")
    if not isinstance(document, dict):
        raise TypeError("Backup pipeline version document must be an object")
    return version, created.strip(), document


def _normalise_version_records(
    records: Any,
    index: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    if not isinstance(records, list):
        raise TypeError("Backup pipeline version entries must be a list")
    if len(records) > MAX_VERSIONS:
        raise ValueError(f"Backup contains more than {MAX_VERSIONS} versions for a pipeline")
    clean_records: list[dict[str, Any]] = []
    seen_versions: set[int] = set()
    for record in records:
        version, created, document = _version_record_fields(record, seen_versions)
        normalised = normalise_pipeline(document, index)
        clean_records.append({
            "version": version,
            "created_at": created,
            "document": export_pipeline_document(normalised),
        })
        seen_versions.add(version)
    clean_records.sort(key=operator.itemgetter("version"))
    return clean_records


def _normalise_versions(
    payload: Any,
    id_map: dict[str, str],
    entries: list[dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    if not isinstance(payload, dict):
        raise TypeError("Backup pipeline_versions must be an object")
    index = {str(item["id"]): item for item in entries}
    versions: dict[str, list[dict[str, Any]]] = {}
    for raw_id, records in payload.items():
        if not isinstance(raw_id, str) or raw_id not in id_map:
            raise ValueError(f"Backup contains versions for an unknown pipeline: {raw_id}")
        versions[id_map[raw_id]] = _normalise_version_records(records, index)
    return versions


def _normalise_widgets(payload: Any, entries: list[dict[str, Any]]) -> list[MonitoringWidget]:
    if not isinstance(payload, list):
        raise TypeError("Backup widgets must be a list")
    if len(payload) > MAX_WIDGETS:
        raise ValueError(f"Backup contains more than {MAX_WIDGETS} widgets")
    widgets: list[MonitoringWidget] = []
    used: set[str] = set()
    for raw in payload:
        if not isinstance(raw, dict):
            raise TypeError("Backup widget entries must be objects")
        clean = {
            key: raw[key]
            for key in ("command", "values", "title", "interval_seconds", "group", "enabled", "chart_type")
            if key in raw
        }
        widget = create_widget(clean, entries)
        widget_id = raw.get("id")
        if not isinstance(widget_id, str) or not _WIDGET_ID_RE.fullmatch(widget_id) or widget_id in used:
            widget_id = secrets.token_hex(6)
        used.add(widget_id)
        widgets.append(MonitoringWidget(
            id=widget_id,
            title=widget.title,
            command=widget.command,
            values=widget.values,
            interval_seconds=widget.interval_seconds,
            group=widget.group,
            enabled=widget.enabled,
            created_at=str(raw.get("created_at") or utc_now()),
            chart_type=widget.chart_type,
        ))
    return widgets


def _normalise_tokens(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, list):
        raise TypeError("Backup tokens must be a list")
    if len(payload) > _MAX_BACKUP_TOKENS:
        raise ValueError(f"Backup contains more than {_MAX_BACKUP_TOKENS} API tokens")
    tokens: list[dict[str, Any]] = []
    used: set[str] = set()
    for raw in payload:
        record = parse_token_record(raw)
        if record is None:
            raise ValueError("Backup contains an invalid API token record")
        if record["id"] in used:
            raise ValueError("Backup contains duplicate API token ids")
        used.add(record["id"])
        tokens.append(record)
    return tokens


def _normalise_runs(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, list):
        raise TypeError("Backup pipeline_runs must be a list")
    if len(payload) > _MAX_BACKUP_RUNS:
        raise ValueError(f"Backup contains more than {_MAX_BACKUP_RUNS} pipeline runs")
    runs: list[dict[str, Any]] = []
    for raw in payload:
        if not isinstance(raw, dict):
            raise TypeError("Backup pipeline run entries must be objects")
        run_id = raw.get("run_id") or raw.get("id")
        if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id):
            raise ValueError("Backup contains an invalid pipeline run id")
        runs.append(dict(raw))
    return runs


def _valid_artifact_path(raw_path: str) -> bool:
    """Check that an artifact path is a safe run-id/name pair."""
    parts = raw_path.split("/")
    return len(parts) == 2 and bool(
        _RUN_ID_RE.fullmatch(parts[0]) and _ARTIFACT_NAME_RE.fullmatch(parts[1])
    )


def _decode_artifact(encoded: str, raw_path: str) -> bytes:
    """Decode and validate one UTF-8 base64 artifact payload."""
    try:
        data = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"Backup artifact is not valid base64: {raw_path}") from exc
    if len(data) > _MAX_BACKUP_ARTIFACT_BYTES:
        raise ValueError(f"Backup artifact is too large: {raw_path}")
    try:
        data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Backup artifact is not UTF-8 text: {raw_path}") from exc
    return data


def _normalise_artifacts(payload: Any) -> dict[str, bytes]:
    if not isinstance(payload, dict):
        raise TypeError("Backup artifacts must be an object")
    files: dict[str, bytes] = {}
    total_bytes = 0
    for raw_path, encoded in payload.items():
        if not isinstance(raw_path, str) or not isinstance(encoded, str):
            raise TypeError("Backup artifact entries must be path/text pairs")
        if len(encoded) > (_MAX_BACKUP_ARTIFACT_BYTES * 4) // 3 + _BASE64_SLACK:
            raise ValueError(f"Backup artifact is too large: {raw_path}")
        if not _valid_artifact_path(raw_path):
            raise ValueError(f"Backup contains an invalid artifact path: {raw_path}")
        data = _decode_artifact(encoded, raw_path)
        total_bytes += len(data)
        if total_bytes > _MAX_BACKUP_ARTIFACTS_BYTES:
            raise ValueError("Backup artifacts exceed the total size limit")
        files[raw_path] = data
    return files


def _normalise_notifications(
    raw: Any,
    current_notifications: NotificationConfig | None,
) -> NotificationConfig:
    """Validate backup notification settings without requiring exported tokens."""
    if not isinstance(raw, dict):
        raise TypeError("Backup notifications must be an object")
    notification_input = {
        key: value
        for key, value in raw.items()
        if key in {"telegram_enabled", "telegram_bot_token", "telegram_chat_id", "events", "clear_telegram_token"}
    }
    if (
        "telegram_bot_token" not in notification_input
        and raw.get("telegram_bot_token_configured") is True
        and current_notifications is not None
        and current_notifications.telegram_bot_token
    ):
        notification_input["telegram_bot_token"] = current_notifications.telegram_bot_token
    return update_notification_config(NotificationConfig(), notification_input)


def _normalise_alerts(alerts_raw: Any) -> list[dict[str, Any]]:
    """Validate and construct alert records from a backup payload."""
    if not isinstance(alerts_raw, list):
        raise TypeError("Backup alerts must be a list")
    if len(alerts_raw) > MAX_ALERTS:
        raise ValueError(f"Backup contains more than {MAX_ALERTS} alerts")
    alerts: list[dict[str, Any]] = []
    for raw in alerts_raw:
        if not isinstance(raw, dict):
            raise TypeError("Backup alert entries must be objects")
        migrated = migrate_legacy_alert(raw) or raw
        clean = {
            key: migrated[key]
            for key in (
                "name", "kind", "target", "threshold", "enabled", "notify_telegram",
                "cooldown_seconds", "severity", "operator", "description",
            )
            if key in migrated
        }
        alerts.append(create_alert(clean, alerts))
    return alerts


def validate_backup(
    payload: Any,
    *,
    settings: Any,
    entries: list[dict[str, Any]],
    current_notifications: NotificationConfig | None = None,
) -> dict[str, Any]:
    """Validate an entire backup bundle before touching live state."""
    if not isinstance(payload, dict):
        raise TypeError("Backup payload must be an object")
    if payload.get("format") != BACKUP_FORMAT or payload.get("version") != BACKUP_VERSION:
        raise ValueError("Unsupported backup format or version")
    preferences_raw = payload.get("preferences", {})
    if not isinstance(preferences_raw, dict):
        raise TypeError("Backup preferences must be an object")
    preferences = update_preferences(
        default_preferences(run_timeout=settings.run_timeout),
        migrate_preferences_payload(preferences_raw),
    )
    alerts = _normalise_alerts(payload.get("alerts", []))
    notifications = _normalise_notifications(
        payload.get("notifications", {}),
        current_notifications,
    )
    thirdparty_raw = payload.get("thirdparty", {"tools": [], "default_timeout": _DEFAULT_THIRDPARTY_TIMEOUT})
    if not isinstance(thirdparty_raw, dict):
        raise TypeError("Backup thirdparty must be an object")
    thirdparty_tools, thirdparty_timeout = validate_editor_payload({
        "tools": thirdparty_raw.get("tools", []),
        "default_timeout": thirdparty_raw.get("default_timeout", _DEFAULT_THIRDPARTY_TIMEOUT),
    })
    pipelines, id_map = _normalise_pipelines(payload.get("pipelines", []), entries)
    return {
        "preferences": preferences,
        "pipelines": pipelines,
        "pipeline_versions": _normalise_versions(payload.get("pipeline_versions", {}), id_map, entries),
        "widgets": _normalise_widgets(payload.get("widgets", []), entries),
        "alerts": alerts,
        "notifications": notifications,
        "tokens": _normalise_tokens(payload.get("tokens", [])),
        "thirdparty": {"tools": thirdparty_tools, "default_timeout": thirdparty_timeout},
        "pipeline_runs": _normalise_runs(payload.get("pipeline_runs", [])),
        "artifacts": _normalise_artifacts(payload.get("artifacts", {})),
    }


def _backup_state_paths(settings: Any, config_file: str | Path | None) -> list[Path]:
    """Return every file replaced by a backup restore."""
    paths = [
        preferences_path(settings.log_file),
        Path(settings.pipelines_file).expanduser(),
        versions_path(settings.pipelines_file),
        runs_path(settings.pipelines_file),
        storage_key_path(settings.pipelines_file),
        monitoring_path(settings.log_file),
        alerts_path(settings.log_file),
        notifications_path(settings.log_file),
        tokens_path(settings.log_file),
    ]
    if config_file is not None:
        paths.append(Path(config_file).expanduser())
    return paths


def _read_snapshot(path: Path) -> bytes | None:
    """Read a file for rollback, returning ``None`` when it does not exist."""
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def _restore_snapshot(path: Path, content: bytes | None) -> None:
    """Restore one file snapshot, removing files created by the failed import."""
    if content is None:
        path.unlink(missing_ok=True)
        return
    atomic_write_text(path, content.decode("utf-8"), mode=_PRIVATE_FILE_MODE)


def _read_artifacts_snapshot(root: Path) -> dict[str, bytes]:
    """Read persisted artifact files so a failed restore can roll them back."""
    if not root.is_dir():
        return {}
    return {
        item.relative_to(root).as_posix(): item.read_bytes()
        for item in sorted(root.rglob("*"))
        if item.is_file() and not item.is_symlink()
    }


def _restore_artifacts_snapshot(root: Path, snapshot: dict[str, bytes]) -> None:
    """Replace the artifact directory with its pre-restore contents."""
    if root.exists():
        shutil.rmtree(root)
    for relative, content in snapshot.items():
        atomic_write_text(root / relative, content.decode("utf-8"), mode=_PRIVATE_FILE_MODE)


def _write_backup_state(
    validated: dict[str, Any],
    *,
    settings: Any,
    config_file: str | Path | None,
    encrypt: bool,
) -> None:
    """Write every validated backup section to the live dashboard stores."""
    save_preferences(validated["preferences"], preferences_path(settings.log_file))
    save_pipelines(validated["pipelines"], settings.pipelines_file, encrypt=encrypt)
    save_version_store(validated["pipeline_versions"], settings.pipelines_file, encrypt=encrypt)
    save_runs(validated["pipeline_runs"], settings.pipelines_file, encrypt=encrypt)
    save_widgets(validated["widgets"], monitoring_path(settings.log_file))
    save_alerts(validated["alerts"], alerts_path(settings.log_file))
    save_notification_config(validated["notifications"], notifications_path(settings.log_file))
    save_tokens(validated["tokens"], tokens_path(settings.log_file))
    if validated["thirdparty"]["tools"] or config_file is not None:
        save_editor_payload(validated["thirdparty"], config_path=config_file)
    root = artifacts_dir(settings.pipelines_file)
    if root.exists():
        shutil.rmtree(root)
    key = load_storage_key(storage_key_path(settings.pipelines_file), create=True) if encrypt else None
    for raw_path, data in validated["artifacts"].items():
        run_id, name = raw_path.split("/")
        encoded = encode_storage_bytes(
            data,
            key=key,
            aad=f"artifact:{run_id}:{name}",
            encrypted=encrypt,
        )
        atomic_write_text(root / run_id / name, encoded.decode("utf-8"), mode=_PRIVATE_FILE_MODE)


def persist_backup(validated: dict[str, Any], *, settings: Any, config_file: str | Path | None = None) -> None:
    """Persist a validated backup bundle, rolling back on mid-write failure."""
    encrypt = bool(validated["preferences"].encrypt_pipelines)
    file_snapshot = {
        path: _read_snapshot(path) for path in _backup_state_paths(settings, config_file)
    }
    root = artifacts_dir(settings.pipelines_file)
    artifact_snapshot = _read_artifacts_snapshot(root)
    try:
        _write_backup_state(
            validated,
            settings=settings,
            config_file=config_file,
            encrypt=encrypt,
        )
    except BaseException:
        for path, content in file_snapshot.items():
            _restore_snapshot(path, content)
        _restore_artifacts_snapshot(root, artifact_snapshot)
        raise
