"""Portable export and validated import of dashboard state and pipelines."""

from __future__ import annotations

import copy
import re
from typing import TYPE_CHECKING, Any

from nadzoring import __version__
from nadzoring.history import utc_now
from nadzoring.pipeline.schema import MAX_PIPELINES, normalise_pipeline
from nadzoring.pipeline.store import (
    MAX_VERSIONS,
    clear_artifacts,
    export_artifacts,
    import_artifacts,
    load_all_runs,
    load_all_versions,
    load_pipelines,
    pipelines_path,
    save_pipelines,
    save_runs,
    save_versions,
    validate_artifacts,
)
from nadzoring.web.alerts import (
    MAX_ALERTS,
    AlertRule,
    alerts_path,
    load_rules,
    parse_rule_records,
    save_rules,
)
from nadzoring.web.catalog import catalog_index
from nadzoring.web.preferences import (
    DashboardPreferences,
    default_preferences,
    preferences_path,
    save_preferences,
    update_preferences,
)
from nadzoring.web.widgets import (
    MAX_WIDGETS,
    MonitoringWidget,
    load_widgets,
    monitoring_path,
    parse_widget_records,
    save_widgets,
)

if TYPE_CHECKING:
    from nadzoring.web.server import WebSettings

BACKUP_FORMAT: str = "nadzoring-backup"
BACKUP_VERSION: int = 1
MAX_IMPORT_RUNS: int = 5000
MAX_IMPORT_ARTIFACTS: int = 10000
MAX_ARTIFACT_CHARS: int = 2_000_000
_PIPELINE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_TOP_LEVEL_FIELDS: frozenset[str] = frozenset({
    "format",
    "version",
    "exported_at",
    "app_version",
    "preferences",
    "pipelines",
    "pipeline_versions",
    "pipeline_runs",
    "pipeline_artifacts",
    "widgets",
    "alerts",
})


def export_backup(
    settings: WebSettings,
    preferences: DashboardPreferences,
    *,
    entries: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build a portable snapshot of dashboard settings and data."""
    pipeline_store = settings.pipelines_file
    return {
        "format": BACKUP_FORMAT,
        "version": BACKUP_VERSION,
        "exported_at": utc_now(),
        "app_version": __version__,
        "preferences": preferences.to_dict(),
        "pipelines": load_pipelines(pipeline_store),
        "pipeline_versions": load_all_versions(pipeline_store),
        "pipeline_runs": load_all_runs(pipeline_store),
        "pipeline_artifacts": export_artifacts(pipeline_store),
        "widgets": [widget.to_dict() for widget in load_widgets(monitoring_path(settings.log_file), entries=entries)],
        "alerts": [rule.to_dict() for rule in load_rules(alerts_path(settings.log_file))],
    }


def _validated_pipeline(raw: Any, index: dict[str, dict[str, Any]], position: int, now: str) -> dict[str, Any]:
    """Validate one imported pipeline record."""
    if not isinstance(raw, dict):
        raise TypeError(f"Pipeline {position} must be an object")
    pipeline_id = raw.get("id")
    if not isinstance(pipeline_id, str) or not _PIPELINE_ID_RE.fullmatch(pipeline_id):
        raise ValueError(f"Pipeline {position} has an invalid id")
    normalised = normalise_pipeline(raw, index)
    created = str(raw.get("created") or now)
    updated = str(raw.get("updated") or created)
    return {"id": pipeline_id, **normalised, "created": created, "updated": updated}


def _validated_version(raw: Any, index: dict[str, dict[str, Any]], position: int) -> dict[str, Any]:
    """Validate one imported pipeline version snapshot."""
    if not isinstance(raw, dict):
        raise TypeError(f"Pipeline version {position} must be an object")
    pipeline_id = raw.get("pipeline_id")
    version = raw.get("version")
    snapshot = raw.get("snapshot")
    if not isinstance(pipeline_id, str) or not _PIPELINE_ID_RE.fullmatch(pipeline_id):
        raise ValueError(f"Pipeline version {position} has an invalid pipeline_id")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise ValueError(f"Pipeline version {position} must have a positive integer version")
    if not isinstance(snapshot, dict):
        raise TypeError(f"Pipeline version {position} snapshot must be an object")
    snapshot_id = snapshot.get("id")
    if snapshot_id is not None and snapshot_id != pipeline_id:
        raise ValueError(f"Pipeline version {position} snapshot id does not match pipeline_id")
    normalised = normalise_pipeline(snapshot, index)
    stored_snapshot = {
        "id": pipeline_id,
        **normalised,
        "created": str(snapshot.get("created") or raw.get("created") or ""),
        "updated": str(snapshot.get("updated") or raw.get("created") or ""),
    }
    return {
        "pipeline_id": pipeline_id,
        "version": version,
        "label": str(raw.get("label") or ""),
        "created": str(raw.get("created") or ""),
        "snapshot": stored_snapshot,
    }


def _validated_run(raw: Any, position: int) -> dict[str, Any]:
    """Validate one imported pipeline run record."""
    if not isinstance(raw, dict):
        raise TypeError(f"Pipeline run {position} must be an object")
    run_id = raw.get("run_id") or raw.get("id")
    if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id):
        raise ValueError(f"Pipeline run {position} has an invalid run id")
    record = copy.deepcopy(raw)
    record["id"] = run_id
    record["run_id"] = run_id
    return record


def _trim_versions(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep at most MAX_VERSIONS newest snapshots per pipeline."""
    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in sorted(records, key=lambda value: (str(value["pipeline_id"]), -int(value["version"]))):
        bucket = grouped.setdefault(str(item["pipeline_id"]), [])
        if len(bucket) < MAX_VERSIONS:
            bucket.append(item)
    return [item for bucket in grouped.values() for item in bucket]


def _merge_by_id(existing: list[Any], imported: list[Any]) -> list[Any]:
    """Merge records by id, replacing existing records in place."""
    merged = {item.id: item for item in existing}
    for item in imported:
        merged[item.id] = item
    return list(merged.values())


def _validated_artifact_records(raw: Any) -> list[dict[str, str]]:
    """Validate imported artifact payloads and enforce bounded sizes."""
    items = validate_artifacts(raw)
    for item in items:
        if len(item["content"]) > MAX_ARTIFACT_CHARS:
            raise ValueError("Artifact content is too large")
    return items


def import_backup(
    settings: WebSettings,
    payload: Any,
    *,
    current_preferences: DashboardPreferences,
    mode: str = "merge",
    entries: list[dict[str, Any]] | None = None,
    now: str | None = None,
) -> tuple[DashboardPreferences, dict[str, int]]:
    """Validate and import a dashboard backup snapshot.

    All sections are validated before any file is written.

    Args:
        settings: Runtime dashboard paths.
        payload: Parsed backup document.
        current_preferences: Existing preferences used as the merge base.
        mode: ``merge`` keeps existing records, ``replace`` replaces stores.
        entries: Optional catalog entries used to validate pipeline commands.
        now: Optional timestamp for newly created records.

    Returns:
        Updated preferences and imported object counters.

    Raises:
        TypeError: When a section or record has an invalid type.
        ValueError: When the document is malformed or a limit is exceeded.
    """
    if not isinstance(payload, dict):
        raise TypeError("'backup' must be an object")
    if payload.get("format") != BACKUP_FORMAT:
        raise ValueError(f"Unsupported backup format: {payload.get('format')!r}")
    if payload.get("version") != BACKUP_VERSION:
        raise ValueError(f"Unsupported backup version: {payload.get('version')!r}")
    if mode not in {"merge", "replace"}:
        raise ValueError("mode must be merge or replace")
    unknown = set(payload) - _TOP_LEVEL_FIELDS
    if unknown:
        raise ValueError(f"Unknown backup field: {sorted(unknown)[0]}")
    if now is None:
        now = utc_now()
    index = catalog_index(entries)
    raw_prefs = payload.get("preferences", {})
    if not isinstance(raw_prefs, dict):
        raise TypeError("'preferences' must be an object")
    base_preferences = (
        current_preferences
        if mode == "merge"
        else default_preferences(run_timeout=current_preferences.run_timeout)
    )
    updated_preferences = update_preferences(base_preferences, raw_prefs)

    raw_pipelines = payload.get("pipelines", [])
    if not isinstance(raw_pipelines, list):
        raise TypeError("'pipelines' must be a list")
    if len(raw_pipelines) > MAX_PIPELINES:
        raise ValueError(f"At most {MAX_PIPELINES} pipelines can be imported")
    imported_pipelines = [
        _validated_pipeline(item, index, position, now)
        for position, item in enumerate(raw_pipelines, start=1)
    ]
    pipeline_ids = [item["id"] for item in imported_pipelines]
    if len(set(pipeline_ids)) != len(pipeline_ids):
        raise ValueError("Duplicate pipeline id in backup")
    existing_pipelines = load_pipelines(settings.pipelines_file)
    if mode == "replace":
        combined_pipelines = imported_pipelines
    else:
        by_id = {item["id"]: item for item in existing_pipelines}
        for item in imported_pipelines:
            by_id[item["id"]] = item
        combined_pipelines = list(by_id.values())
    if len(combined_pipelines) > MAX_PIPELINES:
        raise ValueError(f"Pipeline limit of {MAX_PIPELINES} reached after import")

    raw_versions = payload.get("pipeline_versions", [])
    if not isinstance(raw_versions, list):
        raise TypeError("'pipeline_versions' must be a list")
    if len(raw_versions) > MAX_PIPELINES * MAX_VERSIONS:
        raise ValueError("Too many pipeline versions in backup")
    imported_versions = [
        _validated_version(item, index, position)
        for position, item in enumerate(raw_versions, start=1)
    ]
    version_keys = [(item["pipeline_id"], item["version"]) for item in imported_versions]
    if len(set(version_keys)) != len(version_keys):
        raise ValueError("Duplicate pipeline version in backup")
    existing_versions = load_all_versions(settings.pipelines_file)
    combined_versions = _trim_versions(
        imported_versions if mode == "replace" else [*existing_versions, *imported_versions],
    )

    raw_runs = payload.get("pipeline_runs", [])
    if not isinstance(raw_runs, list):
        raise TypeError("'pipeline_runs' must be a list")
    if len(raw_runs) > MAX_IMPORT_RUNS:
        raise ValueError("Too many pipeline runs in backup")
    imported_runs = [_validated_run(item, position) for position, item in enumerate(raw_runs, start=1)]
    run_ids = [item["run_id"] for item in imported_runs]
    if len(set(run_ids)) != len(run_ids):
        raise ValueError("Duplicate pipeline run id in backup")
    existing_runs = load_all_runs(settings.pipelines_file)
    if mode == "replace":
        combined_runs = imported_runs
    else:
        by_run = {str(item.get("run_id") or item.get("id") or ""): item for item in existing_runs}
        for item in imported_runs:
            by_run[item["run_id"]] = item
        combined_runs = list(by_run.values())
    if len(combined_runs) > MAX_IMPORT_RUNS:
        raise ValueError("Too many pipeline runs after import")

    raw_artifacts = payload.get("pipeline_artifacts", [])
    if not isinstance(raw_artifacts, list):
        raise TypeError("'pipeline_artifacts' must be a list")
    if len(raw_artifacts) > MAX_IMPORT_ARTIFACTS:
        raise ValueError("Too many pipeline artifacts in backup")
    validated_artifacts = _validated_artifact_records(raw_artifacts)

    raw_widgets = payload.get("widgets", [])
    imported_widgets = parse_widget_records(raw_widgets, entries=entries)
    existing_widgets = load_widgets(monitoring_path(settings.log_file), entries=entries)
    if mode == "replace":
        combined_widgets: list[MonitoringWidget] = imported_widgets
    else:
        combined_widgets = _merge_by_id(existing_widgets, imported_widgets)
    if len(combined_widgets) > MAX_WIDGETS:
        raise ValueError(f"At most {MAX_WIDGETS} monitoring widgets are supported")

    raw_alerts = payload.get("alerts", [])
    imported_alerts: list[AlertRule] = parse_rule_records(raw_alerts)
    existing_alerts = load_rules(alerts_path(settings.log_file))
    if mode == "replace":
        combined_alerts = imported_alerts
    else:
        combined_alerts = _merge_by_id(existing_alerts, imported_alerts)
    if len(combined_alerts) > MAX_ALERTS:
        raise ValueError(f"At most {MAX_ALERTS} alert rules are supported")

    save_pipelines(combined_pipelines, settings.pipelines_file)
    save_versions(_trim_versions(combined_versions), settings.pipelines_file)
    save_runs(combined_runs, settings.pipelines_file)
    if mode == "replace":
        clear_artifacts(settings.pipelines_file)
    imported_artifact_count = import_artifacts(settings.pipelines_file, validated_artifacts)
    save_widgets(combined_widgets, monitoring_path(settings.log_file))
    save_rules(combined_alerts, alerts_path(settings.log_file))
    save_preferences(updated_preferences, preferences_path(settings.log_file))
    return updated_preferences, {
        "pipelines": len(combined_pipelines),
        "pipeline_versions": len(combined_versions),
        "pipeline_runs": len(combined_runs),
        "pipeline_artifacts": imported_artifact_count,
        "widgets": len(combined_widgets),
        "alerts": len(combined_alerts),
    }
