"""Persistent pipeline records, run history and artifact storage."""

from __future__ import annotations

import copy
import json
import re
import shutil
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from nadzoring.config import default_history_path
from nadzoring.history import utc_now
from nadzoring.logger import get_logger
from nadzoring.pipeline.files import dump_pipeline_document
from nadzoring.pipeline.schema import (
    MAX_PIPELINES,
    MAX_STEPS,
    export_pipeline_document,
    normalise_pipeline,
)
from nadzoring.utils.storage import atomic_write_json, atomic_write_text

logger = get_logger(__name__)

MAX_RUNS: int = 100
MAX_VERSIONS: int = 50
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_ARTIFACT_FILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,96}$")


def pipelines_path(path: str | Path | None = None) -> Path:
    """Resolve the pipelines store path.

    Args:
        path: Explicit path or ``None`` for the default state directory.

    Returns:
        Path to ``pipelines.json``.
    """
    if path is not None:
        return Path(path).expanduser()
    return default_history_path().parent / "pipelines.json"


def _load_json(path: Path, *, run_records: bool = False) -> list[dict[str, Any]]:
    """Read records, returning an empty list for missing or invalid files."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        logger.warning("Cannot read pipelines %s: %s", path, exc)
        return []
    if not isinstance(raw, list):
        return []
    if run_records:
        return [
            item
            for item in raw
            if isinstance(item, dict) and isinstance(item.get("run_id") or item.get("id"), str)
        ]
    return [item for item in raw if isinstance(item, dict) and isinstance(item.get("id"), str)]


def load_pipelines(path: str | Path | None = None) -> list[dict[str, Any]]:
    """Load all stored pipelines.

    Args:
        path: Explicit store path or ``None``.

    Returns:
        List of pipeline dictionaries.
    """
    return _load_json(pipelines_path(path))


def save_pipelines(pipelines: list[dict[str, Any]], path: str | Path | None = None) -> Path:
    """Persist the pipeline list atomically.

    Args:
        pipelines: Pipelines to write.
        path: Explicit store path or ``None``.

    Returns:
        Path that was written.
    """
    return atomic_write_json(pipelines_path(path), pipelines)


def create_pipeline(
    payload: dict[str, Any],
    *,
    index: dict[str, dict[str, Any]],
    path: str | Path | None = None,
    max_pipelines: int = MAX_PIPELINES,
    max_steps: int = MAX_STEPS,
) -> dict[str, Any]:
    """Create and persist a pipeline.

    Args:
        payload: User-supplied pipeline definition.
        index: Catalog entries keyed by command id.
        path: Optional store path.
        max_pipelines: Maximum stored pipeline count.
        max_steps: Maximum step count.

    Returns:
        Stored pipeline record.

    Raises:
        TypeError: When payload shape is invalid.
        ValueError: When validation fails or the store is full.
    """
    if not isinstance(payload, dict):
        raise TypeError("Pipeline payload must be an object")
    pipelines = load_pipelines(path)
    if len(pipelines) >= max_pipelines:
        raise ValueError(f"Pipeline limit of {max_pipelines} reached")
    normalised = normalise_pipeline(payload, index, max_steps=max_steps)
    now = utc_now()
    pipeline = {
        "id": uuid.uuid4().hex[:12],
        **normalised,
        "created": now,
        "updated": now,
    }
    pipelines.append(pipeline)
    save_pipelines(pipelines, path)
    _record_version(pipeline, path, label="Created")
    return pipeline


def update_pipeline(
    pipeline_id: str,
    payload: dict[str, Any],
    *,
    index: dict[str, dict[str, Any]],
    path: str | Path | None = None,
    max_steps: int = MAX_STEPS,
) -> dict[str, Any] | None:
    """Update an existing pipeline.

    Args:
        pipeline_id: Pipeline identifier.
        payload: Replacement pipeline definition.
        index: Catalog entries keyed by command id.
        path: Optional store path.
        max_steps: Maximum step count.

    Returns:
        Updated pipeline, or ``None`` when not found.

    Raises:
        TypeError: When payload shape is invalid.
        ValueError: When validation fails.
    """
    if not isinstance(payload, dict):
        raise TypeError("Pipeline payload must be an object")
    pipelines = load_pipelines(path)
    target = next((item for item in pipelines if item.get("id") == pipeline_id), None)
    if target is None:
        return None
    normalised = normalise_pipeline(payload, index, max_steps=max_steps)
    target.update(normalised)
    target["updated"] = utc_now()
    save_pipelines(pipelines, path)
    _record_version(target, path, label="Updated")
    return target


def delete_pipeline(pipeline_id: str, *, path: str | Path | None = None) -> bool:
    """Delete a pipeline by id.

    Args:
        pipeline_id: Pipeline identifier.
        path: Optional store path.

    Returns:
        ``True`` when a record was removed.
    """
    pipelines = load_pipelines(path)
    remaining = [item for item in pipelines if item.get("id") != pipeline_id]
    if len(remaining) == len(pipelines):
        return False
    save_pipelines(remaining, path)
    versions = load_all_versions(path)
    filtered = [item for item in versions if item.get("pipeline_id") != pipeline_id]
    if len(filtered) != len(versions):
        save_versions(filtered, path)
    return True


def find_pipeline(pipelines: list[dict[str, Any]], identifier: str) -> dict[str, Any] | None:
    """Find a pipeline by id first, then by exact name.

    Args:
        pipelines: Stored pipelines.
        identifier: Pipeline id or name.

    Returns:
        Matching record or ``None``.
    """
    by_id = next((item for item in pipelines if item.get("id") == identifier), None)
    if by_id is not None:
        return by_id
    return next((item for item in pipelines if item.get("name") == identifier), None)


def export_pipeline_text(pipeline: dict[str, Any], *, fmt: str = "yaml") -> str:
    """Export a stored pipeline as a portable configuration document.

    Args:
        pipeline: Stored pipeline record.
        fmt: Serialisation format.

    Returns:
        Serialised configuration text.
    """
    return dump_pipeline_document(export_pipeline_document(pipeline), fmt=fmt)


def runs_path(path: str | Path | None = None) -> Path:
    """Resolve the pipeline run history store path.

    Args:
        path: Explicit pipeline store path or ``None``.

    Returns:
        Path to ``pipeline-runs.json`` alongside the pipeline store.
    """
    return pipelines_path(path).parent / "pipeline-runs.json"


def load_runs(path: str | Path | None = None, *, limit: int = MAX_RUNS) -> list[dict[str, Any]]:
    """Load recent pipeline runs, newest first.

    Args:
        path: Explicit pipeline store path or ``None``.
        limit: Maximum records to return.

    Returns:
        Stored run records.
    """
    records = _load_json(runs_path(path), run_records=True)
    return records[: max(1, limit)]


def append_run(path: str | Path | None, run: dict[str, Any], *, limit: int = MAX_RUNS) -> dict[str, Any]:
    """Persist a pipeline run record, keeping a bounded history.

    Args:
        path: Explicit pipeline store path or ``None``.
        run: Run record to store.
        limit: Maximum retained records.

    Returns:
        The stored record.
    """
    records = _load_json(runs_path(path), run_records=True)
    updated = [run, *records][: max(1, limit)]
    atomic_write_json(runs_path(path), updated)
    return run


def artifacts_dir(path: str | Path | None = None) -> Path:
    """Return the directory containing persisted pipeline run artifacts.

    Args:
        path: Explicit pipeline store path or ``None``.

    Returns:
        Artifacts directory path.
    """
    return pipelines_path(path).parent / "pipeline-artifacts"


def _safe_run_id(run_id: str) -> str:
    """Validate a run identifier used as a directory name."""
    if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id):
        raise ValueError("Invalid pipeline run id")
    return run_id


def _safe_artifact_name(name: str) -> str:
    """Validate an artifact filename."""
    if (
        not isinstance(name, str)
        or not _ARTIFACT_FILE_RE.fullmatch(name)
        or ".." in name
    ):
        raise ValueError("Invalid artifact name")
    return name


def save_run_artifacts(
    path: str | Path | None,
    run_id: str,
    artifacts: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Persist artifact contents and return metadata without inline content.

    Args:
        path: Explicit pipeline store path or ``None``.
        run_id: Pipeline run identifier.
        artifacts: Artifact entries from the pipeline engine.

    Returns:
        Artifact metadata records safe to store in the run history.

    Raises:
        ValueError: When a run id or artifact name is unsafe.
    """
    safe_run = _safe_run_id(run_id)
    directory = artifacts_dir(path) / safe_run
    metadata: list[dict[str, Any]] = []
    for artifact in artifacts:
        if not isinstance(artifact, dict):
            continue
        name = _safe_artifact_name(str(artifact.get("name") or ""))
        content = str(artifact.get("content") or "")
        atomic_write_text(directory / name, content, mode=0o600)
        metadata.append({
            "name": name,
            "step_id": str(artifact.get("step_id") or ""),
            "stage": str(artifact.get("stage") or ""),
            "content_type": str(artifact.get("content_type") or "text/plain; charset=utf-8"),
            "size": len(content.encode("utf-8")),
            "truncated": bool(artifact.get("truncated")),
        })
    return metadata


def artifact_path(path: str | Path | None, run_id: str, name: str) -> Path:
    """Resolve a persisted artifact file safely.

    Args:
        path: Explicit pipeline store path or ``None``.
        run_id: Pipeline run identifier.
        name: Artifact name.

    Returns:
        Path inside the artifacts directory.

    Raises:
        ValueError: When the run id or artifact name is unsafe.
    """
    safe_run = _safe_run_id(run_id)
    safe_name = _safe_artifact_name(name)
    return artifacts_dir(path) / safe_run / safe_name


def versions_path(path: str | Path | None = None) -> Path:
    """Resolve the pipeline-version history store path.

    Args:
        path: Explicit pipeline store path or ``None``.

    Returns:
        Path to ``pipeline-versions.json`` alongside the pipeline store.
    """
    return pipelines_path(path).parent / "pipeline-versions.json"


def load_all_versions(path: str | Path | None = None) -> list[dict[str, Any]]:
    """Load all stored pipeline versions, newest first per pipeline.

    Args:
        path: Explicit pipeline store path or ``None``.

    Returns:
        Valid version records.
    """
    destination = versions_path(path)
    try:
        raw = json.loads(destination.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        logger.warning("Cannot read pipeline versions %s: %s", destination, exc)
        return []
    if not isinstance(raw, list):
        return []
    records: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        pipeline_id = item.get("pipeline_id")
        version = item.get("version")
        snapshot = item.get("snapshot")
        if not isinstance(pipeline_id, str) or not pipeline_id or not isinstance(snapshot, dict):
            continue
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            continue
        records.append({
            "pipeline_id": pipeline_id,
            "version": version,
            "label": str(item.get("label") or ""),
            "created": str(item.get("created") or ""),
            "snapshot": copy.deepcopy(snapshot),
        })
    return records


def save_versions(versions: list[dict[str, Any]], path: str | Path | None = None) -> Path:
    """Atomically persist pipeline version snapshots.

    Args:
        versions: Version records to write.
        path: Explicit pipeline store path or ``None``.

    Returns:
        Path that was written.
    """
    return atomic_write_json(versions_path(path), versions, mode=0o600)


def load_versions(path: str | Path | None = None, pipeline_id: str | None = None) -> list[dict[str, Any]]:
    """Load version records, optionally filtered to one pipeline.

    Args:
        path: Explicit pipeline store path or ``None``.
        pipeline_id: Optional pipeline identifier filter.

    Returns:
        Version records ordered newest first.
    """
    records = load_all_versions(path)
    if pipeline_id is not None:
        records = [item for item in records if item["pipeline_id"] == pipeline_id]
    return sorted(records, key=lambda item: item["version"], reverse=True)


def get_version(path: str | Path | None, pipeline_id: str, version: int) -> dict[str, Any] | None:
    """Return one version record by pipeline id and version number."""
    return next(
        (item for item in load_versions(path, pipeline_id) if item["version"] == version),
        None,
    )


def _record_version(pipeline: dict[str, Any], path: str | Path | None, *, label: str = "") -> dict[str, Any]:
    """Append a bounded snapshot of a pipeline to its version history."""
    versions = load_all_versions(path)
    existing = [item for item in versions if item["pipeline_id"] == pipeline.get("id")]
    next_version = max((item["version"] for item in existing), default=0) + 1
    record = {
        "pipeline_id": str(pipeline.get("id") or ""),
        "version": next_version,
        "label": label,
        "created": str(pipeline.get("updated") or utc_now()),
        "snapshot": copy.deepcopy(pipeline),
    }
    combined = [record, *versions]
    kept: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    for item in combined:
        pipeline_key = str(item.get("pipeline_id") or "")
        count = counts.get(pipeline_key, 0)
        if count < MAX_VERSIONS:
            kept.append(item)
            counts[pipeline_key] = count + 1
    save_versions(kept, path)
    return record


def load_all_runs(path: str | Path | None = None) -> list[dict[str, Any]]:
    """Load all pipeline run records without applying a history limit."""
    return _load_json(runs_path(path), run_records=True)


def save_runs(runs: list[dict[str, Any]], path: str | Path | None = None) -> Path:
    """Atomically persist pipeline run records."""
    return atomic_write_json(runs_path(path), runs)


def prune_runs(
    path: str | Path | None = None,
    *,
    keep: int = MAX_RUNS,
    artifact_days: int = 30,
    now: datetime | None = None,
) -> dict[str, int]:
    """Apply run-history and artifact retention policies.

    Args:
        path: Explicit pipeline store path or ``None``.
        keep: Maximum retained run records (newest first).
        artifact_days: Delete artifact directories older than this many days.
        now: Optional current time, mainly for deterministic tests.

    Returns:
        Counts of removed run records and artifact directories.
    """
    records = load_all_runs(path)
    kept = records[: max(1, keep)]
    removed_runs = len(records) - len(kept)
    if removed_runs:
        save_runs(kept, path)
    retained_ids = {
        str(item.get("run_id") or item.get("id") or "")
        for item in kept
        if isinstance(item, dict)
    }
    root = artifacts_dir(path)
    removed_artifacts = 0
    if root.is_dir():
        current = now or datetime.now(UTC)
        if current.tzinfo is None:
            current = current.replace(tzinfo=UTC)
        cutoff = current - timedelta(days=max(1, artifact_days))
        for child in root.iterdir():
            if not child.is_dir() or not _RUN_ID_RE.fullmatch(child.name):
                continue
            try:
                modified = datetime.fromtimestamp(child.stat().st_mtime, tz=UTC)
            except OSError:
                continue
            if child.name in retained_ids and modified >= cutoff:
                continue
            shutil.rmtree(child, ignore_errors=True)
            removed_artifacts += 1
    return {"runs_removed": removed_runs, "artifacts_removed": removed_artifacts}


def export_artifacts(path: str | Path | None = None) -> list[dict[str, str]]:
    """Read persisted artifact files into portable text records."""
    root = artifacts_dir(path)
    if not root.is_dir():
        return []
    exported: list[dict[str, str]] = []
    for run_dir in sorted(root.iterdir()):
        if not run_dir.is_dir() or not _RUN_ID_RE.fullmatch(run_dir.name):
            continue
        for artifact in sorted(run_dir.iterdir()):
            if not artifact.is_file() or not _ARTIFACT_FILE_RE.fullmatch(artifact.name):
                continue
            try:
                content = artifact.read_text(encoding="utf-8")
            except OSError:
                continue
            exported.append({
                "run_id": run_dir.name,
                "name": artifact.name,
                "content": content,
            })
    return exported


def validate_artifacts(items: Any) -> list[dict[str, str]]:
    """Validate portable artifact records without writing them."""
    if not isinstance(items, list):
        raise TypeError("'artifacts' must be a list")
    validated: list[dict[str, str]] = []
    for item in items:
        if not isinstance(item, dict):
            raise TypeError("artifact record must be an object")
        run_id = _safe_run_id(item.get("run_id"))
        name = _safe_artifact_name(item.get("name"))
        content = item.get("content")
        if not isinstance(content, str):
            raise TypeError("artifact content must be a string")
        validated.append({"run_id": run_id, "name": name, "content": content})
    return validated


def import_artifacts(path: str | Path | None, items: Any) -> int:
    """Validate and write portable artifact records into the store."""
    validated = validate_artifacts(items)
    for item in validated:
        atomic_write_text(artifacts_dir(path) / item["run_id"] / item["name"], item["content"], mode=0o600)
    return len(validated)


def clear_artifacts(path: str | Path | None = None) -> int:
    """Remove every persisted artifact directory from the store."""
    root = artifacts_dir(path)
    if not root.is_dir():
        return 0
    removed = 0
    for child in root.iterdir():
        if child.is_dir() and _RUN_ID_RE.fullmatch(child.name):
            shutil.rmtree(child, ignore_errors=True)
            removed += 1
    return removed
