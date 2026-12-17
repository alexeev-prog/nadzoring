"""Persistent pipeline records, run history and artifact storage."""

from __future__ import annotations

import json
import re
import uuid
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
