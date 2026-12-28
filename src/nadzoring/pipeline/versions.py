"""Version snapshots and structural diffs for stored pipelines."""

from __future__ import annotations

import copy
import difflib
import json
import operator
from pathlib import Path
from typing import Any

from nadzoring.history import utc_now
from nadzoring.logger import get_logger
from nadzoring.pipeline.schema import export_pipeline_document
from nadzoring.pipeline.store import pipelines_path
from nadzoring.security.at_rest import (
    StorageDataError,
    StorageEncryptionError,
    load_storage_json_auto,
    write_storage_json_auto,
)

logger = get_logger(__name__)

MAX_VERSIONS: int = 50
_PRIVATE_FILE_MODE: int = 0o600
_TOP_FIELDS: tuple[str, ...] = (
    "name",
    "description",
    "stop_on_error",
    "timeout",
    "runtime",
    "inputs",
    "variables",
)
_STEP_FIELDS: tuple[str, ...] = (
    "label",
    "command",
    "values",
    "condition",
    "runtime",
    "retries",
    "timeout",
    "continue_on_error",
    "matrix",
    "artifacts",
)


def _normalise_legacy_versions(raw: list[Any]) -> dict[str, list[dict[str, Any]]]:
    """Convert the legacy list-of-snapshots store into the current mapping."""
    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        pipeline_id = item.get("pipeline_id")
        version = item.get("version")
        snapshot = item.get("snapshot")
        if not isinstance(pipeline_id, str) or not pipeline_id:
            continue
        if isinstance(version, bool) or not isinstance(version, int) or version <= 0:
            continue
        if not isinstance(snapshot, dict):
            continue
        try:
            document = export_pipeline_document(snapshot)
        except (AttributeError, TypeError, ValueError):
            continue
        created = item.get("created")
        grouped.setdefault(pipeline_id, []).append({
            "version": version,
            "created_at": str(created) if isinstance(created, str) else "",
            "document": document,
        })
    result: dict[str, list[dict[str, Any]]] = {}
    for pipeline_id, records in grouped.items():
        records.sort(key=operator.itemgetter("version"))
        result[pipeline_id] = records[-MAX_VERSIONS:]
    return result


def _normalise_versions(raw: Any) -> dict[str, list[dict[str, Any]]]:
    """Filter a stored version payload into valid version records per pipeline."""
    if isinstance(raw, list):
        return _normalise_legacy_versions(raw)
    pipelines = raw.get("pipelines") if isinstance(raw, dict) else None
    if not isinstance(pipelines, dict):
        return {}
    result: dict[str, list[dict[str, Any]]] = {}
    for pipeline_id, records in pipelines.items():
        if not isinstance(pipeline_id, str) or not isinstance(records, list):
            continue
        valid = [
            item
            for item in records
            if (
                isinstance(item, dict)
                and isinstance(item.get("version"), int)
                and not isinstance(item.get("version"), bool)
                and isinstance(item.get("created_at"), str)
                and isinstance(item.get("document"), dict)
            )
        ]
        if valid:
            result[pipeline_id] = valid[-MAX_VERSIONS:]
    return result


def versions_path(path: str | Path | None = None) -> Path:
    """Return the pipeline versions store path alongside pipelines.json."""
    return pipelines_path(path).parent / "pipeline-versions.json"


def _load(
    path: str | Path | None,
    *,
    key: bytes | None = None,
    for_write: bool = False,
) -> dict[str, list[dict[str, Any]]]:
    destination = versions_path(path)
    try:
        raw = load_storage_json_auto(destination, key=key, aad="pipeline-versions")
    except FileNotFoundError:
        return {}
    except (StorageDataError, OSError, ValueError) as exc:
        if isinstance(exc, StorageEncryptionError) and not isinstance(exc, StorageDataError):
            raise
        if isinstance(exc, StorageDataError) and for_write:
            raise
        logger.warning("Cannot read pipeline versions %s: %s", destination, exc)
        return {}
    return _normalise_versions(raw)


def _load_for_write(
    path: str | Path | None,
    *,
    key: bytes | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Load versions for mutation, refusing to overwrite undecryptable data."""
    return _load(path, key=key, for_write=True)


def _save(
    store: dict[str, list[dict[str, Any]]],
    path: str | Path | None,
    *,
    key: bytes | None = None,
    encrypt: bool | None = None,
) -> None:
    write_storage_json_auto(
        versions_path(path),
        {"version": 1, "pipelines": store},
        key=key,
        encrypt=encrypt,
        aad="pipeline-versions",
        mode=_PRIVATE_FILE_MODE,
    )


def load_version_store(
    path: str | Path | None = None,
    *,
    key: bytes | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Return a deep copy of all stored pipeline version snapshots."""
    return copy.deepcopy(_load(path, key=key))


def save_version_store(
    store: dict[str, list[dict[str, Any]]],
    path: str | Path | None = None,
    *,
    key: bytes | None = None,
    encrypt: bool | None = None,
) -> None:
    """Replace the pipeline version store atomically."""
    _save(store, path, key=key, encrypt=encrypt)


def record_version(
    pipeline: dict[str, Any],
    path: str | Path | None = None,
    *,
    key: bytes | None = None,
    encrypt: bool | None = None,
) -> dict[str, Any]:
    """Append a snapshot for a stored pipeline, returning the new record."""
    pipeline_id = str(pipeline.get("id") or "")
    if not pipeline_id:
        raise ValueError("Pipeline id is required for versioning")
    store = _load_for_write(path, key=key)
    records = store.get(pipeline_id, [])
    version = max((int(item["version"]) for item in records), default=0) + 1
    record = {
        "version": version,
        "created_at": utc_now(),
        "document": copy.deepcopy(export_pipeline_document(pipeline)),
    }
    records.append(record)
    store[pipeline_id] = records[-MAX_VERSIONS:]
    _save(store, path, key=key, encrypt=encrypt)
    return record


def list_versions(
    pipeline_id: str,
    path: str | Path | None = None,
    *,
    key: bytes | None = None,
) -> list[dict[str, Any]]:
    """Return lightweight version summaries for a pipeline."""
    records = _load(path, key=key).get(pipeline_id, [])
    return [
        {
            "version": item["version"],
            "created_at": item["created_at"],
            "name": item["document"].get("name", ""),
            "steps": sum(
                len(stage.get("steps") or [])
                for stage in item["document"].get("stages") or []
                if isinstance(stage, dict)
            ),
        }
        for item in records
    ]


def get_version(
    pipeline_id: str,
    version: int,
    path: str | Path | None = None,
    *,
    key: bytes | None = None,
) -> dict[str, Any] | None:
    """Return one stored version record, or ``None`` when missing."""
    return next(
        (item for item in _load(path, key=key).get(pipeline_id, []) if item["version"] == version),
        None,
    )


def delete_versions(
    pipeline_id: str,
    path: str | Path | None = None,
    *,
    key: bytes | None = None,
    encrypt: bool | None = None,
) -> bool:
    """Delete all version snapshots for a pipeline."""
    store = _load_for_write(path, key=key)
    if pipeline_id not in store:
        return False
    store.pop(pipeline_id)
    _save(store, path, key=key, encrypt=encrypt)
    return True


def _flatten_steps(document: dict[str, Any]) -> dict[str, dict[str, Any]]:
    steps: dict[str, dict[str, Any]] = {}
    position = 0
    for stage in document.get("stages") or []:
        if not isinstance(stage, dict):
            continue
        for step in stage.get("steps") or []:
            if not isinstance(step, dict):
                continue
            position += 1
            step_id = str(step.get("id") or f"step_{position}")
            steps[step_id] = {**step, "_stage": str(stage.get("name") or "main")}
    return steps


def _stage_descriptions(document: dict[str, Any]) -> dict[str, str]:
    return {
        str(stage.get("name")): str(stage.get("description") or "")
        for stage in document.get("stages") or []
        if isinstance(stage, dict) and isinstance(stage.get("name"), str)
    }


def _diff_stages(left: dict[str, Any], right: dict[str, Any]) -> list[dict[str, Any]]:
    """Diff stage metadata by stage name."""
    left_stages = _stage_descriptions(left)
    right_stages = _stage_descriptions(right)
    changes: list[dict[str, Any]] = []
    for name in sorted(set(left_stages) | set(right_stages)):
        before = left_stages.get(name)
        after = right_stages.get(name)
        if before != after:
            changes.append({"path": f"stages.{name}", "before": before, "after": after})
    return changes


def _diff_step_fields(
    step_id: str,
    before_step: dict[str, Any],
    after_step: dict[str, Any],
) -> list[dict[str, Any]]:
    """Diff two versions of the same step."""
    changes: list[dict[str, Any]] = []
    before_stage = before_step.get("_stage")
    after_stage = after_step.get("_stage")
    if before_stage != after_stage:
        changes.append({"path": f"steps.{step_id}.stage", "before": before_stage, "after": after_stage})
    for field in _STEP_FIELDS:
        before = before_step.get(field)
        after = after_step.get(field)
        if before != after:
            changes.append({"path": f"steps.{step_id}.{field}", "before": before, "after": after})
    return changes


def _diff_steps(left: dict[str, Any], right: dict[str, Any]) -> list[dict[str, Any]]:
    """Diff flat step collections by step id."""
    left_steps = _flatten_steps(left)
    right_steps = _flatten_steps(right)
    changes: list[dict[str, Any]] = []
    for step_id in sorted(set(left_steps) | set(right_steps)):
        before_step = left_steps.get(step_id)
        after_step = right_steps.get(step_id)
        if before_step is None:
            changes.append({"path": f"steps.{step_id}", "kind": "added", "before": None, "after": after_step})
        elif after_step is None:
            changes.append({"path": f"steps.{step_id}", "kind": "removed", "before": before_step, "after": None})
        else:
            changes.extend(_diff_step_fields(step_id, before_step, after_step))
    return changes


def diff_documents(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    """Compute structural and unified diffs between two pipeline documents."""
    changes: list[dict[str, Any]] = [
        {"path": field, "before": left.get(field), "after": right.get(field)}
        for field in _TOP_FIELDS
        if left.get(field) != right.get(field)
    ]
    changes.extend(_diff_stages(left, right))
    changes.extend(_diff_steps(left, right))
    left_text = json.dumps(left, indent=2, ensure_ascii=False, sort_keys=False).splitlines()
    right_text = json.dumps(right, indent=2, ensure_ascii=False, sort_keys=False).splitlines()
    unified = "\n".join(
        difflib.unified_diff(left_text, right_text, fromfile="version-a", tofile="version-b", lineterm="")
    )
    return {"changes": changes, "unified": unified}
