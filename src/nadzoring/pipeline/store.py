"""Persistent pipeline records, run history and artifact storage."""

from __future__ import annotations

import re
import shutil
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
from nadzoring.security.at_rest import (
    StorageDataError,
    StorageEncryptionError,
    decode_storage_bytes,
    encode_storage_bytes,
    load_storage_json_auto,
    load_storage_key,
    storage_key_path,
    storage_path_is_encrypted,
    write_storage_json_auto,
)
from nadzoring.utils.storage import atomic_write_text

logger = get_logger(__name__)

MAX_RUNS: int = 100
_PIPELINE_ID_LENGTH: int = 12
_ARTIFACT_FILE_MODE: int = 0o600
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


def _load_json(
    path: Path,
    *,
    run_records: bool = False,
    key: bytes | None = None,
    aad: str = "pipelines",
) -> list[dict[str, Any]]:
    """Read records (plaintext or encrypted), returning [] for invalid files."""
    try:
        raw = load_storage_json_auto(path, key=key, aad=aad)
    except FileNotFoundError:
        return []
    except StorageEncryptionError as exc:
        if isinstance(exc, StorageDataError):
            logger.warning("Cannot read pipelines %s: %s", path, exc)
            return []
        raise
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


def _load_json_for_write(
    path: str | Path | None,
    *,
    run_records: bool = False,
    key: bytes | None = None,
    aad: str = "pipelines",
) -> list[dict[str, Any]]:
    """Load records for mutation, refusing to overwrite undecryptable data."""
    path = pipelines_path(path)
    try:
        raw = load_storage_json_auto(path, key=key, aad=aad)
    except FileNotFoundError:
        return []
    except StorageEncryptionError:
        raise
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


def load_pipelines(path: str | Path | None = None, *, key: bytes | None = None) -> list[dict[str, Any]]:
    """Load all stored pipelines.

    Args:
        path: Explicit store path or ``None``.
        key: Optional storage encryption key; auto-discovered when omitted.

    Returns:
        List of pipeline dictionaries.
    """
    return _load_json(pipelines_path(path), key=key, aad="pipelines")


def save_pipelines(
    pipelines: list[dict[str, Any]],
    path: str | Path | None = None,
    *,
    key: bytes | None = None,
    encrypt: bool | None = None,
) -> Path:
    """Persist the pipeline list atomically.

    Args:
        pipelines: Pipelines to write.
        path: Explicit store path or ``None``.
        key: Optional storage encryption key.
        encrypt: Encrypt the store (``None`` preserves existing mode).

    Returns:
        Path that was written.
    """
    return write_storage_json_auto(
        pipelines_path(path),
        pipelines,
        key=key,
        encrypt=encrypt,
        aad="pipelines",
    )


def create_pipeline(
    payload: dict[str, Any],
    *,
    index: dict[str, dict[str, Any]],
    path: str | Path | None = None,
    max_pipelines: int = MAX_PIPELINES,
    max_steps: int = MAX_STEPS,
    key: bytes | None = None,
    encrypt: bool | None = None,
) -> dict[str, Any]:
    """Create and persist a pipeline.

    Args:
        payload: User-supplied pipeline definition.
        index: Catalog entries keyed by command id.
        path: Optional store path.
        max_pipelines: Maximum stored pipeline count.
        max_steps: Maximum step count.
        key: Optional storage encryption key.
        encrypt: Encrypt the store (``None`` preserves existing mode).

    Returns:
        Stored pipeline record.

    Raises:
        TypeError: When payload shape is invalid.
        ValueError: When validation fails or the store is full.
    """
    if not isinstance(payload, dict):
        raise TypeError("Pipeline payload must be an object")
    pipelines = _load_json_for_write(path, key=key, aad="pipelines")
    if len(pipelines) >= max_pipelines:
        raise ValueError(f"Pipeline limit of {max_pipelines} reached")
    normalised = normalise_pipeline(payload, index, max_steps=max_steps)
    now = utc_now()
    pipeline = {
        "id": uuid.uuid4().hex[:_PIPELINE_ID_LENGTH],
        **normalised,
        "created": now,
        "updated": now,
    }
    pipelines.append(pipeline)
    save_pipelines(pipelines, path, key=key, encrypt=encrypt)
    from nadzoring.pipeline.versions import record_version  # ruff: ignore[import-outside-top-level]

    record_version(pipeline, path, key=key, encrypt=encrypt)
    return pipeline


def update_pipeline(
    pipeline_id: str,
    payload: dict[str, Any],
    *,
    index: dict[str, dict[str, Any]],
    path: str | Path | None = None,
    max_steps: int = MAX_STEPS,
    key: bytes | None = None,
    encrypt: bool | None = None,
) -> dict[str, Any] | None:
    """Update an existing pipeline.

    Args:
        pipeline_id: Pipeline identifier.
        payload: Replacement pipeline definition.
        index: Catalog entries keyed by command id.
        path: Optional store path.
        max_steps: Maximum step count.
        key: Optional storage encryption key.
        encrypt: Encrypt the store (``None`` preserves existing mode).

    Returns:
        Updated pipeline, or ``None`` when not found.

    Raises:
        TypeError: When payload shape is invalid.
        ValueError: When validation fails.
    """
    if not isinstance(payload, dict):
        raise TypeError("Pipeline payload must be an object")
    pipelines = _load_json_for_write(path, key=key, aad="pipelines")
    target = next((item for item in pipelines if item.get("id") == pipeline_id), None)
    if target is None:
        return None
    normalised = normalise_pipeline(payload, index, max_steps=max_steps)
    target.update(normalised)
    target["updated"] = utc_now()
    save_pipelines(pipelines, path, key=key, encrypt=encrypt)
    from nadzoring.pipeline.versions import record_version  # ruff: ignore[import-outside-top-level]

    record_version(target, path, key=key, encrypt=encrypt)
    return target


def delete_pipeline(
    pipeline_id: str,
    *,
    path: str | Path | None = None,
    key: bytes | None = None,
    encrypt: bool | None = None,
) -> bool:
    """Delete a pipeline by id.

    Args:
        pipeline_id: Pipeline identifier.
        path: Optional store path.
        key: Optional storage encryption key.
        encrypt: Encrypt the store (``None`` preserves existing mode).

    Returns:
        ``True`` when a record was removed.
    """
    pipelines = _load_json_for_write(path, key=key, aad="pipelines")
    remaining = [item for item in pipelines if item.get("id") != pipeline_id]
    if len(remaining) == len(pipelines):
        return False
    save_pipelines(remaining, path, key=key, encrypt=encrypt)
    from nadzoring.pipeline.versions import delete_versions  # ruff: ignore[import-outside-top-level]

    delete_versions(pipeline_id, path, key=key, encrypt=encrypt)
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


def load_runs(
    path: str | Path | None = None,
    *,
    limit: int = MAX_RUNS,
    key: bytes | None = None,
) -> list[dict[str, Any]]:
    """Load recent pipeline runs, newest first.

    Args:
        path: Explicit pipeline store path or ``None``.
        limit: Maximum records to return.
        key: Optional storage encryption key; auto-discovered when omitted.

    Returns:
        Stored run records.
    """
    records = _load_json(runs_path(path), run_records=True, key=key, aad="pipeline-runs")
    return records[: max(1, limit)]


def save_runs(
    runs: list[dict[str, Any]],
    path: str | Path | None = None,
    *,
    key: bytes | None = None,
    encrypt: bool | None = None,
) -> Path:
    """Persist the pipeline run history atomically.

    Args:
        runs: Run records ordered newest first.
        path: Explicit pipeline store path or ``None``.
        key: Optional storage encryption key.
        encrypt: Encrypt the run history (``None`` preserves existing mode).

    Returns:
        Path to the written history file.
    """
    return write_storage_json_auto(
        runs_path(path),
        runs,
        key=key,
        encrypt=encrypt,
        aad="pipeline-runs",
    )


def remove_run_artifacts(path: str | Path | None, run_id: str) -> bool:
    """Remove the persisted artifact directory for one run.

    Args:
        path: Explicit pipeline store path or ``None``.
        run_id: Pipeline run identifier.

    Returns:
        ``True`` when an artifact directory existed and was removed.
    """
    safe_run = _safe_run_id(run_id)
    directory = artifacts_dir(path) / safe_run
    if not directory.is_dir():
        return False
    shutil.rmtree(directory)
    return True


def append_run(
    path: str | Path | None,
    run: dict[str, Any],
    *,
    limit: int = MAX_RUNS,
    key: bytes | None = None,
    encrypt: bool | None = None,
) -> dict[str, Any]:
    """Persist a pipeline run record, keeping a bounded history.

    Args:
        path: Explicit pipeline store path or ``None``.
        run: Run record to store.
        limit: Maximum retained records.
        key: Optional storage encryption key.
        encrypt: Encrypt the run history (``None`` preserves existing mode).

    Returns:
        The stored record.
    """
    records = _load_json_for_write(runs_path(path), run_records=True, key=key, aad="pipeline-runs")
    updated = [run, *records][: max(1, limit)]
    save_runs(updated, path, key=key, encrypt=encrypt)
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
    *,
    key: bytes | None = None,
    encrypt: bool | None = None,
) -> list[dict[str, Any]]:
    """Persist artifact contents and return metadata without inline content.

    Args:
        path: Explicit pipeline store path or ``None``.
        run_id: Pipeline run identifier.
        artifacts: Artifact entries from the pipeline engine.
        key: Optional storage encryption key.
        encrypt: Encrypt artifact contents (``None`` follows run-store mode).

    Returns:
        Artifact metadata records safe to store in the run history.

    Raises:
        ValueError: When a run id or artifact name is unsafe.
    """
    safe_run = _safe_run_id(run_id)
    directory = artifacts_dir(path) / safe_run
    use_encrypted = encrypt
    existing_encrypted = False
    if use_encrypted is None or use_encrypted:
        try:
            existing_encrypted = storage_path_is_encrypted(runs_path(path))
        except StorageEncryptionError:
            existing_encrypted = False
        if use_encrypted is None:
            use_encrypted = existing_encrypted
    use_key = key
    if use_encrypted and use_key is None:
        sibling = storage_key_path(pipelines_path(path))
        use_key = load_storage_key(sibling, create=not existing_encrypted)
    metadata: list[dict[str, Any]] = []
    for artifact in artifacts:
        if not isinstance(artifact, dict):
            continue
        name = _safe_artifact_name(str(artifact.get("name") or ""))
        content = str(artifact.get("content") or "")
        encoded = encode_storage_bytes(
            content.encode("utf-8"),
            key=use_key,
            aad=f"artifact:{safe_run}:{name}",
            encrypted=bool(use_encrypted),
        )
        atomic_write_text(directory / name, encoded.decode("utf-8"), mode=_ARTIFACT_FILE_MODE)
        metadata.append({
            "name": name,
            "step_id": str(artifact.get("step_id") or ""),
            "stage": str(artifact.get("stage") or ""),
            "content_type": str(artifact.get("content_type") or "text/plain; charset=utf-8"),
            "size": len(content.encode("utf-8")),
            "truncated": bool(artifact.get("truncated")),
        })
    return metadata


def read_artifact_bytes(
    path: str | Path | None,
    run_id: str,
    name: str,
    *,
    key: bytes | None = None,
) -> bytes:
    """Read an artifact, transparently decrypting an encrypted payload.

    Args:
        path: Explicit pipeline store path or ``None``.
        run_id: Pipeline run identifier.
        name: Artifact name.
        key: Optional storage encryption key; auto-discovered when omitted.

    Returns:
        Decoded artifact bytes.

    Raises:
        ValueError: When the run id or artifact name is unsafe.
        StorageEncryptionError: When an encrypted artifact cannot be decrypted.
    """
    safe_run = _safe_run_id(run_id)
    safe_name = _safe_artifact_name(name)
    destination = artifacts_dir(path) / safe_run / safe_name
    raw = destination.read_bytes()
    aad = f"artifact:{safe_run}:{safe_name}"
    try:
        return decode_storage_bytes(raw, key=key, aad=aad)
    except StorageEncryptionError:
        if key is not None:
            raise
        sibling = storage_key_path(pipelines_path(path))
        if not sibling.exists():
            raise
        return decode_storage_bytes(raw, key=load_storage_key(sibling, create=False), aad=aad)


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
