"""Dashboard pipeline store facade backed by :mod:`nadzoring.pipeline`."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from nadzoring.pipeline.engine import execute_pipeline, lookup, render_string, resolve_templates
from nadzoring.pipeline.schema import MAX_PIPELINES, MAX_STEPS
from nadzoring.pipeline.store import (
    create_pipeline as _create_pipeline,
)
from nadzoring.pipeline.store import (
    delete_pipeline,
    load_pipelines,
    pipelines_path,
    save_pipelines,
)
from nadzoring.pipeline.store import (
    update_pipeline as _update_pipeline,
)
from nadzoring.web.catalog import catalog_index

_MAX_PIPELINES: int = MAX_PIPELINES
_MAX_STEPS: int = MAX_STEPS


def create_pipeline(
    payload: dict[str, Any],
    *,
    entries: list[dict[str, Any]] | None = None,
    path: str | Path | None = None,
    key: bytes | None = None,
    encrypt: bool | None = None,
) -> dict[str, Any]:
    """Create and persist a dashboard pipeline.

    Args:
        payload: User-supplied pipeline definition.
        entries: Optional catalog entries for validation.
        path: Optional store path.
        key: Optional storage encryption key.
        encrypt: Encrypt the store (``None`` preserves existing mode).

    Returns:
        The stored pipeline record.
    """
    return _create_pipeline(
        payload,
        index=catalog_index(entries),
        path=path,
        max_pipelines=_MAX_PIPELINES,
        max_steps=_MAX_STEPS,
        key=key,
        encrypt=encrypt,
    )


def update_pipeline(
    pipeline_id: str,
    payload: dict[str, Any],
    *,
    entries: list[dict[str, Any]] | None = None,
    path: str | Path | None = None,
    key: bytes | None = None,
    encrypt: bool | None = None,
) -> dict[str, Any] | None:
    """Update a dashboard pipeline by id.

    Args:
        pipeline_id: Pipeline identifier.
        payload: Replacement pipeline definition.
        entries: Optional catalog entries for validation.
        path: Optional store path.
        key: Optional storage encryption key.
        encrypt: Encrypt the store (``None`` preserves existing mode).

    Returns:
        Updated pipeline, or ``None`` when not found.
    """
    return _update_pipeline(
        pipeline_id,
        payload,
        index=catalog_index(entries),
        path=path,
        max_steps=_MAX_STEPS,
        key=key,
        encrypt=encrypt,
    )


__all__: list[str] = [
    "create_pipeline",
    "delete_pipeline",
    "execute_pipeline",
    "load_pipelines",
    "lookup",
    "pipelines_path",
    "render_string",
    "resolve_templates",
    "save_pipelines",
    "update_pipeline",
]
