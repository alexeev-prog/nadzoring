"""Structured and unified diffs between pipeline version snapshots."""

from __future__ import annotations

import difflib
from typing import Any

from nadzoring.pipeline.files import dump_pipeline_document
from nadzoring.pipeline.schema import export_pipeline_document

MAX_DIFF_CHANGES: int = 500
_MISSING = object()


def _diff_value(old: Any, new: Any, path: str, changes: list[dict[str, Any]]) -> None:
    """Recursively record added, removed and changed leaf values."""
    if old is _MISSING:
        changes.append({"type": "added", "path": path, "old": None, "new": new})
        return
    if new is _MISSING:
        changes.append({"type": "removed", "path": path, "old": old, "new": None})
        return
    if isinstance(old, dict) and isinstance(new, dict):
        keys = sorted(set(old) | set(new), key=str)
        for key in keys:
            child = f"{path}.{key}" if path else str(key)
            _diff_value(old.get(key, _MISSING), new.get(key, _MISSING), child, changes)
        return
    if isinstance(old, list) and isinstance(new, list):
        length = max(len(old), len(new))
        for index in range(length):
            child = f"{path}[{index}]"
            old_item = old[index] if index < len(old) else _MISSING
            new_item = new[index] if index < len(new) else _MISSING
            _diff_value(old_item, new_item, child, changes)
        return
    if old != new:
        changes.append({"type": "changed", "path": path, "old": old, "new": new})


def diff_pipelines(
    old: dict[str, Any],
    new: dict[str, Any],
    *,
    from_version: int | None = None,
    to_version: int | None = None,
) -> dict[str, Any]:
    """Compare two pipeline snapshots.

    Args:
        old: Older pipeline snapshot.
        new: Newer pipeline snapshot.
        from_version: Optional older version number for labels.
        to_version: Optional newer version number for labels.

    Returns:
        Structured changes list plus a human-readable unified YAML diff.
    """
    old_document = export_pipeline_document(old)
    new_document = export_pipeline_document(new)
    changes: list[dict[str, Any]] = []
    _diff_value(old_document, new_document, "", changes)
    old_text = dump_pipeline_document(old_document, fmt="yaml")
    new_text = dump_pipeline_document(new_document, fmt="yaml")
    unified = "\n".join(
        difflib.unified_diff(
            old_text.splitlines(),
            new_text.splitlines(),
            fromfile=f"version-{from_version if from_version is not None else 'from'}",
            tofile=f"version-{to_version if to_version is not None else 'to'}",
            lineterm="",
        ),
    )
    return {
        "from_version": from_version,
        "to_version": to_version,
        "identical": not changes,
        "changes": changes[:MAX_DIFF_CHANGES],
        "truncated": len(changes) > MAX_DIFF_CHANGES,
        "unified": unified,
    }
