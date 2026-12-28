"""Retention policies for dashboard state files and artifacts."""

from __future__ import annotations

import contextlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from nadzoring.pipeline.store import artifacts_dir, load_runs, remove_run_artifacts, save_runs
from nadzoring.utils.storage import atomic_write_text
from nadzoring.web.preferences import DashboardPreferences
from nadzoring.web.reports import delete_report, load_reports

_BYTES_PER_MB: int = 1024 * 1024
_RUN_LOAD_LIMIT: int = 1_000_000


def _timestamp(value: Any) -> datetime | None:
    """Parse an ISO timestamp, returning ``None`` for invalid values."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _cutoff(now: datetime, days: int) -> datetime | None:
    """Return the retention cutoff for a non-zero day count."""
    return now - timedelta(days=days) if days > 0 else None


def prune_pipeline_runs(
    path: str | Path | None,
    *,
    cutoff: datetime | None,
    max_runs: int,
) -> tuple[int, list[str]]:
    """Prune old or excess pipeline runs and remove their artifacts.

    Args:
        path: Pipeline store path.
        cutoff: Optional oldest retained timestamp.
        max_runs: Maximum number of runs to keep.

    Returns:
        Tuple of removed run count and removed run identifiers.
    """
    records = load_runs(path, limit=_RUN_LOAD_LIMIT)
    kept: list[dict[str, Any]] = []
    for record_item in records:
        stamp = _timestamp(record_item.get("finished_at") or record_item.get("started_at"))
        if cutoff is not None and stamp is not None and stamp < cutoff:
            continue
        kept.append(record_item)
    final = kept[:max(1, max_runs)]
    removed = [record_entry for record_entry in records if record_entry not in final]
    if not removed:
        return 0, []
    save_runs(final, path)
    removed_ids: list[str] = []
    for removed_record in removed:
        run_id = str(removed_record.get("run_id") or removed_record.get("id") or "")
        if run_id:
            remove_run_artifacts(path, run_id)
            removed_ids.append(run_id)
    return len(removed), removed_ids


def prune_reports(reports_dir: str | Path, *, cutoff: datetime | None) -> int:
    """Delete report files and metadata older than the cutoff."""
    if cutoff is None:
        return 0
    removed = 0
    for record in load_reports(reports_dir):
        stamp = _timestamp(record.get("created"))
        if stamp is not None and stamp < cutoff and delete_report(str(record["id"]), reports_dir):
            removed += 1
    return removed


def prune_jsonl(path: str | Path, *, cutoff: datetime | None) -> int:
    """Remove JSONL records older than the cutoff, preserving other lines."""
    if cutoff is None:
        return 0
    destination = Path(path).expanduser()
    try:
        lines = destination.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return 0
    kept: list[str] = []
    removed = 0
    for line in lines:
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            kept.append(line)
            continue
        stamp = _timestamp(record.get("timestamp")) if isinstance(record, dict) else None
        if stamp is not None and stamp < cutoff:
            removed += 1
        else:
            kept.append(line)
    if removed:
        suffix = "\n" if kept else ""
        content = "\n".join(kept) + suffix
        atomic_write_text(destination, content)
    return removed


def _artifact_size(candidate: Path) -> int:
    """Return a file's size in bytes, or zero when unavailable."""
    try:
        return candidate.stat().st_size
    except OSError:
        return 0


def _prune_artifact_files(root: Path, *, cutoff: datetime | None) -> tuple[list[Path], int]:
    """Remove artifacts older than cutoff and return remaining files."""
    removed = 0
    cutoff_ts = None if cutoff is None else cutoff.timestamp()
    remaining: list[Path] = []
    for artifact in root.rglob("*"):
        if not artifact.is_file():
            continue
        try:
            modified = artifact.stat().st_mtime
        except OSError:
            continue
        if cutoff_ts is not None and modified < cutoff_ts:
            artifact.unlink(missing_ok=True)
            removed += 1
        else:
            remaining.append(artifact)
    return remaining, removed


def prune_artifacts(
    path: str | Path | None,
    *,
    cutoff: datetime | None,
    max_mb: int,
) -> int:
    """Delete old artifacts and enforce a total size budget.

    Args:
        path: Pipeline store path used to resolve the artifact directory.
        cutoff: Optional oldest retained modification timestamp.
        max_mb: Maximum total artifact size in MiB.

    Returns:
        Number of removed artifact files.
    """
    root = artifacts_dir(path)
    if not root.is_dir():
        return 0
    remaining, removed = _prune_artifact_files(root, cutoff=cutoff)
    budget = max(1, max_mb) * _BYTES_PER_MB
    total = sum(_artifact_size(item) for item in remaining)
    for artifact in sorted(remaining, key=lambda candidate: candidate.stat().st_mtime):
        if total <= budget:
            break
        size = _artifact_size(artifact)
        artifact.unlink(missing_ok=True)
        total -= size
        removed += 1
    for directory in sorted((found for found in root.rglob("*") if found.is_dir()), reverse=True):
        with contextlib.suppress(OSError):
            directory.rmdir()
    return removed


def apply_retention(
    settings: Any,
    preferences: DashboardPreferences,
    *,
    now: datetime | None = None,
) -> dict[str, int]:
    """Apply configured retention policies to dashboard state.

    Args:
        settings: Dashboard settings carrying state paths.
        preferences: Current dashboard preferences.
        now: Injectable clock for deterministic tests.

    Returns:
        Counts of removed records/files by category.
    """
    current = now or datetime.now(UTC)
    cutoff = _cutoff(current, preferences.retention_days)
    runs_removed, _run_ids = prune_pipeline_runs(
        settings.pipelines_file,
        cutoff=cutoff,
        max_runs=preferences.max_pipeline_runs,
    )
    return {
        "runs": runs_removed,
        "reports": prune_reports(settings.reports_dir, cutoff=cutoff),
        "history": prune_jsonl(settings.history_file, cutoff=cutoff),
        "events": prune_jsonl(settings.log_file, cutoff=cutoff),
        "artifacts": prune_artifacts(
            settings.pipelines_file,
            cutoff=cutoff,
            max_mb=preferences.max_artifact_mb,
        ),
    }
