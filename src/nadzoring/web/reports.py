"""Persistent report generation and storage for the dashboard."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from nadzoring.config import default_history_path
from nadzoring.history import utc_now
from nadzoring.logger import get_logger
from nadzoring.web.catalog import REPORT_FORMATS, catalog_index
from nadzoring.web.runner import CommandResult, run_command
from nadzoring.web.storage import atomic_write_json

logger = get_logger(__name__)

_REPORT_ID = re.compile(r"^[a-f0-9]{12}$")
_EXTENSIONS: dict[str, str] = {
    "html": "html",
    "html_table": "html",
    "json": "json",
    "csv": "csv",
    "markdown": "md",
}
_ALLOWED_EXTENSIONS: frozenset[str] = frozenset(_EXTENSIONS.values())
_TITLE_LIMIT: int = 120


class ReportError(ValueError):
    """Raised when a report cannot be generated.

    Attributes:
        result: Serialised command result when the command ran but produced no
            usable report.
    """

    def __init__(self, message: str, *, result: dict[str, Any] | None = None) -> None:
        """Store the failure message and optional command result."""
        super().__init__(message)
        self.result = result


def default_reports_dir() -> Path:
    """Return the default directory for generated reports.

    Returns:
        ``reports`` directory in the Nadzoring XDG state directory.
    """
    return default_history_path().parent / "reports"


def reports_index_path(reports_dir: str | Path) -> Path:
    """Return the report index path for a directory.

    Args:
        reports_dir: Report storage directory.

    Returns:
        Path to ``index.json`` inside the directory.
    """
    return Path(reports_dir).expanduser() / "index.json"


def _valid_filename(filename: object, fmt: object) -> bool:
    """Return whether a stored filename and format pair is safe."""
    if not isinstance(filename, str) or not isinstance(fmt, str):
        return False
    if fmt not in _EXTENSIONS or Path(filename).name != filename:
        return False
    return filename.endswith(f".{_EXTENSIONS[fmt]}")


def _valid_record(raw: object) -> dict[str, Any] | None:
    """Validate and normalise a stored report record."""
    if not isinstance(raw, dict):
        return None
    report_id = raw.get("id")
    filename = raw.get("filename")
    fmt = raw.get("format")
    command = raw.get("command")
    title = raw.get("title")
    if not isinstance(report_id, str) or not _REPORT_ID.fullmatch(report_id):
        return None
    if not _valid_filename(filename, fmt):
        return None
    if not isinstance(command, str) or not command or not isinstance(title, str) or not title:
        return None
    try:
        size = int(raw.get("size") or 0)
    except (TypeError, ValueError):
        size = 0
    return {
        "id": report_id,
        "title": title,
        "command": command,
        "format": fmt,
        "filename": filename,
        "created": str(raw.get("created") or ""),
        "size": size,
        "duration_ms": raw.get("duration_ms") or 0.0,
        "exit_code": raw.get("exit_code"),
        "ok": bool(raw.get("ok", True)),
    }


def load_reports(reports_dir: str | Path) -> list[dict[str, Any]]:
    """Load valid report metadata records.

    Args:
        reports_dir: Report storage directory.

    Returns:
        Reports newest first; missing or corrupt indexes yield an empty list.
    """
    path = reports_index_path(reports_dir)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        logger.warning("Cannot read report index %s: %s", path, exc)
        return []
    if not isinstance(raw, list):
        logger.warning("Report index %s is not a list", path)
        return []
    reports = [record for item in raw if (record := _valid_record(item)) is not None]
    return sorted(reports, key=lambda item: str(item.get("created") or ""), reverse=True)


def save_reports(reports: list[dict[str, Any]], reports_dir: str | Path) -> Path:
    """Atomically persist report metadata.

    Args:
        reports: Report records.
        reports_dir: Report storage directory.

    Returns:
        Path to the written index.
    """
    return atomic_write_json(reports_index_path(reports_dir), reports)


def find_report(report_id: str, reports_dir: str | Path) -> dict[str, Any] | None:
    """Look up one report by id.

    Args:
        report_id: Report identifier.
        reports_dir: Report storage directory.

    Returns:
        Matching metadata record, or ``None``.
    """
    if not _REPORT_ID.fullmatch(report_id):
        return None
    return next((item for item in load_reports(reports_dir) if item["id"] == report_id), None)


def report_file(report: dict[str, Any], reports_dir: str | Path) -> Path:
    """Resolve a report artifact path.

    Args:
        report: Metadata record.
        reports_dir: Report storage directory.

    Returns:
        Path inside the reports directory.

    Raises:
        ValueError: When metadata contains an unsafe filename.
    """
    filename = report.get("filename")
    if not _valid_filename(filename, report.get("format")):
        raise ValueError("Report metadata contains an unsafe filename")
    return Path(reports_dir).expanduser() / str(filename)


async def generate_report(
    command_id: str,
    values: dict[str, Any] | None,
    *,
    fmt: str,
    title: str = "",
    entries: list[dict[str, Any]] | None = None,
    reports_dir: str | Path,
    timeout: float | None = None,
    runner: Callable[..., Awaitable[CommandResult]] | None = None,
) -> dict[str, Any]:
    """Run a catalogued command and store its formatted report artifact.

    Args:
        command_id: Catalog command identifier.
        values: Command form values.
        fmt: Report format (``html``, ``html_table``, ``json``, ``csv`` or
            ``markdown``).
        title: Optional human-readable title.
        entries: Optional catalog entries.
        reports_dir: Directory receiving report files and the index.
        timeout: Per-command timeout in seconds.
        runner: Async command runner override, mainly for tests.

    Returns:
        Persisted report metadata record.

    Raises:
        TypeError: When ``values`` is not an object.
        ValueError: For unknown commands or unsupported formats.
        ReportError: When the command fails or does not create a file.
    """
    if values is not None and not isinstance(values, dict):
        raise TypeError("'values' must be an object")
    if fmt not in REPORT_FORMATS:
        raise ValueError(f"Unsupported report format: {fmt}")
    index = catalog_index(entries)
    entry = index.get(command_id)
    if entry is None:
        raise ValueError(f"Unknown command: {command_id}")
    if not entry.get("supports_output") or fmt not in entry.get("output_formats", []):
        raise ValueError(f"Command {command_id} does not support {fmt} reports")
    if not entry.get("supports_save"):
        raise ValueError(f"Command {command_id} cannot save reports")

    directory = Path(reports_dir).expanduser()
    directory.mkdir(parents=True, exist_ok=True)
    report_id = uuid.uuid4().hex[:12]
    filename = f"{report_id}.{_EXTENSIONS[fmt]}"
    destination = directory / filename
    clean_title = (title.strip() or f"{command_id} report")[:_TITLE_LIMIT]
    runner_fn = runner or run_command
    result = await runner_fn(
        command_id,
        values or {},
        timeout=timeout,
        entries=entries,
        output=fmt,
        save_path=str(destination),
    )
    if not result.ok:
        destination.unlink(missing_ok=True)
        raise ReportError(result.error or "Report command failed", result=result.as_dict())
    if not destination.is_file():
        raise ReportError("Command did not write a report file", result=result.as_dict())

    record = {
        "id": report_id,
        "title": clean_title,
        "command": command_id,
        "format": fmt,
        "filename": filename,
        "created": utc_now(),
        "size": destination.stat().st_size,
        "duration_ms": result.duration_ms,
        "exit_code": result.exit_code,
        "ok": True,
    }
    reports = load_reports(directory)
    reports.insert(0, record)
    try:
        save_reports(reports, directory)
    except OSError:
        destination.unlink(missing_ok=True)
        raise
    return record


def delete_report(report_id: str, reports_dir: str | Path) -> bool:
    """Delete one report artifact and its metadata.

    Args:
        report_id: Report identifier.
        reports_dir: Report storage directory.

    Returns:
        ``True`` when a report was removed.
    """
    if not _REPORT_ID.fullmatch(report_id):
        return False
    reports = load_reports(reports_dir)
    target = next((item for item in reports if item["id"] == report_id), None)
    if target is None:
        return False
    report_file(target, reports_dir).unlink(missing_ok=True)
    save_reports([item for item in reports if item["id"] != report_id], reports_dir)
    return True


def prune_reports(
    reports_dir: str | Path,
    *,
    days: int = 30,
    now: datetime | None = None,
) -> int:
    """Delete generated reports older than a retention window.

    Args:
        reports_dir: Report storage directory.
        days: Maximum age in days (values below 1 clamp to one day).
        now: Optional current time, mainly for deterministic tests.

    Returns:
        Number of removed report records.
    """
    reports = load_reports(reports_dir)
    current = now or datetime.now(UTC)
    if current.tzinfo is None:
        current = current.replace(tzinfo=UTC)
    cutoff = current - timedelta(days=max(1, days))
    kept: list[dict[str, Any]] = []
    removed = 0
    for report in reports:
        try:
            created = datetime.fromisoformat(str(report.get("created") or ""))
        except ValueError:
            kept.append(report)
            continue
        if created.tzinfo is None:
            created = created.replace(tzinfo=UTC)
        if created >= cutoff:
            kept.append(report)
            continue
        removed += 1
        try:
            report_file(report, reports_dir).unlink(missing_ok=True)
        except (OSError, ValueError):
            pass
    if removed:
        save_reports(kept, reports_dir)
    return removed
