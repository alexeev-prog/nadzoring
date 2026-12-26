"""Aggregation helpers that feed dashboard charts."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

_DEFAULT_MAX_POINTS: int = 120


def status_counts(records: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    """Count observation records by status.

    Args:
        records: History records with an optional ``status`` field.

    Returns:
        Mapping from status name to count, including known zero statuses.
    """
    counts: dict[str, int] = {"ok": 0, "degraded": 0, "down": 0, "error": 0}
    for record in records:
        raw = str(record.get("status") or "unknown").lower()
        counts[raw] = counts.get(raw, 0) + 1
    return counts


def history_series(
    records: Sequence[Mapping[str, Any]],
    *,
    max_points: int = _DEFAULT_MAX_POINTS,
) -> list[dict[str, Any]]:
    """Build per-target time series from observation records.

    Args:
        records: History records in chronological order.
        max_points: Maximum points retained per target.

    Returns:
        One entry per ``(kind, target)`` pair with a bounded point list.
    """
    limit = max(1, max_points)
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for record in records:
        kind = str(record.get("kind") or "unknown")
        target = str(record.get("target") or "")
        grouped.setdefault((kind, target), []).append({
            "timestamp": str(record.get("timestamp") or ""),
            "latency_ms": record.get("latency_ms"),
            "status": str(record.get("status") or "unknown"),
        })
    return [
        {"kind": kind, "target": target, "points": points[-limit:]}
        for (kind, target), points in sorted(grouped.items())
    ]


def run_series(
    runs: Sequence[Mapping[str, Any]],
    *,
    max_points: int = _DEFAULT_MAX_POINTS,
) -> list[dict[str, Any]]:
    """Build a chronological duration series from recent run summaries.

    Args:
        runs: Run summaries, newest first.
        max_points: Maximum points retained.

    Returns:
        Points ordered oldest first with timestamp, duration and status.
    """
    limit = max(1, max_points)
    ordered = list(reversed(list(runs)))[-limit:]
    return [
        {
            "timestamp": str(run.get("timestamp") or ""),
            "duration_ms": run.get("duration_ms") or 0.0,
            "ok": bool(run.get("ok")),
            "command": str(run.get("command") or ""),
        }
        for run in ordered
    ]
