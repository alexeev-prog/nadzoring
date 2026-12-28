"""Append-only observation history and trend analysis.

History is stored as JSON Lines, one observation per line.  The format is
deliberately simple so that monitoring logs, latency samples and availability
checks can share one file and be inspected with ordinary text tools.

Each record has the following shape::

    {
        "timestamp": "2026-12-14T10:00:00+00:00",
        "kind": "http",
        "target": "https://example.com",
        "status": "ok",
        "latency_ms": 123.4,
        "details": {"status_code": 200},
    }
"""

from __future__ import annotations

import json
import math
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from logging import Logger
from pathlib import Path
from typing import Any, Literal

from nadzoring.config import default_history_path
from nadzoring.logger import get_logger

logger: Logger = get_logger(__name__)

type TrendDirection = Literal["improving", "stable", "degrading"]
"""Direction of a metric over time."""

_TREND_THRESHOLD_PCT: float = 5.0
_P95_FRACTION: float = 0.95


@dataclass(frozen=True)
class Observation:
    """One stored observation.

    Attributes:
        timestamp: ISO-8601 timestamp with timezone.
        kind: Observation kind (``http``, ``tcp``, ``cert``, ``dns``, ...).
        target: Probed target.
        status: Short status token (``ok``, ``degraded``, ``down``, ``error``).
        latency_ms: Measured latency in milliseconds, when applicable.
        details: Extra structured fields.
    """

    timestamp: str
    kind: str
    target: str
    status: str
    latency_ms: float | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        """Return the record as a JSON-serialisable dict.

        Returns:
            Flat record dictionary.
        """
        return {
            "timestamp": self.timestamp,
            "kind": self.kind,
            "target": self.target,
            "status": self.status,
            "latency_ms": self.latency_ms,
            "details": self.details,
        }


@dataclass(frozen=True)
class LatencySummary:
    """Aggregated latency statistics.

    Attributes:
        count: Number of samples.
        minimum: Smallest sample in milliseconds.
        maximum: Largest sample in milliseconds.
        average: Arithmetic mean in milliseconds.
        median: 50th percentile in milliseconds.
        p95: 95th percentile in milliseconds.
        jitter: Population standard deviation in milliseconds.
    """

    count: int
    minimum: float
    maximum: float
    average: float
    median: float
    p95: float
    jitter: float

    def as_dict(self) -> dict[str, float | int]:
        """Return the summary as a flat dict.

        Returns:
            Dictionary with rounded values.
        """
        return {
            "count": self.count,
            "min_ms": round(self.minimum, 2),
            "max_ms": round(self.maximum, 2),
            "avg_ms": round(self.average, 2),
            "median_ms": round(self.median, 2),
            "p95_ms": round(self.p95, 2),
            "jitter_ms": round(self.jitter, 2),
        }


def utc_now() -> str:
    """Return the current UTC time as an ISO-8601 string.

    Returns:
        Timestamp with second precision.
    """
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def resolve_history_path(path: str | Path | None = None) -> Path:
    """Resolve a history file path.

    Args:
        path: Explicit path or ``None`` for the default location.

    Returns:
        Expanded path.  The file may not exist.
    """
    if path is not None:
        return Path(path).expanduser()
    return default_history_path()


def append_observation(observation: Observation, path: str | Path | None = None) -> Path:
    """Append one observation to a JSONL history file.

    Args:
        observation: Record to store.
        path: Destination file, or ``None`` for the default path.

    Returns:
        Path that was written.
    """
    destination = resolve_history_path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(observation.as_dict(), ensure_ascii=False, default=str))
        handle.write("\n")
    return destination


def load_history(path: str | Path | None = None) -> list[dict[str, Any]]:
    """Load all records from a JSONL history file.

    Malformed lines are skipped.  Missing files yield an empty list.

    Args:
        path: History file, or ``None`` for the default path.

    Returns:
        List of record dictionaries in file order.
    """
    source = resolve_history_path(path)
    try:
        lines = source.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []
    except (OSError, UnicodeDecodeError) as exc:
        logger.warning("Cannot read history %s: %s", source, exc)
        return []

    records: list[dict[str, Any]] = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            record = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if isinstance(record, dict):
            records.append(record)
    return records


def _parse_timestamp(value: Any) -> datetime | None:
    """Parse an ISO timestamp, returning ``None`` when invalid."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def filter_history(
    records: Sequence[dict[str, Any]],
    *,
    hours: float | None = None,
    kind: str | None = None,
    target: str | None = None,
) -> list[dict[str, Any]]:
    """Filter history records by age, kind and target.

    Args:
        records: Records returned by :func:`load_history`.
        hours: Keep only records newer than this many hours.
        kind: Keep only records of this kind.
        target: Keep only records for this exact target.

    Returns:
        Filtered records preserving input order.
    """
    cutoff: datetime | None = None
    if hours is not None:
        cutoff = datetime.now(UTC) - timedelta(hours=hours)
    filtered: list[dict[str, Any]] = []
    for record in records:
        if kind is not None and record.get("kind") != kind:
            continue
        if target is not None and record.get("target") != target:
            continue
        if cutoff is not None:
            timestamp = _parse_timestamp(record.get("timestamp"))
            if timestamp is None or timestamp < cutoff:
                continue
        filtered.append(record)
    return filtered


def percentile(values: Sequence[float], fraction: float) -> float:
    """Return a linearly interpolated percentile.

    Args:
        values: Numeric samples; must not be empty.
        fraction: Percentile fraction between 0 and 1.

    Returns:
        Percentile value.

    Raises:
        ValueError: When *values* is empty or *fraction* is out of range.
    """
    if not values:
        raise ValueError("percentile requires at least one value")
    if not 0 <= fraction <= 1:
        raise ValueError("fraction must be between 0 and 1")
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return float(ordered[lower])
    weight = position - lower
    return float(ordered[lower] * (1 - weight) + ordered[upper] * weight)


def summarize_latency(values: Sequence[float]) -> LatencySummary | None:
    """Summarize latency samples.

    Args:
        values: Latency samples in milliseconds.

    Returns:
        Aggregated summary, or ``None`` when no samples are provided.
    """
    samples = [float(value) for value in values]
    if not samples:
        return None
    average = sum(samples) / len(samples)
    variance = sum((value - average) ** 2 for value in samples) / len(samples)
    return LatencySummary(
        count=len(samples),
        minimum=min(samples),
        maximum=max(samples),
        average=average,
        median=percentile(samples, 0.5),
        p95=percentile(samples, _P95_FRACTION),
        jitter=math.sqrt(variance),
    )


def success_rate(records: Iterable[dict[str, Any]]) -> float:
    """Compute the fraction of records whose status is ``ok``.

    Args:
        records: Record dictionaries.

    Returns:
        Percentage between 0 and 100; ``0.0`` for an empty input.
    """
    items = list(records)
    if not items:
        return float(0)
    successes = sum(1 for item in items if item.get("status") == "ok")
    return round(successes / len(items) * 100, 1)


def _latency_values(records: Iterable[dict[str, Any]]) -> list[float]:
    """Extract finite numeric latency values from records."""
    values: list[float] = []
    for record in records:
        value = record.get("latency_ms")
        if isinstance(value, int | float) and not isinstance(value, bool) and math.isfinite(value):
            values.append(float(value))
    return values


def history_summary(
    records: Sequence[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Aggregate records per kind and target.

    Args:
        records: Records to aggregate.

    Returns:
        One row per ``(kind, target)`` pair with counts and statistics.
    """
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for record in records:
        key = (str(record.get("kind", "unknown")), str(record.get("target", "unknown")))
        grouped.setdefault(key, []).append(record)

    rows: list[dict[str, Any]] = []
    for (kind, target), items in sorted(grouped.items()):
        latencies = _latency_values(items)
        summary = summarize_latency(latencies)
        row: dict[str, Any] = {
            "kind": kind,
            "target": target,
            "samples": len(items),
            "success_pct": success_rate(items),
            "last_status": items[-1].get("status", "unknown"),
            "last_seen": items[-1].get("timestamp", ""),
        }
        if summary is not None:
            row.update(summary.as_dict())
        rows.append(row)
    return rows


def trend_direction(delta_pct: float, *, lower_is_better: bool = True) -> TrendDirection:
    """Classify a percentage change.

    Args:
        delta_pct: Percentage change between the first and last values.
        lower_is_better: Whether a decrease is an improvement.

    Returns:
        ``improving``, ``stable`` or ``degrading``.
    """
    if abs(delta_pct) < _TREND_THRESHOLD_PCT:
        return "stable"
    increased = delta_pct > 0
    improving = not increased if lower_is_better else increased
    return "improving" if improving else "degrading"


def _first_last(values: Sequence[float]) -> tuple[float, float] | None:
    """Return the first and last finite value of a sample list."""
    if len(values) < 2:
        return None
    return values[0], values[-1]


def _change_pct(first: float, last: float) -> float:
    """Return the percentage change, guarding against a zero baseline."""
    if first == 0:
        return float(0) if last == 0 else 100.0
    return round((last - first) / abs(first) * 100, 2)


def history_trend(
    records: Sequence[dict[str, Any]],
    *,
    metric: str = "latency_ms",
) -> list[dict[str, Any]]:
    """Compute a first-to-last trend per ``(kind, target)`` pair.

    Args:
        records: Records to analyse, ordered by time.
        metric: ``latency_ms`` or ``success``.

    Returns:
        One row per pair with first, last, delta and direction.
    """
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for record in records:
        key = (str(record.get("kind", "unknown")), str(record.get("target", "unknown")))
        grouped.setdefault(key, []).append(record)

    rows: list[dict[str, Any]] = []
    for (kind, target), items in sorted(grouped.items()):
        if metric == "success":
            values = [100.0 if item.get("status") == "ok" else float(0) for item in items]
            lower_is_better = False
        else:
            values = _latency_values(items)
            lower_is_better = True
        points = _first_last(values)
        if points is None:
            continue
        first, last = points
        delta = _change_pct(first, last)
        rows.append({
            "kind": kind,
            "target": target,
            "metric": metric,
            "samples": len(values),
            "first": round(first, 2),
            "last": round(last, 2),
            "delta_pct": delta,
            "direction": trend_direction(delta, lower_is_better=lower_is_better),
        })
    return rows


def record_probe(
    *,
    kind: str,
    target: str,
    status: str,
    latency_ms: float | None = None,
    details: dict[str, Any] | None = None,
    path: str | Path | None = None,
) -> Observation:
    """Build and persist one observation.

    Args:
        kind: Observation kind.
        target: Probed target.
        status: Status token.
        latency_ms: Optional latency in milliseconds.
        details: Optional extra fields.
        path: Optional history file path.

    Returns:
        The stored observation.
    """
    observation = Observation(
        timestamp=utc_now(),
        kind=kind,
        target=target,
        status=status,
        latency_ms=latency_ms,
        details=details or {},
    )
    append_observation(observation, path)
    return observation
