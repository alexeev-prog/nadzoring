"""Prometheus exposition metrics for the local web dashboard."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from typing import Any

from nadzoring.history import history_summary
from nadzoring.web.analytics import status_counts
from nadzoring.web.export import escape_label, format_number

MetricSample = tuple[Mapping[str, str], int | float]
_ZERO_FLOAT: float = float(0)


def _labels(labels: Mapping[str, str]) -> str:
    """Render sorted, escaped Prometheus labels."""
    if not labels:
        return ""
    rendered = ",".join(
        f'{key}="{escape_label(value)}"'
        for key, value in sorted(labels.items())
    )
    return f"{{{rendered}}}"


def _append_metric(
    lines: list[str],
    name: str,
    help_text: str,
    samples: Sequence[MetricSample],
) -> None:
    """Append HELP/TYPE headers and sorted samples for one gauge."""
    lines.extend((f"# HELP {name} {help_text}", f"# TYPE {name} gauge"))
    ordered = sorted(
        samples,
        key=lambda item: tuple(sorted(item[0].items())),
    )
    for labels, value in ordered:
        lines.append(f"{name}{_labels(labels)} {format_number(value)}")


def _count(value: Any) -> int:
    """Return a safe non-negative integer for a snapshot counter."""
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return 0


def _finite(value: Any) -> float | None:
    """Return a finite float or ``None`` for invalid snapshot values."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    number = float(value)
    return number if math.isfinite(number) else None


def _mapping_rows(value: Any) -> list[Mapping[str, Any]]:
    """Return mapping entries from an optional snapshot list."""
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, Mapping)]


def _dict_rows(value: Any) -> list[dict[str, Any]]:
    """Return dictionary entries from an optional snapshot list."""
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def _append_container_metrics(lines: list[str], snapshot: Mapping[str, Any]) -> None:
    """Append build, uptime and catalog counters."""
    version = str(snapshot.get("version") or "unknown")
    _append_metric(
        lines,
        "nadzoring_build_info",
        "Nadzoring version information.",
        [({"version": version}, 1)],
    )
    uptime = _finite(snapshot.get("uptime_seconds"))
    _append_metric(
        lines,
        "nadzoring_uptime_seconds",
        "Dashboard process uptime in seconds.",
        [({}, max(_ZERO_FLOAT, uptime or _ZERO_FLOAT))],
    )
    counters: tuple[tuple[str, str, str], ...] = (
        ("nadzoring_commands_available", "Number of commands in the catalog.", "commands"),
        ("nadzoring_command_groups", "Number of command groups.", "groups"),
        ("nadzoring_pipelines", "Number of stored pipelines.", "pipelines"),
        ("nadzoring_reports", "Number of stored reports.", "reports"),
        ("nadzoring_activity_events_total", "Number of dashboard activity events.", "events"),
        ("nadzoring_runs_total", "Number of command runs recorded.", "runs_total"),
    )
    for name, help_text, key in counters:
        _append_metric(lines, name, help_text, [({}, _count(snapshot.get(key)))])
    runs = _mapping_rows(snapshot.get("runs"))
    recent_total = len(runs)
    recent_ok = sum(1 for run in runs if bool(run.get("ok")))
    success_ratio = recent_ok / recent_total if recent_total else _ZERO_FLOAT
    _append_metric(
        lines,
        "nadzoring_runs_recent_success_ratio",
        "Successful fraction among recent command runs.",
        [({}, success_ratio)],
    )


def _append_history_metrics(lines: list[str], records: list[dict[str, Any]]) -> None:
    """Append observation count, status, summary and latency metrics."""
    _append_metric(
        lines,
        "nadzoring_history_observations_total",
        "Number of stored observation history records.",
        [({}, len(records))],
    )
    status_samples: list[MetricSample] = [
        ({"status": status}, value)
        for status, value in sorted(status_counts(records).items())
    ]
    _append_metric(
        lines,
        "nadzoring_history_status_total",
        "Observation history records by status.",
        status_samples,
    )
    sample_metrics: list[MetricSample] = []
    success_metrics: list[MetricSample] = []
    latency_avg_metrics: list[MetricSample] = []
    latency_p95_metrics: list[MetricSample] = []
    for row in history_summary(records):
        kind = str(row.get("kind") or "unknown")
        target = str(row.get("target") or "")
        labels = {"kind": kind, "target": target}
        sample_metrics.append((labels, _count(row.get("samples"))))
        success_pct = _finite(row.get("success_pct"))
        if success_pct is not None:
            success_metrics.append((labels, max(_ZERO_FLOAT, min(1.0, success_pct / 100.0))))
        avg_ms = _finite(row.get("avg_ms"))
        if avg_ms is not None:
            latency_avg_metrics.append((labels, max(_ZERO_FLOAT, avg_ms)))
        p95_ms = _finite(row.get("p95_ms"))
        if p95_ms is not None:
            latency_p95_metrics.append((labels, max(_ZERO_FLOAT, p95_ms)))
    _append_metric(
        lines,
        "nadzoring_observation_samples",
        "Observation samples per kind and target.",
        sample_metrics,
    )
    _append_metric(
        lines,
        "nadzoring_observation_success_ratio",
        "Successful observation fraction per kind and target.",
        success_metrics,
    )
    _append_metric(
        lines,
        "nadzoring_observation_latency_avg_milliseconds",
        "Average observation latency per kind and target.",
        latency_avg_metrics,
    )
    _append_metric(
        lines,
        "nadzoring_observation_latency_p95_milliseconds",
        "p95 observation latency per kind and target.",
        latency_p95_metrics,
    )


def _widget_sample_counts(records: list[dict[str, Any]]) -> dict[str, int]:
    """Count history observations grouped by widget id."""
    counts: dict[str, int] = {}
    for record in records:
        details = record.get("details")
        if not isinstance(details, Mapping):
            continue
        widget_id = details.get("widget_id")
        if isinstance(widget_id, str) and widget_id:
            counts[widget_id] = counts.get(widget_id, 0) + 1
    return counts


def _append_widget_metrics(
    lines: list[str],
    widgets: list[Mapping[str, Any]],
    records: list[dict[str, Any]],
) -> None:
    """Append monitoring widget counts, state and sample metrics."""
    counts = _widget_sample_counts(records)
    widget_samples: list[MetricSample] = []
    widget_enabled: list[MetricSample] = []
    widget_running: list[MetricSample] = []
    for widget in widgets:
        widget_id = str(widget.get("id") or "")
        labels = {
            "widget_id": widget_id,
            "title": str(widget.get("title") or ""),
            "command": str(widget.get("command") or ""),
            "group": str(widget.get("group") or ""),
        }
        widget_samples.append((labels, counts.get(widget_id, 0)))
        widget_enabled.append((labels, 1 if widget.get("enabled") else 0))
        widget_running.append((labels, 1 if widget.get("running") else 0))
    _append_metric(
        lines,
        "nadzoring_monitoring_widgets",
        "Number of configured monitoring chart widgets.",
        [({}, len(widgets))],
    )
    _append_metric(
        lines,
        "nadzoring_monitoring_widget_samples",
        "Stored observations produced by each monitoring chart widget.",
        widget_samples,
    )
    _append_metric(
        lines,
        "nadzoring_monitoring_widget_enabled",
        "Whether a monitoring chart widget is enabled.",
        widget_enabled,
    )
    _append_metric(
        lines,
        "nadzoring_monitoring_widget_running",
        "Whether a monitoring chart widget is currently running.",
        widget_running,
    )


def render_metrics(snapshot: Mapping[str, Any]) -> str:
    """Render dashboard metrics in Prometheus text exposition format.

    Args:
        snapshot: Dashboard state containing version, counters, recent runs,
            observation history and monitoring widgets.

    Returns:
        Prometheus exposition text ending with a newline.

    Raises:
        TypeError: When ``snapshot`` is not a mapping.
    """
    if not isinstance(snapshot, Mapping):
        raise TypeError("'snapshot' must be a mapping")
    lines: list[str] = []
    _append_container_metrics(lines, snapshot)
    records = _dict_rows(snapshot.get("history"))
    _append_history_metrics(lines, records)
    _append_widget_metrics(lines, _mapping_rows(snapshot.get("widgets")), records)
    body = "\n".join(lines)
    return f"{body}\n"
