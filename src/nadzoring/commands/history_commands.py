"""CLI commands for stored observation history and trends."""

from __future__ import annotations

from typing import Any

import click

from nadzoring import history as history_module
from nadzoring.utils.decorators import common_cli_options

_DEFAULT_LIMIT: int = 50


@click.group(name="history")
def history_group() -> None:
    """Inspect stored monitoring observations and trends."""


def _records(
    file: str | None,
    hours: float | None,
    kind: str | None,
    target: str | None,
) -> list[dict[str, Any]]:
    """Load and filter history records."""
    loaded = history_module.load_history(file)
    return history_module.filter_history(loaded, hours=hours, kind=kind, target=target)


@history_group.command(name="show")
@common_cli_options()
@click.option("--file", "-f", "file", type=click.Path(), default=None, help="History file (default: XDG state).")
@click.option("--hours", type=float, default=None, help="Only records from the last N hours.")
@click.option("--kind", default=None, help="Filter by observation kind.")
@click.option("--target", default=None, help="Filter by exact target.")
@click.option("--limit", "-l", type=int, default=_DEFAULT_LIMIT, show_default=True, help="Maximum rows to print.")
def show_history(
    file: str | None,
    hours: float | None,
    kind: str | None,
    target: str | None,
    limit: int,
) -> list[dict[str, Any]]:
    """Show recent observations."""
    records = _records(file, hours, kind, target)
    selected = records[-max(1, limit) :]
    return [
        {
            "timestamp": record.get("timestamp", ""),
            "kind": record.get("kind", ""),
            "target": record.get("target", ""),
            "status": record.get("status", ""),
            "latency_ms": record.get("latency_ms", ""),
        }
        for record in selected
    ]


@history_group.command(name="summary")
@common_cli_options()
@click.option("--file", "-f", "file", type=click.Path(), default=None, help="History file (default: XDG state).")
@click.option("--hours", type=float, default=None, help="Only records from the last N hours.")
@click.option("--kind", default=None, help="Filter by observation kind.")
@click.option("--target", default=None, help="Filter by exact target.")
def summarize_history(
    file: str | None,
    hours: float | None,
    kind: str | None,
    target: str | None,
) -> list[dict[str, Any]]:
    """Aggregate observations per target."""
    records = _records(file, hours, kind, target)
    return history_module.history_summary(records)


@history_group.command(name="trend")
@common_cli_options()
@click.option("--file", "-f", "file", type=click.Path(), default=None, help="History file (default: XDG state).")
@click.option("--hours", type=float, default=None, help="Only records from the last N hours.")
@click.option("--kind", default=None, help="Filter by observation kind.")
@click.option("--target", default=None, help="Filter by exact target.")
@click.option(
    "--metric",
    type=click.Choice(["latency", "success"]),
    default="latency",
    show_default=True,
    help="Metric to compare.",
)
def trend_history(
    file: str | None,
    hours: float | None,
    kind: str | None,
    target: str | None,
    metric: str,
) -> list[dict[str, Any]]:
    """Compare the first and last values per target."""
    records = _records(file, hours, kind, target)
    metric_name = "latency_ms" if metric == "latency" else "success"
    return history_module.history_trend(records, metric=metric_name)


@history_group.command(name="path")
@common_cli_options()
def history_path() -> list[dict[str, Any]]:
    """Print the default history file path."""
    resolved = history_module.resolve_history_path()
    return [{"path": str(resolved), "exists": resolved.exists()}]
