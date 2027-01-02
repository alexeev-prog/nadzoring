"""Availability commands (``isitup`` group and top-level ``is-down``)."""

from __future__ import annotations

from typing import Any

import click

from nadzoring.config import active_config, default_history_path
from nadzoring.history import load_history, record_probe
from nadzoring.network_base.availability import availability_history, check_availability
from nadzoring.utils.decorators import common_cli_options
from nadzoring.utils.parallel import run_parallel
from nadzoring.utils.timeout import TimeoutConfig


def _probe_availability(target: str, timeout_config: TimeoutConfig) -> dict[str, Any]:
    """Probe one availability target."""
    return check_availability(target, timeout_config=timeout_config)


@click.group(name="isitup")
def isitup_group() -> None:
    """Website availability with local observation history."""


def _run_is_down(
    targets: tuple[str, ...],
    *,
    hours: float,
    history_file: str | None,
    no_history: bool,
    timeout_config: TimeoutConfig,
) -> list[dict[str, Any]]:
    """Check each target, update history and compute 24-hour uptime."""
    config = active_config()
    destination = None if no_history else (history_file or config.history_file or str(default_history_path()))
    records = load_history(destination) if destination else []
    rows: list[dict[str, Any]] = []
    for report in run_parallel(_probe_availability, targets, timeout_config):
        if destination:
            observation = record_probe(
                kind="availability",
                target=report["target"],
                status=report["status"],
                latency_ms=report["latency_ms"],
                details={"status_code": report["status_code"], "scheme": report["scheme"]},
                path=destination,
            )
            records.append(observation.as_dict())
        history_info = availability_history(report["target"], records, hours=hours)
        rows.append({
            "target": report["target"],
            "status": report["status"],
            "status_code": "—" if report["status_code"] is None else report["status_code"],
            "latency_ms": "—" if report["latency_ms"] is None else report["latency_ms"],
            "resolved_ip": report["resolved_ip"] or "—",
            "scheme": report["scheme"] or "—",
            "uptime_pct": history_info["uptime_pct"] if history_info["samples"] else "—",
            "observations": history_info["samples"],
            "error": report["error"] or "",
        })
    return rows


@click.command(name="is-down")
@common_cli_options(include_quiet=True, include_timeout=True, include_watch=True)
@click.argument("targets", nargs=-1, required=True)
@click.option("--hours", type=float, default=24.0, show_default=True, help="Uptime look-back window.")
@click.option("--history", "history_file", type=click.Path(), default=None, help="History JSONL path.")
@click.option("--no-history", is_flag=True, help="Do not read or write history.")
def is_down_command(
    targets: tuple[str, ...],
    hours: float,
    history_file: str | None,
    timeout_config: TimeoutConfig,
    *,
    no_history: bool,
) -> list[dict[str, Any]]:
    """Check whether websites are currently reachable and show local uptime."""
    return _run_is_down(
        targets,
        hours=hours,
        history_file=history_file,
        no_history=no_history,
        timeout_config=timeout_config,
    )


isitup_group.add_command(is_down_command)
