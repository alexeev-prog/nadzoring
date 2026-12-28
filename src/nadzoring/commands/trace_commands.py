"""End-to-end trace command group."""

from __future__ import annotations

from typing import Any

import click

from nadzoring.network_base.site_trace import trace_site
from nadzoring.utils.decorators import common_cli_options
from nadzoring.utils.timeout import TimeoutConfig

_DEFAULT_MAX_HOPS = 20


@click.group(name="trace")
def trace_group() -> None:
    """Combined DNS, network-path and blocking-layer trace."""


@trace_group.command(name="site")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("targets", nargs=-1, required=True)
@click.option("--max-hops", type=int, default=_DEFAULT_MAX_HOPS, show_default=True)
@click.option("--per-hop-timeout", type=float, default=1.0, show_default=True)
@click.option("--sudo", "use_sudo", is_flag=True, help="Run traceroute with sudo on Linux.")
def trace_site_command(
    targets: tuple[str, ...],
    max_hops: int,
    per_hop_timeout: float,
    timeout_config: TimeoutConfig,
    *,
    use_sudo: bool,
) -> list[dict[str, Any]]:
    """Trace DNS delegation, network hops and blocking layers for targets."""
    rows: list[dict[str, Any]] = []
    for target in targets:
        rows.extend(
            trace_site(
                target,
                max_hops=max_hops,
                per_hop_timeout=per_hop_timeout,
                use_sudo=use_sudo,
                timeout_config=timeout_config,
            )
        )
    return rows
