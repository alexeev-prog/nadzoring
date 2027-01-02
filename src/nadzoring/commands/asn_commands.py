"""ASN and prefix lookup command group."""

from __future__ import annotations

from typing import Any

import click

from nadzoring.network_base.asn import asn_lookup, route_announce
from nadzoring.utils.decorators import common_cli_options
from nadzoring.utils.parallel import run_parallel
from nadzoring.utils.timeout import TimeoutConfig


def _asn_lookup_one(ip: str, timeout_config: TimeoutConfig) -> dict[str, Any]:
    """Look up one IP address."""
    return asn_lookup(ip, timeout_config=timeout_config)


def _route_announce_one(prefix: str, timeout_config: TimeoutConfig) -> dict[str, Any]:
    """Look up one CIDR prefix."""
    return route_announce(prefix, timeout_config=timeout_config)


@click.group(name="asn")
def asn_group() -> None:
    """ASN and announced-prefix lookups via Team Cymru DNS."""


@asn_group.command(name="ip")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("ips", nargs=-1, required=True)
def asn_ip_command(ips: tuple[str, ...], timeout_config: TimeoutConfig) -> list[dict[str, Any]]:
    """Look up ASN, prefix and organisation for IP addresses."""
    return run_parallel(_asn_lookup_one, ips, timeout_config)


@asn_group.command(name="route-announce")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("prefixes", nargs=-1, required=True)
def asn_route_command(prefixes: tuple[str, ...], timeout_config: TimeoutConfig) -> list[dict[str, Any]]:
    """Look up the origin ASN for one or more CIDR prefixes."""
    return run_parallel(_route_announce_one, prefixes, timeout_config)
