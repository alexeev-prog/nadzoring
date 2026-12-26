"""ASN and prefix lookup command group."""

from __future__ import annotations

from typing import Any

import click

from nadzoring.network_base.asn import asn_lookup, route_announce
from nadzoring.utils.decorators import common_cli_options
from nadzoring.utils.timeout import TimeoutConfig


@click.group(name="asn")
def asn_group() -> None:
    """ASN and announced-prefix lookups via Team Cymru DNS."""


@asn_group.command(name="ip")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("ips", nargs=-1, required=True)
def asn_ip_command(ips: tuple[str, ...], timeout_config: TimeoutConfig) -> list[dict[str, Any]]:
    """Look up ASN, prefix and organisation for IP addresses."""
    return [asn_lookup(ip, timeout_config=timeout_config) for ip in ips]


@asn_group.command(name="route-announce")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("prefixes", nargs=-1, required=True)
def asn_route_command(prefixes: tuple[str, ...], timeout_config: TimeoutConfig) -> list[dict[str, Any]]:
    """Look up the origin ASN for one or more CIDR prefixes."""
    return [route_announce(prefix, timeout_config=timeout_config) for prefix in prefixes]
