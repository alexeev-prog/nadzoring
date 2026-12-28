"""Networking utilities command group."""

from __future__ import annotations

from ipaddress import ip_address
from typing import Any

import click

from nadzoring.network_base.address_tools import (
    analyse_mac,
    cidr_contains,
    format_mac,
    ip_info,
    split_cidr,
    subnet_info,
)
from nadzoring.network_base.router_ip import get_ip_from_host
from nadzoring.network_base.service_on_port import get_service_on_port
from nadzoring.utils.decorators import common_cli_options

_MAX_PREFIX_LENGTH: int = 128
_MAX_SUBNET_LIMIT: int = 10_000
_DEFAULT_SUBNET_LIMIT: int = 256


@click.group(name="networking")
def networking_group() -> None:
    """Subnet, MAC, name-resolution and port-service utilities."""


@networking_group.command(name="subnet")
@common_cli_options()
@click.argument("cidr")
def subnet_command(cidr: str) -> list[dict[str, Any]]:
    """Calculate network, mask and host range for a CIDR block."""
    try:
        return [subnet_info(cidr)]
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc


@networking_group.command(name="mac")
@common_cli_options()
@click.argument("address")
def mac_command(address: str) -> list[dict[str, Any]]:
    """Validate and classify a MAC address."""
    try:
        return [analyse_mac(address)]
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc


@networking_group.command(name="resolve")
@common_cli_options()
@click.argument("hostname")
def resolve_command(hostname: str) -> list[dict[str, Any]]:
    """Resolve a hostname to its IPv4 address."""
    address = get_ip_from_host(hostname)
    if address == hostname:
        try:
            ip_address(hostname)
        except ValueError:
            return [{"hostname": hostname, "address": None, "error": f"Cannot resolve hostname: {hostname}"}]
    return [{"hostname": hostname, "address": address}]


@networking_group.command(name="service")
@common_cli_options()
@click.argument("port", type=int)
def service_command(port: int) -> list[dict[str, Any]]:
    """Show the well-known service name for a TCP port."""
    return [{"port": port, "service": get_service_on_port(port)}]


@networking_group.command(name="ip-info")
@common_cli_options()
@click.argument("address")
def ip_info_command(address: str) -> list[dict[str, Any]]:
    """Classify an IPv4/IPv6 address and show derived forms."""
    try:
        return [ip_info(address)]
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc


@networking_group.command(name="subnet-split")
@common_cli_options()
@click.option(
    "--prefix",
    "new_prefix",
    type=click.IntRange(0, _MAX_PREFIX_LENGTH),
    required=True,
    help="Target prefix length.",
)
@click.option(
    "--limit",
    type=click.IntRange(1, _MAX_SUBNET_LIMIT),
    default=_DEFAULT_SUBNET_LIMIT,
    show_default=True,
    help="Maximum subnets.",
)
@click.argument("cidr")
def subnet_split_command(cidr: str, new_prefix: int, limit: int) -> list[dict[str, Any]]:
    """Split a CIDR block into smaller subnets."""
    try:
        return split_cidr(cidr, new_prefix, limit=limit)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc


@networking_group.command(name="cidr-contains")
@common_cli_options()
@click.option("--within", is_flag=True, help="Exit non-zero when the address is not contained.")
@click.argument("cidr")
@click.argument("address")
def cidr_contains_command(cidr: str, address: str, *, within: bool) -> list[dict[str, Any]]:
    """Check whether an IP address belongs to a CIDR network."""
    try:
        row = cidr_contains(cidr, address)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    if within and not row["contained"]:
        raise click.ClickException(f"{row['address']} is not contained in {row['network']}")
    return [row]


@networking_group.command(name="mac-format")
@common_cli_options()
@click.option(
    "--style",
    type=click.Choice(["colon", "hyphen", "plain", "cisco"], case_sensitive=False),
    default="colon",
    show_default=True,
    help="Output notation.",
)
@click.argument("address")
def mac_format_command(address: str, style: str) -> list[dict[str, Any]]:
    """Format and classify a MAC address in a chosen notation."""
    try:
        return [format_mac(address, style.lower())]
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
