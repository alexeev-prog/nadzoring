"""ARP-related CLI commands."""

from datetime import UTC, datetime
from functools import partial
from logging import Logger
from typing import Any, Never

import click
from scapy.all import ARP, Ether, sniff
from tqdm import tqdm

from nadzoring.arp import (
    ARPCache,
    ARPCacheRetrievalError,
    ARPEntry,
    ARPSpoofingDetector,
    SpoofingAlert,
)
from nadzoring.arp.realtime import ARPRealtimeDetector
from nadzoring.arp.scan import arp_scan
from nadzoring.logger import get_logger
from nadzoring.utils.decorators import common_cli_options
from nadzoring.utils.timeout import TimeoutConfig

logger: Logger = get_logger(__name__)
_DEFAULT_REPLY_TIMEOUT: float = 2.0


def _announce_monitoring(interface: str | None, *, quiet: bool) -> None:
    """Print the monitoring start banner unless quiet."""
    if not quiet:
        interface_label = interface or "all interfaces"
        click.echo(f"Monitoring ARP spoofing on {interface_label}...\nPress Ctrl+C to stop.")


def _record_packet(
    packet: Any,
    *,
    detector: ARPRealtimeDetector,
    alerts: list[dict[str, Any]],
    interface: str | None,
    quiet: bool,
) -> None:
    """Process one captured packet and collect any alert."""
    alert: str | None = detector.process_packet(packet)
    if alert:
        alert_dict: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "interface": interface or "all",
            "message": alert,
            "src_ip": getattr(packet[ARP], "psrc", "unknown"),
            "src_mac": getattr(packet[Ether], "src", "unknown"),
        }
        alerts.append(alert_dict)
        if not quiet:
            click.secho(f"\n! {alert}", fg="red", bold=True)


@click.group(name="arp")
def arp_group() -> None:
    """ARP cache and spoofing detection commands."""


@arp_group.command(name="cache")
@common_cli_options()
def show_cache() -> list[dict[str, Any]]:
    """Show current ARP cache table."""
    try:
        cache = ARPCache()
        entries: list[ARPEntry] = cache.get_cache()
    except ARPCacheRetrievalError as error:
        raise click.ClickException(str(error)) from error

    return [
        {
            "ip_address": entry.ip_address,
            "mac_address": entry.mac_address or "(incomplete)",
            "interface": entry.interface,
            "state": entry.state.value,
        }
        for entry in entries
    ]


@arp_group.command(name="detect-spoofing")
@common_cli_options(include_quiet=True)
@click.argument("interfaces", nargs=-1, required=False)
def detect_spoofing(interfaces: tuple[str, ...], *, quiet: bool) -> list[dict[str, Any]]:
    """
    Detect potential ARP spoofing attacks on one or more interfaces.

    If no interfaces specified, checks all interfaces.
    """
    try:
        cache = ARPCache()
        all_entries: list[ARPEntry] = cache.get_cache()
    except ARPCacheRetrievalError as error:
        raise click.ClickException(str(error)) from error

    if interfaces:
        entries: list[ARPEntry] = [entry for entry in all_entries if entry.interface in interfaces]
        if not entries and not quiet:
            joined_interfaces = ", ".join(interfaces)
            click.echo(
                f"No ARP entries found for interfaces: {joined_interfaces}",
                err=True,
            )
    else:
        entries = all_entries

    detector = ARPSpoofingDetector(cache)

    all_alerts: list[SpoofingAlert] = detector.detect()

    interfaces_to_check: list[str] = list({entry.interface for entry in entries})

    total: int = len(interfaces_to_check)
    pbar: tqdm[Never] | None = None if quiet else tqdm(total=total, desc="Analyzing interfaces", unit="iface")

    results: list[dict[str, str]] = []
    for interface in interfaces_to_check:
        interface_alerts: list[SpoofingAlert] = [alert for alert in all_alerts if interface in alert.interfaces]

        results.extend(
            {
                "alert_type": alert.alert_type,
                "ip_address": alert.ip_address,
                "mac_address": alert.mac_address,
                "interface": interface,
                "description": alert.description,
            }
            for alert in interface_alerts
        )

        if pbar:
            pbar.set_description(f"Analyzing {interface}")
            pbar.update(1)

    if pbar:
        pbar.close()

    return results


@arp_group.command(name="monitor-spoofing")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.option(
    "--interface",
    "-i",
    default=None,
    help="Network interface to monitor (default: all interfaces).",
)
@click.option(
    "--count",
    "-c",
    default=10,
    help="Number of packets to capture (default: 10).",
    show_default=True,
)
def monitor_spoofing(
    interface: str | None,
    count: int,
    timeout_config: TimeoutConfig,
    *,
    quiet: bool,
) -> list[dict[str, Any]]:
    """
    Monitor network for ARP spoofing attacks in real-time.

    Captures ARP packets on the specified interface and detects potential
    spoofing attacks by tracking IP-to-MAC mappings.
    """
    alerts: list[dict[str, Any]] = []

    try:
        detector = ARPRealtimeDetector()
        _announce_monitoring(interface, quiet=quiet)
        packet_callback = partial(
            _record_packet,
            detector=detector,
            alerts=alerts,
            interface=interface,
            quiet=quiet,
        )

        packets = sniff(
            iface=interface,
            filter="arp",
            prn=packet_callback,
            store=False,
            count=count if count > 0 else None,
            timeout=timeout_config.lifetime if timeout_config.lifetime > 0 else None,
        )

    except KeyboardInterrupt:
        if not quiet:
            click.echo("\n\nMonitoring stopped by user.")
    except Exception as error:
        raise click.ClickException(f"Monitoring failed: {error}") from error
    else:
        if not quiet:
            click.echo(f"\nCaptured {len(packets)} ARP packets.")

    return alerts


@arp_group.command(name="scan")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("subnet", required=True)
@click.option("--interface", "-i", default=None, help="Interface to send ARP requests on.")
@click.option(
    "--reply-timeout",
    "scan_timeout",
    type=float,
    default=_DEFAULT_REPLY_TIMEOUT,
    show_default=True,
    help="Reply timeout.",
)
@click.option("--include-cache", is_flag=True, help="Merge hosts already present in the ARP cache.")
def scan_subnet_command(
    subnet: str,
    interface: str | None,
    scan_timeout: float,
    timeout_config: TimeoutConfig,
    *,
    include_cache: bool,
) -> list[dict[str, Any]]:
    """Discover live hosts in a local IPv4 subnet with ARP requests."""
    return arp_scan(
        subnet,
        interface=interface,
        timeout=max(0.1, scan_timeout),
        include_cache=include_cache,
    )
