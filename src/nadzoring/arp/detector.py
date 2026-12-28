"""ARP spoofing detection logic."""

from collections import defaultdict

from nadzoring.arp.cache import ARPCache
from nadzoring.arp.models import ARPEntry, SpoofingAlert


class ARPSpoofingDetector:
    """
    Detects potential ARP spoofing attacks.

    Analyses ARP cache entries to identify spoofing attempts by detecting
    duplicate MAC addresses across different IPs or duplicate IP addresses
    across different MACs.

    Attributes:
        cache: :class:`ARPCache` instance used to retrieve ARP entries.

    """

    def __init__(self, cache: ARPCache) -> None:
        """
        Initialise the detector with an ARP cache.

        Args:
            cache: :class:`ARPCache` instance for retrieving ARP entries.

        """
        self.cache = cache

    def detect(self) -> list[SpoofingAlert]:
        """
        Detect potential ARP spoofing in the current cache.

        Analyses all ARP entries and generates alerts for two suspicious
        patterns:

        * **duplicate_mac** — same MAC address associated with multiple IPs
        * **duplicate_ip** — same IP address associated with multiple MACs

        Returns:
            List of :class:`SpoofingAlert` objects for each detected anomaly.

        """
        entries: list[ARPEntry] = self.cache.get_cache()
        alerts: list[SpoofingAlert] = []

        valid_entries: list[ARPEntry] = [candidate for candidate in entries if candidate.has_mac]

        mac_to_entries: dict[str, list[ARPEntry]] = defaultdict(list)
        for valid_entry in valid_entries:
            if valid_entry.mac_address:
                mac_to_entries[valid_entry.mac_address].append(valid_entry)

        for mac, mac_entries in mac_to_entries.items():
            if len(mac_entries) > 1:
                ips: list[str] = [mac_entry.ip_address for mac_entry in mac_entries]
                interfaces: list[str] = list({mac_entry.interface for mac_entry in mac_entries})
                alerts.append(
                    SpoofingAlert(
                        alert_type="duplicate_mac",
                        ip_address=ips[0],
                        mac_address=mac,
                        interfaces=interfaces,
                        description=(
                            "MAC address {} is used by IPs: {}. This could indicate ARP spoofing.".format(
                                mac,
                                ", ".join(ips),
                            )
                        ),
                    )
                )

        ip_to_entries: dict[str, list[ARPEntry]] = defaultdict(list)
        for valid_ip_entry in valid_entries:
            ip_to_entries[valid_ip_entry.ip_address].append(valid_ip_entry)

        for ip, ip_entries in ip_to_entries.items():
            if len(ip_entries) > 1:
                macs: list[str] = [ip_entry.mac_address for ip_entry in ip_entries if ip_entry.mac_address]
                interfaces = list({ip_entry.interface for ip_entry in ip_entries})
                alerts.append(
                    SpoofingAlert(
                        alert_type="duplicate_ip",
                        ip_address=ip,
                        mac_address=macs[0],
                        interfaces=interfaces,
                        description=(
                            "IP address {} is claimed by MACs: {}. This is a strong indicator of ARP spoofing.".format(
                                ip,
                                ", ".join(macs),
                            )
                        ),
                    )
                )

        return alerts
