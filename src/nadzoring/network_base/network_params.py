"""
Get network params on Linux, Windows.

The script returns the result of parsing the execution of standard
Linux and Windows commands. A dictionary with basic
parameters of the default network interface is returned.
The basic parameters include: the name of the network interface,
local v4 and v6 ip addresses, the default gateway address,
and the mac address of the network interface.

On some linux machines, the net-tools package must be installed,
because the route command doesn't work without it (example: Ubuntu):
sudo apt install net-tools

In addition to the above package, no third-party libraries
are required for the script to work.
"""

import shlex
from ipaddress import IPv4Address
from logging import Logger
from platform import system
from socket import gethostbyname
from subprocess import CalledProcessError, check_output, run

import requests

from nadzoring.logger import get_logger
from nadzoring.utils.additional import grep_in_line

logger: Logger = get_logger(__name__)


def public_ip() -> str:
    """
    Getting an external IP address by accessing the service api: https://api.ipify.org/.

    Returns:
        str: public IP

    """
    try:
        return str(requests.get("https://api.ipify.org/", timeout=10).text)
    except Exception:
        logger.exception("Raised exception when try to access https://api.ipify.org/")
        return "127.0.0.1"


def _get_linux_network_info() -> dict[str, str | None]:
    """Get network information for Linux systems."""
    interface_info: dict[str, str | None] = _get_linux_interface_info()
    gateway_ip: str | None = _get_linux_gateway()
    mac_address: str | None = _get_linux_mac_address(interface_info.get("name"))

    return {
        "Default Interface": interface_info.get("name"),
        "IPv4 address": interface_info.get("ipv4"),
        "IPv6 address": interface_info.get("ipv6"),
        "Router ip-address": gateway_ip,
        "MAC-address": mac_address,
        "Public IP address": public_ip(),
    }


def _parse_linux_interface(output: str) -> dict[str, str | None]:
    """Parse interface name and IP addresses from ``ip`` output."""
    up_interfaces = grep_in_line(output, filter_key="UP")
    if not up_interfaces:
        return {"name": None, "ipv4": None, "ipv6": None}
    parts = up_interfaces[0].split()
    return {
        "name": parts[0].strip() if len(parts) > 0 else None,
        "ipv4": parts[2].strip().split("/")[0] if len(parts) > 2 else None,
        "ipv6": parts[3].strip().split("/")[0] if len(parts) > 3 else None,
    }


def _get_linux_interface_info() -> dict[str, str | None]:
    """Extract interface name and IP addresses on Linux."""
    try:
        result = run(shlex.split("ip -h -br a"), capture_output=True, text=True, check=True)
        return _parse_linux_interface(result.stdout)
    except (CalledProcessError, IndexError, AttributeError):
        logger.exception("Failed to get Linux interface information")
        return {"name": None, "ipv4": None, "ipv6": None}


def _resolve_gateway(gateway_candidate: str) -> str | None:
    """Validate a gateway IP and resolve it through DNS if possible."""
    try:
        IPv4Address(gateway_candidate)
    except Exception:
        logger.exception("Invalid gateway IP format")
        return None
    try:
        return gethostbyname(gateway_candidate)
    except Exception:
        logger.exception("Failed to resolve gateway hostname")
        return gateway_candidate


def _get_linux_gateway() -> str | None:
    """Get default gateway on Linux."""
    try:
        route_output: str = check_output(shlex.split("route -n")).decode()
        ug_lines: list[str] = grep_in_line(route_output, filter_key="UG")
        if not ug_lines:
            logger.error("No gateway found in route table")
            return None
        gateway_candidate: str = ug_lines[0].split()[1]
    except (CalledProcessError, IndexError):
        logger.exception("Failed to get Linux gateway")
        return None
    return _resolve_gateway(gateway_candidate)


def _extract_mac_address(mac_lines: list[str]) -> str | None:
    """Extract a MAC address from ``ifconfig`` output lines."""
    if not mac_lines:
        return None
    parts: list[str] = mac_lines[0].split()
    for index, part in enumerate(parts):
        if part in {"ether", "HWaddr"} and index + 1 < len(parts):
            return parts[index + 1]
    return None


def _get_linux_mac_address(interface_name: str | None) -> str | None:
    """Get MAC address for a specific interface on Linux."""
    if not interface_name:
        return None

    try:
        ifconfig_output: str = check_output(shlex.split(f"ifconfig {interface_name}")).decode()
        mac_lines: list[str] = grep_in_line(ifconfig_output, filter_key=["ether", "HWaddr"])
    except (CalledProcessError, IndexError, AttributeError):
        logger.exception("Failed to get Linux MAC address")
        return None
    return _extract_mac_address(mac_lines)


def _get_windows_network_info() -> dict[str, str | None]:
    """Get network information for Windows systems."""
    try:
        network_configs: list[str] = _parse_windows_network_configs()
        enabled_interface: list[str] | None = _find_enabled_interface(network_configs)

        if enabled_interface:
            return _extract_interface_details(enabled_interface)

    except Exception:
        logger.exception("Failed to get Windows network information")

    return _create_empty_network_info()


def _parse_windows_network_configs() -> list[str]:
    """Parse Windows network configuration output."""
    raw_output: str = check_output(
        shlex.split("wmic nicconfig get IPAddress, MACAddress, IPEnabled, SettingID, DefaultIPGateway /value"),
    ).decode("cp866")

    config_blocks: list[str] = []
    current_block: list[str] = []

    for line in raw_output.strip().split("\r\r\n"):
        stripped_line = line.strip()
        if stripped_line:
            current_block.append(stripped_line)
        elif current_block:
            config_blocks.append("~".join(current_block))
            current_block = []

    if current_block:
        config_blocks.append("~".join(current_block))

    return config_blocks


def _find_enabled_interface(config_blocks: list[str]) -> list[str] | None:
    """Find the first enabled network interface."""
    for block in config_blocks:
        parts: list[str] = block.split("~")
        for part in parts:
            if part.startswith("IPEnabled=") and part.split("=")[1] == "TRUE":
                return parts
    return None


def _apply_ip_addresses(details: dict[str, str | None], value: str) -> None:
    """Populate IPv4 and IPv6 addresses from a Windows IPAddress value."""
    ip_list: list[str] = value.replace("{", "").replace("}", "").split(",")
    if len(ip_list) > 0:
        details["IPv4 address"] = ip_list[0].replace('"', "")
    if len(ip_list) > 1:
        details["IPv6 address"] = ip_list[1].replace('"', "")


def _apply_interface_part(details: dict[str, str | None], part: str) -> None:
    """Apply one ``Key=Value`` interface attribute to a details mapping."""
    if not part or "=" not in part:
        return
    key, value = part.split("=", 1)
    if not value:
        return
    if key == "SettingID":
        details["Default Interface"] = value
    elif key == "DefaultIPGateway":
        details["Router ip-address"] = value.replace("{", "").replace("}", "").replace('"', "")
    elif key == "MACAddress":
        details["MAC-address"] = value
    elif key == "IPAddress":
        _apply_ip_addresses(details, value)


def _extract_interface_details(interface_parts: list[str]) -> dict[str, str | None]:
    """Extract detailed information from an interface configuration."""
    details: dict[str, str | None] = {
        "Default Interface": None,
        "IPv4 address": None,
        "IPv6 address": None,
        "Router ip-address": None,
        "MAC-address": None,
        "Public IP address": public_ip(),
    }
    for part in interface_parts:
        _apply_interface_part(details, part)
    return details


def _create_empty_network_info() -> dict[str, str | None]:
    """Create empty network information dictionary."""
    return {
        "Default Interface": None,
        "IPv4 address": None,
        "IPv6 address": None,
        "Router ip-address": None,
        "MAC-address": None,
        "Public IP address": None,
    }


def network_param() -> dict[str, str | None] | None:
    """
    Get basic network parameters for the current system.

    Returns:
        Dictionary with network interface information or None if OS not supported.

    """
    operating_system: str = system()

    if operating_system == "Linux":
        return _get_linux_network_info()
    if operating_system == "Windows":
        return _get_windows_network_info()

    logger.warning("Unsupported operating system: %s", operating_system)

    return None
