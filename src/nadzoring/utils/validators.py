"""
Input validation utilities.

Each function is responsible for a single validation concern (SRP).
Validators return ``bool`` and never raise; higher-level callers that
want exceptions should use :mod:`nadzoring.utils.errors`.
"""

import re
import socket
from ipaddress import AddressValueError, ip_address
from re import Pattern

from nadzoring._native import dispatch

_DOMAIN_LABEL: str = r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
_DOMAIN_PATTERN: Pattern[str] = re.compile(
    rf"^{_DOMAIN_LABEL}(?:\.{_DOMAIN_LABEL})*$",
    re.IGNORECASE,
)

_MAX_DOMAIN_LENGTH: int = 255
_MAX_LABEL_LENGTH: int = 63

_PORT_MIN: int = 1
_PORT_MAX: int = 65535


def _validate_domain_python(domain: str) -> bool:
    """Validate a domain name with the pure-Python fallback."""
    if len(domain) > _MAX_DOMAIN_LENGTH:
        return False
    trimmed = domain.removesuffix(".")
    return bool(_DOMAIN_PATTERN.match(trimmed))


def validate_domain(domain: str) -> bool:
    """
    Validate a domain name against standard naming conventions.

    Checks total length (≤ 255), optional trailing dot, and per-label
    character rules (1-63 chars, alphanumeric + hyphens, no leading or
    trailing hyphens).

    Args:
        domain: Domain name string to validate.

    Returns:
        ``True`` if the format is valid, ``False`` otherwise.

    Examples:
        >>> validate_domain("example.com")
        True
        >>> validate_domain("-bad.example.com")
        False
        >>> validate_domain("a" * 256)
        False

    """
    if not isinstance(domain, str) or not domain:
        return False
    return dispatch("validate_domain", _validate_domain_python, domain)


def _validate_ip_python(ip: str) -> bool:
    """Validate an IPv4/IPv6 address with the pure-Python fallback."""
    try:
        ip_address(ip)
    except (ValueError, AddressValueError):
        return False
    return True


def validate_ip(ip: str) -> bool:
    """
    Check whether a string is a valid IPv4 or IPv6 address.

    Args:
        ip: IP address string to validate.

    Returns:
        ``True`` if the string is a valid address, ``False`` otherwise.

    Examples:
        >>> validate_ip("8.8.8.8")
        True
        >>> validate_ip("::1")
        True
        >>> validate_ip("not-an-ip")
        False

    """
    if not isinstance(ip, str) or not ip:
        return False
    if "%" in ip:
        return _validate_ip_python(ip)
    return dispatch("validate_ip", _validate_ip_python, ip)


def _validate_ipv4_python(ip: str) -> bool:
    """Validate an IPv4 address with the pure-Python fallback."""
    try:
        return ip_address(ip).version == 4
    except (ValueError, AddressValueError):
        return False


def validate_ipv4(ip: str) -> bool:
    """
    Check whether a string is a valid IPv4 address.

    Args:
        ip: IP address string to validate.

    Returns:
        ``True`` for valid IPv4 addresses only.

    Examples:
        >>> validate_ipv4("192.168.1.1")
        True
        >>> validate_ipv4("::1")
        False

    """
    if not isinstance(ip, str) or not ip:
        return False
    return dispatch("validate_ipv4", _validate_ipv4_python, ip)


def _validate_ipv6_python(ip: str) -> bool:
    """Validate an IPv6 address with the pure-Python fallback."""
    try:
        return ip_address(ip).version == 6
    except (ValueError, AddressValueError):
        return False


def validate_ipv6(ip: str) -> bool:
    """
    Check whether a string is a valid IPv6 address.

    Args:
        ip: IP address string to validate.

    Returns:
        ``True`` for valid IPv6 addresses only.

    Examples:
        >>> validate_ipv6("::1")
        True
        >>> validate_ipv6("8.8.8.8")
        False

    """
    if not isinstance(ip, str) or not ip:
        return False
    if "%" in ip:
        return _validate_ipv6_python(ip)
    return dispatch("validate_ipv6", _validate_ipv6_python, ip)


def _validate_domains_python(values: list[str]) -> list[bool]:
    """Validate a batch of domains with the pure-Python fallback."""
    return [validate_domain(value) for value in values]


def validate_domains(values: list[str]) -> list[bool]:
    """Validate a batch of domain names, preserving order.

    Args:
        values: Domain names to validate.

    Returns:
        Boolean results aligned with ``values``.
    """
    if any(not isinstance(value, str) for value in values):
        return _validate_domains_python(values)
    return dispatch("validate_domains", _validate_domains_python, values)


def _validate_ips_python(values: list[str]) -> list[bool]:
    """Validate a batch of IP addresses with the pure-Python fallback."""
    return [validate_ip(value) for value in values]


def validate_ips(values: list[str]) -> list[bool]:
    """Validate a batch of IPv4/IPv6 addresses, preserving order.

    Args:
        values: IP address strings to validate.

    Returns:
        Boolean results aligned with ``values``.
    """
    if any(not isinstance(value, str) for value in values):
        return _validate_ips_python(values)
    if any("%" in value for value in values):
        return _validate_ips_python(values)
    return dispatch("validate_ips", _validate_ips_python, values)


def validate_port(port: int) -> bool:
    """
    Check whether an integer is a valid TCP/UDP port number.

    Args:
        port: Port number to validate.

    Returns:
        ``True`` when *port* is in the range 1-65535.

    Examples:
        >>> validate_port(80)
        True
        >>> validate_port(0)
        False
        >>> validate_port(65536)
        False

    """
    if isinstance(port, bool) or not isinstance(port, int):
        return False
    return _PORT_MIN <= port <= _PORT_MAX


def resolve_hostname(hostname: str) -> str | None:
    """
    Resolve a hostname to its IPv4 address via the system DNS resolver.

    Args:
        hostname: Hostname to resolve (e.g. ``"example.com"``).

    Returns:
        IPv4 address string on success, or ``None`` if resolution fails.

    Examples:
        >>> ip = resolve_hostname("localhost")
        >>> ip == "127.0.0.1"
        True
        >>> resolve_hostname("this.domain.does.not.exist.invalid")
        # returns None

    """
    if not isinstance(hostname, str) or not hostname.strip():
        return None
    try:
        return socket.gethostbyname(hostname)
    except (OSError, UnicodeError, ValueError):
        return None
