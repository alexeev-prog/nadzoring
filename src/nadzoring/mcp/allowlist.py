"""Fail-closed allowlist of read-only CLI commands exposed through ``run_command``."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from nadzoring.mcp.validation import _HIDDEN_PARAMS
from nadzoring.web.runner import validate_values

READ_ONLY_COMMAND_IDS: tuple[str, ...] = (
    "arp cache",
    "arp detect-spoofing",
    "arp scan",
    "asn ip",
    "asn route-announce",
    "block check",
    "block dns",
    "block http",
    "block methods",
    "block protocols",
    "block provider",
    "block quic",
    "block registry",
    "block report",
    "block status",
    "block tcp",
    "block tls",
    "config path",
    "config show",
    "core changelog",
    "core check-deps",
    "core check-network",
    "core check-permissions",
    "core doctor",
    "core version",
    "crypto cert-inspect",
    "crypto https-audit",
    "crypto ssh-banner",
    "crypto ssh-fingerprint",
    "crypto tls-audit",
    "dns benchmark",
    "dns check",
    "dns compare",
    "dns dnssec",
    "dns doh",
    "dns health",
    "dns idn",
    "dns monitor-report",
    "dns poisoning",
    "dns resolve",
    "dns reverse",
    "dns trace",
    "dns validate-email-format",
    "dns whois",
    "dns zone",
    "history path",
    "history show",
    "history summary",
    "history trend",
    "http headers",
    "http methods",
    "http sitemap",
    "http status",
    "http tls",
    "infosec crypto-audit",
    "infosec hash",
    "infosec policy",
    "network-base bandwidth-test",
    "network-base connections",
    "network-base detect-service",
    "network-base dns-leak-test",
    "network-base domain-info",
    "network-base geolocation",
    "network-base host-to-ip",
    "network-base http-ping",
    "network-base interface",
    "network-base mac",
    "network-base mtr",
    "network-base params",
    "network-base parse-url",
    "network-base ping",
    "network-base port-scan",
    "network-base port-service",
    "network-base route",
    "network-base subnet",
    "network-base tcp-ping",
    "network-base traceroute",
    "network-base whois",
    "networking cidr-contains",
    "networking ip-info",
    "networking mac",
    "networking mac-format",
    "networking resolve",
    "networking service",
    "networking subnet",
    "networking subnet-split",
    "pentest exposure",
    "pentest headers",
    "pentest recon",
    "pentest tls",
    "pipeline diff",
    "pipeline list",
    "pipeline show",
    "pipeline templates",
    "pipeline versions",
    "security check-caa",
    "security check-dane",
    "security check-email",
    "security check-headers",
    "security check-hsts",
    "security check-open-ports",
    "security check-ssl",
    "security ct-log",
    "security hash",
    "security owasp",
    "security password-strength",
    "security subdomains",
    "thirdparty check",
    "thirdparty list",
    "thirdparty show",
    "trace site",
)

READ_ONLY_COMMAND_SET: frozenset[str] = frozenset(READ_ONLY_COMMAND_IDS)


def validate_run_command_values(
    entry: dict[str, Any],
    args: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Validate ``run_command`` arguments against catalog metadata.

    Hidden and formatting parameters are rejected before runner execution.

    Args:
        entry: Catalog entry for an allowlisted command.
        args: Optional argument mapping keyed by catalog parameter names.

    Returns:
        Normalised values accepted by :func:`nadzoring.web.runner.run_command`.

    Raises:
        ValueError: For hidden, unknown, missing or invalid arguments.
    """
    if args is None:
        raw: dict[str, Any] = {}
    elif isinstance(args, Mapping):
        raw = dict(args)
    else:
        raise TypeError("'args' must be an object")
    visible = {
        str(param["name"]): param
        for param in entry["params"]
        if not param.get("hidden") and param["name"] not in _HIDDEN_PARAMS
    }
    for key in raw:
        if key in _HIDDEN_PARAMS:
            raise ValueError(f"Parameter is not allowed for {entry['id']}: {key}")
        if key not in visible:
            raise ValueError(f"Unknown parameter for {entry['id']}: {key}")
    return validate_values(entry, raw)
