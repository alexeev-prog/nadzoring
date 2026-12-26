"""Offline email address syntax validation.

The validator checks RFC 5321/5322-inspired practical rules and IDN domains.
It does not contact the domain and does not verify that the mailbox exists.
"""

from __future__ import annotations

import re
from re import Pattern
from typing import Any

from nadzoring.utils.validators import validate_domain

_LOCAL_PATTERN: Pattern[str] = re.compile(r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]+$")
_MAX_LOCAL_LENGTH: int = 64
_MAX_ADDRESS_LENGTH: int = 254


def _validate_local(local: str) -> list[str]:
    """Return syntax issues for the local part of an address."""
    issues: list[str] = []
    if not local:
        issues.append("Local part is empty")
        return issues
    if len(local) > _MAX_LOCAL_LENGTH:
        issues.append(f"Local part exceeds {_MAX_LOCAL_LENGTH} characters")
    if not _LOCAL_PATTERN.match(local):
        issues.append("Local part contains disallowed characters")
    if local.startswith(".") or local.endswith("."):
        issues.append("Local part must not start or end with a dot")
    if ".." in local:
        issues.append("Local part must not contain consecutive dots")
    return issues


def _validate_domain_part(domain: str) -> tuple[str | None, list[str]]:
    """Validate and ASCII-encode the domain part of an address."""
    issues: list[str] = []
    try:
        ascii_domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        return None, ["Domain is not a valid IDN"]
    if not validate_domain(ascii_domain):
        issues.append("Domain part is not a valid hostname")
    return ascii_domain, issues


def validate_email_format(value: str) -> dict[str, Any]:
    """Validate an email address without any network access.

    Args:
        value: Candidate address.

    Returns:
        Report with ``input``, ``valid``, ``local``, ``domain``,
        ``ascii_domain`` and ``issues``.
    """
    address = value.strip()
    report: dict[str, Any] = {
        "input": address,
        "valid": False,
        "local": None,
        "domain": None,
        "ascii_domain": None,
        "issues": [],
    }
    issues: list[str] = report["issues"]

    if not address:
        issues.append("Address is empty")
        return report
    if len(address) > _MAX_ADDRESS_LENGTH:
        issues.append(f"Address exceeds {_MAX_ADDRESS_LENGTH} characters")
    if address.count("@") != 1:
        issues.append("Address must contain exactly one @")
        return report

    local, domain = address.rsplit("@", 1)
    report["local"] = local
    report["domain"] = domain
    issues.extend(_validate_local(local))

    ascii_domain, domain_issues = _validate_domain_part(domain)
    report["ascii_domain"] = ascii_domain
    issues.extend(domain_issues)

    report["valid"] = not issues
    return report
