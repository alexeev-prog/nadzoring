"""Public provider and ASN context for blocking diagnostics.

Knowing the current ASN and organization helps separate a local resolver or
router issue from an operator-wide filtering policy.  The lookup is optional
and degrades to an explicit error when external APIs are unavailable.
"""

import re
import socket
from logging import Logger
from time import perf_counter
from typing import Any

import requests

from nadzoring.blocking.constants import HTTP_USER_AGENT
from nadzoring.blocking.models import LayerReport, ProviderInfo
from nadzoring.logger import get_logger
from nadzoring.network_base.route_table import get_route_table
from nadzoring.utils.timeout import (
    OperationTimeoutError,
    TimeoutConfig,
    timeout_context,
)

logger: Logger = get_logger(__name__)

_IPINFO_URL: str = "https://ipinfo.io/json"
_IPAPI_URL: str = "https://ipapi.co/json/"
_RIPE_URL: str = "https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}"
_ASN_PATTERN = re.compile(r"\bAS(\d+)\b", re.IGNORECASE)


def _fetch_json(url: str, timeout_config: TimeoutConfig) -> dict[str, Any] | None:
    """Fetch a JSON object, returning ``None`` on any expected failure."""
    try:
        response = requests.get(
            url,
            timeout=(timeout_config.connect, timeout_config.read),
            headers={"Accept": "application/json", "User-Agent": HTTP_USER_AGENT},
        )
        response.raise_for_status()
        payload = response.json()
    except requests.RequestException as exc:
        logger.debug("Provider lookup failed for %s: %s", url, exc)
        return None
    except ValueError:
        return None
    return payload if isinstance(payload, dict) else None


def _parse_asn(value: Any) -> str | None:
    """Extract an ``AS<number>`` token from an organization string."""
    if not isinstance(value, str):
        return None
    match = _ASN_PATTERN.search(value)
    return f"AS{match.group(1)}" if match else None


def _local_context() -> tuple[str | None, str | None]:
    """Return the local outbound IP and default gateway when available."""
    local_ip: str | None = None
    sock: socket.socket | None = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("1.1.1.1", 80))
        local_ip = str(sock.getsockname()[0])
    except OSError as exc:
        logger.debug("Local IP detection failed: %s", exc)
    finally:
        if sock is not None:
            sock.close()

    gateway: str | None = None
    for entry in get_route_table():
        if entry.destination in {"default", "0.0.0.0"} and entry.gateway not in {"0.0.0.0", ""}:
            gateway = entry.gateway
            break
    return local_ip, gateway


def _from_ipinfo(payload: dict[str, Any], source: str) -> dict[str, str | None]:
    """Map an ipinfo.io response into provider fields."""
    org = str(payload.get("org") or "") or None
    return {
        "public_ip": str(payload.get("ip") or "") or None,
        "asn": _parse_asn(org),
        "organization": org,
        "city": str(payload.get("city") or "") or None,
        "region": str(payload.get("region") or "") or None,
        "country": str(payload.get("country") or "") or None,
        "source": source,
    }


def _from_ipapi(payload: dict[str, Any], source: str) -> dict[str, str | None]:
    """Map an ipapi.co response into provider fields."""
    asn_value = payload.get("asn")
    org = str(payload.get("org") or "") or None
    return {
        "public_ip": str(payload.get("ip") or "") or None,
        "asn": _parse_asn(asn_value) or _parse_asn(org),
        "organization": org,
        "city": str(payload.get("city") or "") or None,
        "region": str(payload.get("region") or "") or None,
        "country": str(payload.get("country_name") or payload.get("country") or "") or None,
        "source": source,
    }


def _enrich_with_ripe(fields: dict[str, str | None], timeout_config: TimeoutConfig) -> None:
    """Fill a missing ASN and organization from RIPE Stat in place."""
    public_ip = fields.get("public_ip")
    if not public_ip or (fields.get("asn") and fields.get("organization")):
        return
    payload = _fetch_json(_RIPE_URL.format(ip=public_ip), timeout_config)
    if payload is None:
        return
    data = payload.get("data")
    if not isinstance(data, dict):
        return
    asns = data.get("asns")
    if isinstance(asns, list) and asns and isinstance(asns[0], dict):
        number = asns[0].get("asn")
        holder = asns[0].get("holder")
        if fields.get("asn") is None and isinstance(number, int):
            fields["asn"] = f"AS{number}"
        if fields.get("organization") is None and isinstance(holder, str):
            fields["organization"] = holder


def _empty_fields() -> dict[str, str | None]:
    """Return an empty provider field mapping."""
    return {
        "public_ip": None,
        "asn": None,
        "organization": None,
        "city": None,
        "region": None,
        "country": None,
        "source": None,
    }


def _lookup_fields(timeout_config: TimeoutConfig) -> dict[str, str | None]:
    """Query provider APIs and enrich the result with RIPE data."""
    payload = _fetch_json(_IPINFO_URL, timeout_config)
    if payload is None:
        fallback = _fetch_json(_IPAPI_URL, timeout_config)
        fields = _empty_fields() if fallback is None else _from_ipapi(fallback, "ipapi.co")
    else:
        fields = _from_ipinfo(payload, "ipinfo.io")
    _enrich_with_ripe(fields, timeout_config)
    return fields


def _layer(status: str, reason: str, detail: str, confidence: str, duration_ms: float | None = None) -> LayerReport:
    """Build a provider layer report."""
    return {
        "layer": "provider",
        "status": status,  # type: ignore[typeddict-item]
        "reason": reason,
        "detail": detail,
        "error": detail if status in {"blocked", "suspicious", "error", "inconclusive"} else None,
        "confidence": confidence,  # type: ignore[typeddict-item]
        "duration_ms": duration_ms,
    }


def detect_provider(*, timeout_config: TimeoutConfig | None = None) -> ProviderInfo:
    """Describe the current public provider and local network context.

    Args:
        timeout_config: Unified timeout configuration.

    Returns:
        Provider information.  External lookup failures are returned in the
        ``error`` field; local IP and gateway are still reported when
        available.
    """
    config = timeout_config or TimeoutConfig()
    start = perf_counter()
    local_ip, gateway = _local_context()

    try:
        with timeout_context(config):
            fields = _lookup_fields(config)
    except OperationTimeoutError:
        duration = round((perf_counter() - start) * 1000, 2)
        layer = _layer("error", "provider_timeout", "Provider lookup exceeded its lifetime timeout.", "high", duration)
        return {
            "layer": layer,
            "public_ip": None,
            "asn": None,
            "organization": None,
            "city": None,
            "region": None,
            "country": None,
            "local_ip": local_ip,
            "gateway": gateway,
            "source": None,
            "error": "Provider lookup exceeded its lifetime timeout",
        }

    public_ip = fields["public_ip"]
    if not public_ip:
        duration = round((perf_counter() - start) * 1000, 2)
        layer = _layer(
            "error",
            "provider_unavailable",
            "No provider API could determine the public IP.",
            "low",
            duration,
        )
        return {
            "layer": layer,
            "public_ip": None,
            "asn": None,
            "organization": None,
            "city": None,
            "region": None,
            "country": None,
            "local_ip": local_ip,
            "gateway": gateway,
            "source": None,
            "error": "No provider API could determine the public IP",
        }

    location = ", ".join(value for value in (fields["city"], fields["region"], fields["country"]) if value)
    identity = " ".join(value for value in (fields["asn"], fields["organization"]) if value) or "unknown provider"
    location_suffix = f", {location}" if location else ""
    detail = f"{public_ip} ({identity}){location_suffix}"
    layer = _layer("ok", "provider_detected", detail, "high", round((perf_counter() - start) * 1000, 2))
    return {
        "layer": layer,
        "public_ip": public_ip,
        "asn": fields["asn"],
        "organization": fields["organization"],
        "city": fields["city"],
        "region": fields["region"],
        "country": fields["country"],
        "local_ip": local_ip,
        "gateway": gateway,
        "source": fields["source"],
        "error": None,
    }
