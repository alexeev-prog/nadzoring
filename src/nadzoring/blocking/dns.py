"""DNS-layer filtering detection.

The probe compares the system resolver with an out-of-band control path
(DNS-over-HTTPS and public UDP resolvers).  A blocked name is reported only
when the control path resolves records while the system path does not, or
when the system path returns a known sinkhole address.
"""

import ipaddress
from collections.abc import Mapping
from logging import Logger
from time import perf_counter
from types import MappingProxyType
from typing import Any

import dns
import requests
from dns import exception as dns_exception
from dns import resolver as dns_resolver

from nadzoring.blocking.budget import bounded_timeout, deadline_for
from nadzoring.blocking.constants import (
    _BLOCK_PAGE_NETWORKS,
    _SINKHOLE_NETWORKS,
    CONTROL_DOH_URL,
    DEFAULT_CONTROL_RESOLVERS,
    FALLBACK_DOH_URL,
)
from nadzoring.blocking.models import (
    DnsCheckReport,
    DnsProbe,
    LayerReport,
)
from nadzoring.blocking.normalize import is_ip_address
from nadzoring.logger import get_logger
from nadzoring.utils.timeout import (
    OperationTimeoutError,
    TimeoutConfig,
    timeout_context,
)

logger: Logger = get_logger(__name__)

_BLOCK_NETWORKS_BY_VERSION: Mapping[int, tuple[Any, ...]] = MappingProxyType({
    4: tuple(network for network in (*_SINKHOLE_NETWORKS, *_BLOCK_PAGE_NETWORKS) if network.version == 4),
    6: tuple(network for network in (*_SINKHOLE_NETWORKS, *_BLOCK_PAGE_NETWORKS) if network.version == 6),
})

_DOH_TIMEOUT_FALLBACK: float = 10.0


def _probe_result(
    source: str,
    records: list[str],
    status: str,
    error: str | None,
    duration_ms: float | None,
) -> DnsProbe:
    """Build a structured DNS probe result."""
    return {
        "source": source,
        "records": records,
        "status": status,
        "error": error,
        "duration_ms": duration_ms,
    }


def _empty_probe(source: str) -> DnsProbe:
    """Return an empty failed probe placeholder."""
    return _probe_result(source, [], "error", None, None)


def _deduplicate(values: list[str]) -> list[str]:
    """Return unique values while preserving order."""
    return list(dict.fromkeys(values))


def is_sinkhole_ip(value: str) -> bool:
    """Return ``True`` for addresses used by DNS sinkholes or block pages.

    Args:
        value: IPv4 or IPv6 address string.

    Returns:
        ``True`` when the address belongs to a private, reserved,
        documentation or known Russian block-page network.
    """
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    networks = _BLOCK_NETWORKS_BY_VERSION.get(address.version, ())
    return any(address in network for network in networks)


def _query_failure(domain: str, record_type: str, exc: Exception) -> tuple[list[str], str]:
    """Classify a dnspython failure into a structured token."""
    if isinstance(exc, dns_resolver.NXDOMAIN):
        return [], "nxdomain"
    if isinstance(exc, dns_resolver.NoAnswer):
        return [], "no_records"
    if isinstance(exc, dns_exception.Timeout):
        return [], "timeout"
    logger.debug("DNS query failed for %s/%s: %s", domain, record_type, exc)
    return [], "error"


def _query_type(resolver: Any, domain: str, record_type: str, lifetime: float) -> tuple[list[str], str | None]:
    """Query one record type and classify the failure.

    Args:
        resolver: Configured ``dnspython`` resolver.
        domain: Name to resolve.
        record_type: ``A`` or ``AAAA``.
        lifetime: Total query lifetime in seconds.

    Returns:
        Tuple of records and a failure token (``nxdomain``, ``timeout``,
        ``no_records`` or ``error``).  The token is ``None`` on success.
    """
    try:
        answer = resolver.resolve(domain, record_type, lifetime=lifetime)
    except dns_exception.DNSException as exc:
        return _query_failure(domain, record_type, exc)
    return [str(item).rstrip(".") for item in answer], None


def _probe_with_resolver(
    domain: str,
    source: str,
    resolver: Any,
    timeout_config: TimeoutConfig,
) -> DnsProbe:
    """Resolve A and AAAA records through a prepared resolver.

    Args:
        domain: Name to resolve.
        source: Human-readable resolver label.
        resolver: ``dnspython`` resolver instance or compatible fake.
        timeout_config: Timeout configuration.

    Returns:
        Structured probe result.
    """
    start = perf_counter()
    deadline = deadline_for(timeout_config)
    records: list[str] = []
    failure: str | None = None
    for record_type in ("A", "AAAA"):
        query_config = bounded_timeout(timeout_config, deadline)
        found, error = _query_type(resolver, domain, record_type, query_config.lifetime)
        records.extend(found)
        if error == "nxdomain":
            failure = "nxdomain"
            break
        if error in {"timeout", "error"} and not records:
            failure = error
    duration = round((perf_counter() - start) * 1000, 2)
    if records:
        return _probe_result(source, _deduplicate(records), "ok", None, duration)
    status = failure or "no_records"
    return _probe_result(source, [], status, status, duration)


def _system_resolver(nameserver: str | None) -> Any:
    """Build a resolver that uses the system configuration or an override.

    Args:
        nameserver: Optional explicit nameserver IP.

    Returns:
        Configured ``dnspython`` resolver.
    """
    resolver = dns.resolver.Resolver()
    if nameserver:
        resolver.nameservers = [nameserver]
    return resolver


def _query_system(domain: str, timeout_config: TimeoutConfig, nameserver: str | None) -> DnsProbe:
    """Resolve through the operating system resolver."""
    resolver = _system_resolver(nameserver)
    resolver.timeout = timeout_config.read
    resolver.lifetime = timeout_config.lifetime
    return _probe_with_resolver(domain, "system", resolver, timeout_config)


def _query_udp(domain: str, resolvers: tuple[str, ...], timeout_config: TimeoutConfig) -> DnsProbe:
    """Resolve through public UDP resolvers, trying each in order.

    Args:
        domain: Name to resolve.
        resolvers: Public resolver addresses.
        timeout_config: Timeout configuration.

    Returns:
        The first probe that produced records or a terminal DNS answer;
        otherwise the last failure.
    """
    last: DnsProbe = _empty_probe("udp:none")
    deadline = deadline_for(timeout_config)
    for nameserver in resolvers:
        resolver = dns_resolver.Resolver(configure=False)
        resolver.nameservers = [nameserver]
        probe_config = bounded_timeout(timeout_config, deadline)
        resolver.timeout = probe_config.read
        resolver.lifetime = probe_config.lifetime
        probe = _probe_with_resolver(domain, f"udp:{nameserver}", resolver, probe_config)
        if probe["status"] in {"ok", "nxdomain"}:
            return probe
        last = probe
    return last


def _doh_query(
    domain: str,
    record_type: str,
    endpoint: str,
    timeout_config: TimeoutConfig,
) -> tuple[list[str], str | None]:
    """Perform a single DNS-over-HTTPS JSON query.

    Args:
        domain: Name to resolve.
        record_type: ``A`` or ``AAAA``.
        endpoint: JSON API endpoint.
        timeout_config: Timeout configuration.

    Returns:
        Tuple of records and a failure token.
    """
    try:
        response = requests.get(
            endpoint,
            params={"name": domain, "type": record_type},
            headers={"accept": "application/dns-json"},
            timeout=(timeout_config.connect, timeout_config.read),
        )
        response.raise_for_status()
        payload: dict[str, Any] = response.json()
    except requests.RequestException as exc:
        logger.debug("DoH query failed for %s/%s: %s", domain, record_type, exc)
        return [], "error"
    except ValueError:
        return [], "error"

    status = payload.get("Status")
    if status == 3:
        return [], "nxdomain"
    if status not in {0, None}:
        return [], "error"

    records: list[str] = []
    for answer in payload.get("Answer") or []:
        if not isinstance(answer, dict):
            continue
        answer_type = answer.get("type")
        data = answer.get("data")
        if answer_type in {1, 28, "A", "AAAA"} and isinstance(data, str):
            records.append(data.rstrip("."))
    if not records:
        return [], "no_records"
    return _deduplicate(records), None


def _query_doh(domain: str, timeout_config: TimeoutConfig, endpoint: str) -> DnsProbe:
    """Resolve through DNS-over-HTTPS.

    The primary endpoint is retried once through a fallback endpoint when the
    first request fails for a network reason.

    Args:
        domain: Name to resolve.
        timeout_config: Timeout configuration.
        endpoint: Primary JSON endpoint.

    Returns:
        Structured probe result.
    """
    start = perf_counter()
    deadline = deadline_for(timeout_config)
    records: list[str] = []
    failure: str | None = None
    endpoints = (endpoint,) if endpoint == FALLBACK_DOH_URL else (endpoint, FALLBACK_DOH_URL)
    for candidate in endpoints:
        records = []
        failure = None
        for record_type in ("A", "AAAA"):
            query_config = bounded_timeout(timeout_config, deadline)
            found, error = _doh_query(domain, record_type, candidate, query_config)
            records.extend(found)
            if error == "nxdomain":
                failure = "nxdomain"
                break
            if error in {"error", "timeout"} and not records:
                failure = error
        if records or failure == "nxdomain":
            break
    duration = round((perf_counter() - start) * 1000, 2)
    if records:
        return _probe_result("doh", _deduplicate(records), "ok", None, duration)
    status = failure or "no_records"
    return _probe_result("doh", [], status, status, duration)


def _classify_dns(system: DnsProbe, control: DnsProbe, doh: DnsProbe) -> LayerReport:
    """Compare system and control DNS answers.

    Args:
        system: System resolver probe.
        control: Public UDP resolver probe.
        doh: DNS-over-HTTPS probe.

    Returns:
        Layer report with the inferred DNS status.
    """
    system_status = system["status"]
    control_probe = doh if doh["status"] == "ok" else control
    control_status = control_probe["status"]
    control_records = control_probe["records"]
    system_records = system["records"]
    system_text = ", ".join(system_records)
    control_text = ", ".join(control_records)
    sinkholes = [record for record in system_records if is_sinkhole_ip(record)]
    shared = sorted(set(system_records) & set(control_records))

    if system_status == "ok" and control_status == "ok":
        if sinkholes and any(not is_sinkhole_ip(record) for record in control_records):
            sinkhole_text = ", ".join(sinkholes)
            return _layer(
                "blocked",
                "dns_sinkhole",
                f"System DNS returned sinkhole address(es) {sinkhole_text}; control DNS returned {control_text}.",
                "high",
            )
        if not shared:
            return _layer(
                "suspicious",
                "dns_divergent",
                f"System DNS returned {system_text}; control DNS returned {control_text}. "
                "Geolocation or CDN routing may explain the difference.",
                "low",
            )
        shared_text = ", ".join(shared)
        return _layer("ok", "dns_consistent", f"System and control DNS agree on {shared_text}.", "high")

    if system_status != "ok" and control_status == "ok":
        return _layer(
            "blocked",
            "dns_blocked",
            f"System DNS failed with {system_status}; control DNS returned {control_text}.",
            "high",
        )

    if system_status == "ok":
        return _layer(
            "inconclusive",
            "dns_unverified",
            f"System DNS returned {system_text}, but no control resolver answered.",
            "low",
        )

    return _layer(
        "inconclusive",
        "dns_unresolvable",
        f"Neither system DNS nor control DNS resolved the name (system: {system_status}).",
        "low",
    )


def _layer(status: str, reason: str, detail: str, confidence: str, duration_ms: float | None = None) -> LayerReport:
    """Build a DNS layer report with explicit optional fields."""
    return {
        "layer": "dns",
        "status": status,  # type: ignore[typeddict-item]
        "reason": reason,
        "detail": detail,
        "error": detail if status in {"blocked", "error", "inconclusive"} else None,
        "confidence": confidence,  # type: ignore[typeddict-item]
        "duration_ms": duration_ms,
    }


def check_dns(
    domain: str,
    *,
    timeout_config: TimeoutConfig | None = None,
    control_resolvers: tuple[str, ...] = DEFAULT_CONTROL_RESOLVERS,
    use_doh: bool = True,
    system_nameserver: str | None = None,
) -> DnsCheckReport:
    """Detect DNS-level filtering for *domain*.

    The system resolver is compared with a control path: DNS-over-HTTPS by
    default, with public UDP resolvers as a fallback.  A name that fails on
    the system path but resolves through the control path is reported as
    ``dns_blocked``.  Sinkhole and divergent answers are reported separately
    because a CDN may legitimately return different addresses.

    Args:
        domain: Hostname to resolve.
        timeout_config: Unified timeout configuration.
        control_resolvers: Public UDP resolvers used as a fallback.
        use_doh: Query DNS-over-HTTPS as the primary control path.
        system_nameserver: Override the system resolver with this address.

    Returns:
        Structured DNS report.  Expected failures are returned in the
        ``error`` field and never raised.
    """
    config = timeout_config or TimeoutConfig()
    start = perf_counter()
    domain = domain.strip().rstrip(".")
    empty = _empty_probe("none")

    if not domain:
        layer = _layer("error", "dns_invalid", "Domain name is empty.", "high", float(0))
        return {
            "layer": layer,
            "domain": domain,
            "system": empty,
            "control": empty,
            "doh": empty,
            "sinkhole_ips": [],
            "shared_ips": [],
            "transport_ips": [],
        }

    if is_ip_address(domain):
        literal: DnsProbe = _probe_result("literal", [domain], "ok", None, float(0))
        layer = _layer(
            "ok",
            "dns_literal",
            f"{domain} is an IP literal; DNS lookup is not required.",
            "high",
            float(0),
        )
        return {
            "layer": layer,
            "domain": domain,
            "system": literal,
            "control": literal,
            "doh": literal,
            "sinkhole_ips": [],
            "shared_ips": [domain],
            "transport_ips": [domain],
        }

    deadline = deadline_for(config)
    try:
        with timeout_context(config):
            system = _query_system(domain, bounded_timeout(config, deadline), system_nameserver)
            control = _query_udp(domain, control_resolvers, bounded_timeout(config, deadline))
            doh = (
                _query_doh(domain, bounded_timeout(config, deadline), CONTROL_DOH_URL)
                if use_doh
                else _empty_probe("doh:disabled")
            )
    except OperationTimeoutError:
        duration = round((perf_counter() - start) * 1000, 2)
        layer = _layer("error", "dns_timeout", "DNS probe exceeded its lifetime timeout.", "high", duration)
        return {
            "layer": layer,
            "domain": domain,
            "system": empty,
            "control": empty,
            "doh": empty,
            "sinkhole_ips": [],
            "shared_ips": [],
            "transport_ips": [],
        }

    layer = _classify_dns(system, control, doh)
    layer["duration_ms"] = round((perf_counter() - start) * 1000, 2)
    sinkholes = [record for record in system["records"] if is_sinkhole_ip(record)]
    shared = sorted(set(system["records"]) & set(doh["records"] or control["records"]))
    control_records = doh["records"] if doh["status"] == "ok" else control["records"]
    system_records = system["records"] if system["status"] == "ok" else []
    transport = _deduplicate(
        [record for record in system_records if not is_sinkhole_ip(record)]
        or [record for record in control_records if not is_sinkhole_ip(record)]
    )
    return {
        "layer": layer,
        "domain": domain,
        "system": system,
        "control": control,
        "doh": doh,
        "sinkhole_ips": sinkholes,
        "shared_ips": shared,
        "transport_ips": transport,
    }
