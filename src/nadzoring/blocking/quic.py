"""QUIC and UDP/443 reachability probing.

The probe sends a QUIC long-header packet with a reserved version.  RFC 9000
servers answer unsupported versions with a Version Negotiation packet, which
is a reliable sign that UDP/443 is not silently dropped.  A timeout is much
weaker evidence: the server may ignore the probe or the path may filter UDP.
The report keeps that distinction explicit.
"""

import os
import socket
from logging import Logger
from time import perf_counter

from nadzoring.blocking.budget import bounded_timeout, deadline_for
from nadzoring.blocking.constants import (
    DEFAULT_MAX_ADDRESSES,
    QUIC_PROBE_SIZE,
    QUIC_PROBE_VERSION,
)
from nadzoring.blocking.models import (
    LayerReport,
    QuicAttempt,
    QuicCheckReport,
)
from nadzoring.blocking.parallel import parallel_map
from nadzoring.blocking.tcp import resolve_addresses
from nadzoring.logger import get_logger
from nadzoring.utils.timeout import (
    OperationTimeoutError,
    TimeoutConfig,
    configure_socket_with_timeouts,
    timeout_context,
)

logger: Logger = get_logger(__name__)

_QUIC_HEADER_MASK: int = 0x80
_QUIC_RECV_SIZE: int = 2048


def build_quic_probe() -> bytes:
    """Build a padded QUIC long-header probe with a reserved version.

    The packet has no encrypted payload.  It only needs a valid long header
    and the minimum datagram size so that a server can answer with Version
    Negotiation.

    Returns:
        UDP payload of :data:`QUIC_PROBE_SIZE` bytes.
    """
    destination = os.urandom(8)
    source = os.urandom(8)
    header = (
        b"\xc0"
        + QUIC_PROBE_VERSION.to_bytes(4, "big")
        + bytes([len(destination)])
        + destination
        + bytes([len(source)])
        + source
    )
    return header + b"\x00" * (QUIC_PROBE_SIZE - len(header))


def _is_version_negotiation(payload: bytes) -> bool:
    """Return ``True`` when *payload* looks like a QUIC Version Negotiation packet."""
    if len(payload) < 5 or not payload[0] & _QUIC_HEADER_MASK:
        return False
    return int.from_bytes(payload[1:5], "big") == 0


def _send_quic_probe(
    sock: socket.socket,
    address: str,
    port: int,
    timeout_config: TimeoutConfig,
) -> None:
    """Configure a connected UDP socket and send the QUIC probe."""
    configure_socket_with_timeouts(sock, timeout_config)
    sock.connect((address, port))
    sock.send(build_quic_probe())


def _attempt(address: str, port: int, timeout_config: TimeoutConfig) -> QuicAttempt:
    """Send one QUIC probe and classify the UDP outcome.

    Args:
        address: Destination IP address.
        port: Destination UDP port.
        timeout_config: Read timeout configuration.

    Returns:
        Structured UDP attempt.
    """
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    start = perf_counter()
    sock: socket.socket | None = None
    try:
        sock = socket.socket(family, socket.SOCK_DGRAM)
        _send_quic_probe(sock, address, port, timeout_config)
        payload = sock.recv(_QUIC_RECV_SIZE)
    except OperationTimeoutError:
        raise
    except ConnectionRefusedError:
        return _attempt_result(address, port, "refused", start, "ICMP port unreachable")
    except OSError as exc:
        if isinstance(exc, TimeoutError):
            return _attempt_result(address, port, "timeout", start, "No UDP response")
        status = "unreachable" if exc.errno in {101, 113} else "error"
        return _attempt_result(address, port, status, start, str(exc))
    finally:
        if sock is not None:
            sock.close()
    status = "version_negotiation" if _is_version_negotiation(payload) else "udp_response"
    return _attempt_result(address, port, status, start, None)


def _attempt_result(address: str, port: int, status: str, start: float, error: str | None) -> QuicAttempt:
    """Build a timed QUIC attempt result."""
    return {
        "address": address,
        "port": port,
        "status": status,
        "duration_ms": round((perf_counter() - start) * 1000, 2),
        "error": error,
    }


def _format_attempt(attempt: QuicAttempt) -> str:
    """Format one QUIC attempt for a layer detail."""
    suffix = f" ({attempt['error']})" if attempt["error"] else ""
    return f"{attempt['address']}:{attempt['port']} {attempt['status']}{suffix}"


def _classify(attempts: list[QuicAttempt]) -> LayerReport:
    """Infer QUIC reachability from UDP attempts."""
    statuses = {attempt["status"] for attempt in attempts}
    details = "; ".join(_format_attempt(attempt) for attempt in attempts)

    if statuses & {"version_negotiation", "udp_response"}:
        return _layer("ok", "quic_reachable", f"UDP/443 answered with QUIC traffic. {details}", "high")
    if "timeout" in statuses:
        return _layer(
            "suspicious",
            "quic_timeout",
            "No UDP/443 response. This is consistent with QUIC filtering, but a server that ignores probes "
            f"or a silently dropped UDP path produces the same result. {details}",
            "low",
        )
    if statuses == {"refused"}:
        return _layer(
            "inconclusive",
            "quic_refused",
            f"Host rejects UDP/443 (ICMP unreachable); no QUIC listener is proven. {details}",
            "medium",
        )
    if statuses == {"unreachable"}:
        return _layer("inconclusive", "quic_unreachable", f"UDP path is unreachable. {details}", "low")
    return _layer("error", "quic_error", f"No QUIC probe completed. {details}", "low")


def _layer(status: str, reason: str, detail: str, confidence: str, duration_ms: float | None = None) -> LayerReport:
    """Build a QUIC layer report."""
    return {
        "layer": "quic",
        "status": status,  # type: ignore[typeddict-item]
        "reason": reason,
        "detail": detail,
        "error": detail if status in {"blocked", "suspicious", "error", "inconclusive"} else None,
        "confidence": confidence,  # type: ignore[typeddict-item]
        "duration_ms": duration_ms,
    }


def check_quic(
    target: str,
    port: int = 443,
    *,
    timeout_config: TimeoutConfig | None = None,
    addresses: list[str] | None = None,
    max_addresses: int = DEFAULT_MAX_ADDRESSES,
) -> QuicCheckReport:
    """Probe QUIC/UDP reachability for *target*.

    Args:
        target: Hostname or IP literal.
        port: UDP port, 443 by default.
        timeout_config: Unified timeout configuration.
        addresses: Pre-resolved addresses.  When omitted, the target is
            resolved through the system resolver.
        max_addresses: Maximum number of addresses to probe.

    Returns:
        Structured QUIC report.  A timeout is reported as ``suspicious``,
        never as definitive proof of filtering.
    """
    config = timeout_config or TimeoutConfig()
    start = perf_counter()
    resolved = resolve_addresses(target, port, config, max_addresses) if addresses is None else addresses
    attempts: list[QuicAttempt] = []

    if not resolved:
        layer = _layer("error", "quic_no_addresses", f"Could not resolve {target}.", "high")
        return {"layer": layer, "target": target, "port": port, "attempts": attempts}

    deadline = deadline_for(config)
    try:
        attempt_config = bounded_timeout(config, deadline)
        selected = resolved[:max_addresses]
        with timeout_context(attempt_config):
            attempts = parallel_map(lambda address: _attempt(address, port, attempt_config), selected)
    except OperationTimeoutError:
        duration = round((perf_counter() - start) * 1000, 2)
        layer = _layer("error", "quic_probe_timeout", "QUIC probe exceeded its lifetime timeout.", "high", duration)
        return {"layer": layer, "target": target, "port": port, "attempts": attempts}

    layer = _classify(attempts)
    layer["duration_ms"] = round((perf_counter() - start) * 1000, 2)
    return {"layer": layer, "target": target, "port": port, "attempts": attempts}
