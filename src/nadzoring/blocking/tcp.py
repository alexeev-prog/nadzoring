"""TCP reachability probing for blocking diagnostics."""

import socket
from logging import Logger
from time import perf_counter

from nadzoring.blocking.budget import bounded_timeout, deadline_for
from nadzoring.blocking.constants import DEFAULT_MAX_ADDRESSES
from nadzoring.blocking.models import (
    LayerReport,
    TcpAttempt,
    TcpCheckReport,
)
from nadzoring.blocking.normalize import is_ip_address
from nadzoring.blocking.parallel import parallel_map
from nadzoring.logger import get_logger
from nadzoring.utils.timeout import (
    OperationTimeoutError,
    TimeoutConfig,
    configure_socket_with_timeouts,
    timeout_context,
)

logger: Logger = get_logger(__name__)

_ERRNO_NETWORK_UNREACHABLE: int = 101
_ERRNO_HOST_UNREACHABLE: int = 113
_ERRNO_CONNECTION_REFUSED: int = 111
_ERRNO_CONNECTION_RESET: int = 104
_UNREACHABLE_ERRNOS: frozenset[int] = frozenset(
    (
        _ERRNO_NETWORK_UNREACHABLE,
        _ERRNO_HOST_UNREACHABLE,
    ),
)


def resolve_addresses(
    host: str,
    port: int,
    timeout_config: TimeoutConfig,
    max_addresses: int = DEFAULT_MAX_ADDRESSES,
) -> list[str]:
    """Resolve *host* to a bounded list of IP addresses.

    Args:
        host: Hostname or IP literal.
        port: Port used for the address family lookup.
        timeout_config: Unified timeout configuration.
        max_addresses: Maximum number of unique addresses to return.

    Returns:
        Unique IP addresses, or an empty list when resolution failed.
    """
    if is_ip_address(host):
        return [host.strip("[]")]

    try:
        with timeout_context(timeout_config):
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError, OperationTimeoutError) as exc:
        logger.debug("Address resolution failed for %s: %s", host, exc)
        return []

    addresses: list[str] = []
    for info in infos:
        address = str(info[4][0])
        if address not in addresses:
            addresses.append(address)
        if len(addresses) >= max_addresses:
            break
    return addresses


def _attempt(address: str, port: int, timeout_config: TimeoutConfig) -> TcpAttempt:
    """Open one TCP connection and classify the outcome.

    Args:
        address: IPv4 or IPv6 destination address.
        port: Destination port.
        timeout_config: Connect and read timeout values.

    Returns:
        Structured attempt result.
    """
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    start = perf_counter()
    sock: socket.socket | None = None
    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
        configure_socket_with_timeouts(sock, timeout_config, connect_mode=True)
        sock.connect((address, port))
    except OperationTimeoutError:
        raise
    except OSError as exc:
        status, message = _tcp_error_outcome(exc)
        return _attempt_result(address, port, status, start, message)
    finally:
        if sock is not None:
            sock.close()
    return _attempt_result(address, port, "connected", start, None)


def _tcp_error_outcome(exc: OSError) -> tuple[str, str]:
    """Map a TCP connection exception to a status token and message."""
    if isinstance(exc, TimeoutError):
        return "timeout", "Connection timed out"
    if isinstance(exc, ConnectionResetError):
        return "reset", "Connection reset by peer"
    if isinstance(exc, ConnectionRefusedError):
        return "refused", "Connection refused"
    return _os_error_status(exc), str(exc)


def _os_error_status(exc: OSError) -> str:
    """Map a socket ``OSError`` to a stable status token."""
    if exc.errno in _UNREACHABLE_ERRNOS:
        return "unreachable"
    if exc.errno == _ERRNO_CONNECTION_REFUSED:
        return "refused"
    if exc.errno == _ERRNO_CONNECTION_RESET:
        return "reset"
    return "error"


def _attempt_result(
    address: str,
    port: int,
    status: str,
    start: float,
    error: str | None,
) -> TcpAttempt:
    """Build a timed TCP attempt result."""
    return {
        "address": address,
        "port": port,
        "status": status,
        "duration_ms": round((perf_counter() - start) * 1000, 2),
        "error": error,
    }


def _format_attempt(attempt: TcpAttempt) -> str:
    """Format one TCP attempt for a layer detail."""
    suffix = f" ({attempt['error']})" if attempt["error"] else ""
    return f"{attempt['address']}:{attempt['port']} {attempt['status']}{suffix}"


def _classify(attempts: list[TcpAttempt]) -> LayerReport:
    """Infer a TCP layer status from connection attempts.

    Args:
        attempts: Per-address connection results.

    Returns:
        Layer report describing the inferred reachability.
    """
    statuses = {attempt["status"] for attempt in attempts}
    details = "; ".join(_format_attempt(attempt) for attempt in attempts)

    if "connected" in statuses:
        return _layer("ok", "tcp_connected", f"TCP connection succeeded. {details}", "high")
    if "timeout" in statuses or "reset" in statuses:
        return _layer(
            "blocked",
            "tcp_filtered",
            f"No TCP connection completed; probes timed out or were reset. {details}",
            "medium",
        )
    if statuses == {"refused"}:
        return _layer(
            "inconclusive",
            "tcp_refused",
            f"Port is reachable but closed (RST). {details}",
            "medium",
        )
    if statuses == {"unreachable"}:
        return _layer(
            "inconclusive",
            "tcp_unreachable",
            f"Network or host unreachable. {details}",
            "low",
        )
    return _layer("error", "tcp_error", f"No usable address could be probed. {details}", "low")


def _layer(status: str, reason: str, detail: str, confidence: str, duration_ms: float | None = None) -> LayerReport:
    """Build a TCP layer report."""
    return {
        "layer": "tcp",
        "status": status,  # type: ignore[typeddict-item]
        "reason": reason,
        "detail": detail,
        "error": detail if status in {"blocked", "error", "inconclusive"} else None,
        "confidence": confidence,  # type: ignore[typeddict-item]
        "duration_ms": duration_ms,
    }


def check_tcp(
    target: str,
    port: int = 443,
    *,
    timeout_config: TimeoutConfig | None = None,
    addresses: list[str] | None = None,
    max_addresses: int = DEFAULT_MAX_ADDRESSES,
) -> TcpCheckReport:
    """Probe TCP connectivity to *target*:*port*.

    A connection reset or a timeout on every address is reported as
    ``tcp_filtered``.  A refused connection is not a block: it only proves
    that the port is reachable and closed.

    Args:
        target: Hostname or IP literal.
        port: Destination port.
        timeout_config: Unified timeout configuration.
        addresses: Pre-resolved addresses.  When omitted, the target is
            resolved through the system resolver.
        max_addresses: Maximum number of addresses to probe.

    Returns:
        Structured TCP report.  Expected failures are returned, not raised.
    """
    config = timeout_config or TimeoutConfig()
    start = perf_counter()
    deadline = deadline_for(config)
    resolved = resolve_addresses(target, port, config, max_addresses) if addresses is None else addresses
    attempts: list[TcpAttempt] = []

    try:
        attempt_config = bounded_timeout(config, deadline)
        selected = resolved[:max_addresses]
        with timeout_context(attempt_config):
            attempts = parallel_map(lambda address: _attempt(address, port, attempt_config), selected)
    except OperationTimeoutError:
        duration = round((perf_counter() - start) * 1000, 2)
        layer = _layer("error", "tcp_timeout", "TCP probe exceeded its lifetime timeout.", "high", duration)
        return {"layer": layer, "target": target, "port": port, "addresses": resolved, "attempts": attempts}

    if resolved:
        layer = _classify(attempts)
    else:
        layer = _layer("error", "tcp_no_addresses", f"Could not resolve {target}.", "high")
    layer["duration_ms"] = round((perf_counter() - start) * 1000, 2)
    return {"layer": layer, "target": target, "port": port, "addresses": resolved, "attempts": attempts}
