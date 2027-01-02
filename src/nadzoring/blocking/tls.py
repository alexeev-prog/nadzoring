"""TLS and SNI-based DPI detection.

The key signal is a comparison between two handshakes to the same IP
address: one with the real server name and one with SNI omitted (or with a
neutral control name).  TCP succeeds in both cases, but DPI equipment that
inspects ClientHello resets or drops only the handshake carrying the
filtered name.
"""

import socket
import ssl
from contextlib import closing
from ipaddress import ip_address
from logging import Logger
from time import perf_counter

from cryptography import x509
from cryptography.x509.oid import NameOID

from nadzoring.blocking.budget import bounded_timeout, deadline_for
from nadzoring.blocking.constants import DEFAULT_MAX_ADDRESSES
from nadzoring.blocking.models import (
    LayerReport,
    TlsAttempt,
    TlsCheckReport,
)
from nadzoring.blocking.normalize import is_ip_address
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

_FAILURE_STATUSES: frozenset[str] = frozenset(("reset", "timeout", "alert", "eof"))
_FILTER_STATUSES: frozenset[str] = frozenset(("reset", "timeout"))


def _name_attribute(name: x509.Name, oid: x509.ObjectIdentifier) -> str:
    """Return the first value of a certificate name attribute."""
    values = name.get_attributes_for_oid(oid)
    return str(values[0].value) if values else ""


def _certificate_names(certificate: x509.Certificate) -> list[str]:
    """Extract DNS and IP subject alternative names from a certificate."""
    try:
        extension = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return []
    names: list[str] = list(extension.value.get_values_for_type(x509.DNSName))
    names.extend(str(value) for value in extension.value.get_values_for_type(x509.IPAddress))
    return names


def _host_matches(host: str, names: list[str]) -> bool:
    """Match a hostname against certificate names, including wildcards.

    Args:
        host: Hostname or IP literal from the probe.
        names: DNS names and IP addresses from the certificate.

    Returns:
        ``True`` when at least one name matches.
    """
    normalized = host.lower().rstrip(".")
    for name in names:
        candidate = str(name).lower().rstrip(".")
        if not candidate:
            continue
        if is_ip_address(normalized):
            try:
                if ip_address(candidate) == ip_address(normalized):
                    return True
            except ValueError:
                continue
        if candidate == normalized:
            return True
        if candidate.startswith("*."):
            base = candidate[2:]
            if normalized.endswith(f".{base}") and normalized.count(".") == base.count(".") + 1:
                return True
    return False


def parse_certificate(der: bytes, host: str) -> dict[str, str]:
    """Parse a DER certificate into a display summary.

    Args:
        der: DER-encoded certificate.
        host: Hostname that should be covered by the certificate.

    Returns:
        Mapping with ``subject``, ``issuer``, ``not_after``, ``san`` and
        ``matches`` keys.
    """
    certificate = x509.load_der_x509_certificate(der)
    subject = _name_attribute(certificate.subject, NameOID.COMMON_NAME)
    issuer = _name_attribute(certificate.issuer, NameOID.COMMON_NAME)
    names = _certificate_names(certificate)
    if not names and subject:
        names = [subject]
    not_after = getattr(certificate, "not_valid_after_utc", None) or certificate.not_valid_after
    return {
        "subject": subject,
        "issuer": issuer,
        "not_after": not_after.isoformat(),
        "san": ", ".join(names),
        "matches": "true" if _host_matches(host, names) else "false",
    }


def _server_name(host: str) -> str | None:
    """Return the SNI value for *host*, or ``None`` for IP literals."""
    if is_ip_address(host):
        return None
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def _tls_context() -> ssl.SSLContext:
    """Build a client context that completes handshakes without trust checks."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _attempt_result(
    address: str,
    port: int,
    sni: str | None,
    status: str,
    start: float,
    error: str | None,
    *,
    tls_version: str | None = None,
    cipher: str | None = None,
    certificate: dict[str, str] | None = None,
) -> TlsAttempt:
    """Build a timed TLS attempt result."""
    return {
        "address": address,
        "port": port,
        "sni": sni,
        "status": status,
        "tls_version": tls_version,
        "cipher": cipher,
        "certificate": certificate,
        "duration_ms": round((perf_counter() - start) * 1000, 2),
        "error": error,
    }


def _handshake(
    address: str,
    port: int,
    server_hostname: str | None,
    host: str,
    timeout_config: TimeoutConfig,
    start: float,
) -> TlsAttempt:
    """Open a socket and complete one TLS handshake.

    Exceptions are allowed to propagate to the caller, which maps them to
    stable attempt statuses.
    """
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with closing(socket.socket(family, socket.SOCK_STREAM)) as sock:
        configure_socket_with_timeouts(sock, timeout_config, connect_mode=True)
        sock.connect((address, port))
        configure_socket_with_timeouts(sock, timeout_config)
        with _tls_context().wrap_socket(sock, server_hostname=server_hostname) as tls_sock:
            der = tls_sock.getpeercert(binary_form=True)
            certificate = parse_certificate(der, host) if der else None
            cipher = tls_sock.cipher()
            return _attempt_result(
                address,
                port,
                server_hostname,
                "ok",
                start,
                None,
                tls_version=tls_sock.version(),
                cipher=cipher[0] if cipher else None,
                certificate=certificate,
            )


def _error_result(
    address: str,
    port: int,
    server_hostname: str | None,
    start: float,
    exc: Exception,
) -> TlsAttempt:
    """Map a handshake exception to an attempt status and message."""
    if isinstance(exc, ConnectionResetError):
        status = "reset"
        message = "Connection reset during handshake"
    elif isinstance(exc, TimeoutError):
        status = "timeout"
        message = "Handshake timed out"
    elif isinstance(exc, ValueError):
        status = "error"
        message = str(exc)
    else:
        status = "tcp_error"
        message = str(exc)
    return _attempt_result(address, port, server_hostname, status, start, message)


def _attempt(
    address: str,
    port: int,
    server_hostname: str | None,
    host: str,
    timeout_config: TimeoutConfig,
) -> TlsAttempt:
    """Perform one TLS handshake and classify the outcome.

    Args:
        address: Destination IP address.
        port: Destination port.
        server_hostname: SNI value, or ``None`` to omit SNI.
        host: Hostname used to validate the returned certificate.
        timeout_config: Unified timeout configuration.

    Returns:
        Structured handshake attempt.
    """
    start = perf_counter()
    try:
        return _handshake(address, port, server_hostname, host, timeout_config, start)
    except OperationTimeoutError:
        raise
    except ssl.SSLError as exc:
        status = "eof" if isinstance(exc, ssl.SSLEOFError) else "alert"
        return _attempt_result(address, port, server_hostname, status, start, str(exc))
    except (ConnectionResetError, TimeoutError, OSError, ValueError) as exc:
        return _error_result(address, port, server_hostname, start, exc)


def _summarize_attempt(attempt: TlsAttempt) -> str:
    """Render one attempt as a readable summary segment."""
    address = attempt["address"]
    port = attempt["port"]
    sni = attempt["sni"] or "-"
    status = attempt["status"]
    error = attempt["error"]
    suffix = f" ({error})" if error else ""
    return f"{address}:{port} sni={sni} {status}{suffix}"


def _summarize(attempts: list[TlsAttempt]) -> str:
    """Render attempt results for a human-readable detail line."""
    return "; ".join(_summarize_attempt(attempt) for attempt in attempts)


def _classify(with_sni: list[TlsAttempt], without_sni: list[TlsAttempt]) -> LayerReport:
    """Infer TLS status from real-SNI and control handshakes.

    Args:
        with_sni: Handshakes that carried the target SNI (or no SNI for IPs).
        without_sni: Control handshakes with SNI omitted or replaced.

    Returns:
        Layer report with a stable reason token.
    """
    successful = [attempt for attempt in with_sni if attempt["status"] == "ok"]
    failures = [attempt for attempt in with_sni if attempt["status"] in _FAILURE_STATUSES]
    control_ok = any(attempt["status"] == "ok" for attempt in without_sni)
    mismatch = any(
        attempt["certificate"] is not None and attempt["certificate"]["matches"] == "false" for attempt in successful
    )
    real_summary = _summarize(with_sni)
    control_summary = _summarize(without_sni) or "not attempted"
    detail = f"real SNI: {real_summary}; control: {control_summary}"

    if successful and mismatch:
        return _layer(
            "suspicious",
            "tls_certificate_mismatch",
            f"Handshake succeeded but the certificate does not cover the target. {detail}",
            "medium",
        )
    if successful:
        return _layer("ok", "tls_ok", f"TLS handshake completed. {detail}", "high")
    if failures and control_ok:
        if any(attempt["status"] in _FILTER_STATUSES for attempt in failures):
            return _layer(
                "blocked",
                "tls_sni_filter",
                "Real-SNI handshake was reset or timed out, while a control handshake to the same address succeeded. "
                f"This is the signature of DPI on the TLS SNI. {detail}",
                "high",
            )
        return _layer(
            "suspicious",
            "tls_sni_rejected",
            "Real-SNI handshake received a TLS alert, while a control handshake succeeded. "
            f"SNI filtering or server misconfiguration is possible. {detail}",
            "medium",
        )
    if failures:
        return _layer(
            "inconclusive",
            "tls_handshake_failed",
            f"Every handshake failed, including the control path. {detail}",
            "low",
        )
    return _layer("error", "tls_no_attempt", "No TLS handshake could be attempted.", "low")


def _layer(status: str, reason: str, detail: str, confidence: str, duration_ms: float | None = None) -> LayerReport:
    """Build a TLS layer report."""
    return {
        "layer": "tls",
        "status": status,  # type: ignore[typeddict-item]
        "reason": reason,
        "detail": detail,
        "error": detail if status in {"blocked", "suspicious", "error", "inconclusive"} else None,
        "confidence": confidence,  # type: ignore[typeddict-item]
        "duration_ms": duration_ms,
    }


def _probe_tls(
    target: str,
    port: int,
    selected: list[str],
    server_name: str | None,
    control_sni: str | None,
    config: TimeoutConfig,
) -> tuple[list[TlsAttempt], list[TlsAttempt]]:
    """Run real-SNI and control handshakes for the selected addresses."""
    deadline = deadline_for(config)
    with_config = bounded_timeout(config, deadline)
    with_sni = parallel_map(
        lambda address: _attempt(address, port, server_name, target, with_config),
        selected,
    )
    if server_name is None or not any(attempt["status"] in _FAILURE_STATUSES for attempt in with_sni):
        return with_sni, []
    failed_addresses = [
        address
        for address in selected
        if any(failed["address"] == address and failed["status"] in _FAILURE_STATUSES for failed in with_sni)
    ]
    control_name = control_sni or None
    control_config = bounded_timeout(config, deadline)
    without_sni = parallel_map(
        lambda address: _attempt(address, port, control_name, target, control_config),
        failed_addresses,
    )
    return with_sni, without_sni


def check_tls(
    target: str,
    port: int = 443,
    *,
    timeout_config: TimeoutConfig | None = None,
    addresses: list[str] | None = None,
    control_sni: str | None = None,
    max_addresses: int = DEFAULT_MAX_ADDRESSES,
) -> TlsCheckReport:
    """Detect SNI-based TLS filtering for *target*.

    Args:
        target: Hostname or IP literal.
        port: TLS port.
        timeout_config: Unified timeout configuration.
        addresses: Pre-resolved addresses.  When omitted, the target is
            resolved through the system resolver.
        control_sni: Optional neutral SNI used for the control handshake.
            When omitted, a handshake without SNI is used.
        max_addresses: Maximum number of addresses to probe.

    Returns:
        Structured TLS report.  Expected failures are returned, not raised.
    """
    config = timeout_config or TimeoutConfig()
    start = perf_counter()
    resolved = resolve_addresses(target, port, config, max_addresses) if addresses is None else addresses
    server_name = _server_name(target)
    with_sni: list[TlsAttempt] = []
    without_sni: list[TlsAttempt] = []

    if not resolved:
        layer = _layer("error", "tls_no_addresses", f"Could not resolve {target}.", "high")
        return {
            "layer": layer,
            "target": target,
            "port": port,
            "with_sni": with_sni,
            "without_sni": without_sni,
            "certificate_mismatch": False,
        }

    try:
        with timeout_context(config):
            with_sni, without_sni = _probe_tls(
                target,
                port,
                resolved[:max_addresses],
                server_name,
                control_sni,
                config,
            )
    except OperationTimeoutError:
        duration = round((perf_counter() - start) * 1000, 2)
        layer = _layer("error", "tls_timeout", "TLS probe exceeded its lifetime timeout.", "high", duration)
        return {
            "layer": layer,
            "target": target,
            "port": port,
            "with_sni": with_sni,
            "without_sni": without_sni,
            "certificate_mismatch": False,
        }

    layer = _classify(with_sni, without_sni)
    layer["duration_ms"] = round((perf_counter() - start) * 1000, 2)
    mismatch = any(
        attempt["certificate"] is not None and attempt["certificate"]["matches"] == "false"
        for attempt in with_sni
        if attempt["status"] == "ok"
    )
    return {
        "layer": layer,
        "target": target,
        "port": port,
        "with_sni": with_sni,
        "without_sni": without_sni,
        "certificate_mismatch": mismatch,
    }
