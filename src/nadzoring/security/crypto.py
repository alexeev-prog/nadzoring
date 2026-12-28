"""Cryptographic security policy and TLS posture auditing."""

from __future__ import annotations

import socket
import ssl
from collections.abc import Mapping
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtensionOID

from nadzoring.config import SUPPORTED_HASHES, NadzoringConfig
from nadzoring.utils.timeout import TimeoutConfig, timeout_context

_STRONG_CIPHERS: str = "ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:!aNULL:!MD5:!RC4:!3DES:!DSS"
_TLS_VERSIONS: Mapping[str, str] = MappingProxyType({"TLSv1.2": "1.2", "TLSv1.3": "1.3"})
_MIN_EC_KEY_BITS: int = 256
_SECONDS_PER_DAY: int = 86400


@dataclass(frozen=True)
class CryptoPolicy:
    """Effective cryptographic policy for TLS and certificate audits.

    Attributes:
        enabled: Enable strict cryptographic mode defaults.
        min_tls_version: Minimum accepted TLS version (``1.2`` or ``1.3``).
        require_forward_secrecy: Reject non-PFS cipher suites.
        min_key_bits: Minimum RSA/DSA key size in bits.
        allowed_hashes: Accepted certificate signature hash algorithms.
    """

    enabled: bool = False
    min_tls_version: str = "1.2"
    require_forward_secrecy: bool = True
    min_key_bits: int = 2048
    allowed_hashes: tuple[str, ...] = SUPPORTED_HASHES

    @classmethod
    def from_config(cls, config: NadzoringConfig) -> CryptoPolicy:
        """Build a policy from loaded application configuration."""
        return cls(
            enabled=config.security_crypto_mode,
            min_tls_version=config.security_min_tls_version,
            require_forward_secrecy=config.security_require_forward_secrecy,
            min_key_bits=config.security_min_key_bits,
            allowed_hashes=config.security_allowed_hashes,
        )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable policy description."""
        return {
            "enabled": self.enabled,
            "min_tls_version": self.min_tls_version,
            "require_forward_secrecy": self.require_forward_secrecy,
            "min_key_bits": self.min_key_bits,
            "allowed_hashes": list(self.allowed_hashes),
            "cipher_profile": "modern-pfs" if self.require_forward_secrecy else "compatible",
        }


def build_ssl_context(policy: CryptoPolicy | None = None) -> ssl.SSLContext:
    """Create a hardened TLS client context for the supplied policy."""
    effective = policy or CryptoPolicy()
    context = ssl.create_default_context()
    context.minimum_version = (
        ssl.TLSVersion.TLSv1_3 if effective.min_tls_version == "1.3" else ssl.TLSVersion.TLSv1_2
    )
    if effective.require_forward_secrecy:
        context.set_ciphers(_STRONG_CIPHERS)
    if effective.enabled:
        context.options |= ssl.OP_NO_COMPRESSION
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = True
        context.verify_flags |= ssl.VERIFY_X509_STRICT
    return context


def _key_details(public_key: object) -> tuple[str, int]:
    """Return the public-key algorithm and its size in bits."""
    if isinstance(public_key, rsa.RSAPublicKey):
        return "RSA", public_key.key_size
    if isinstance(public_key, dsa.DSAPublicKey):
        return "DSA", public_key.key_size
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return "EC", public_key.curve.key_size
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return "Ed25519", _MIN_EC_KEY_BITS
    if isinstance(public_key, ed448.Ed448PublicKey):
        return "Ed448", 448
    raise TypeError("Unsupported certificate public key type")


def _key_compliant(algorithm: str, bits: int, min_bits: int) -> bool:
    """Check whether key algorithm and size satisfy the policy."""
    if algorithm in {"RSA", "DSA"}:
        return bits >= min_bits
    if algorithm == "EC":
        return bits >= _MIN_EC_KEY_BITS
    return algorithm in {"Ed25519", "Ed448"}


def _certificate_dns_names(certificate: x509.Certificate) -> list[str]:
    """Return DNS SAN entries from a parsed certificate."""
    try:
        extension = certificate.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        return [str(name) for name in extension.value.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        return []


def _hostname_matches(hostname: str, certificate: x509.Certificate) -> bool:
    """Check DNS SAN or common name against a hostname, including wildcards."""
    names = _certificate_dns_names(certificate)
    if not names:
        names = [
            str(attribute.value)
            for attribute in certificate.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        ]
    target = hostname.strip().lower().rstrip(".")
    for raw_name in names:
        pattern = raw_name.strip().lower().rstrip(".")
        if target == pattern:
            return True
        wildcard_match = (
            pattern.startswith("*.")
            and "." in target
            and target.split(".", 1)[1] == pattern[2:]
        )
        if wildcard_match:
            return True
    return False


def _cert_time(certificate: x509.Certificate, utc_name: str, legacy_name: str) -> datetime:
    """Read a timezone-aware certificate validity timestamp."""
    value = getattr(certificate, utc_name, None)
    if isinstance(value, datetime):
        return value
    legacy = getattr(certificate, legacy_name)
    return legacy.replace(tzinfo=UTC) if isinstance(legacy, datetime) else datetime.now(UTC)


def _assess_loaded_certificate(
    certificate: x509.Certificate,
    *,
    hostname: str | None = None,
    policy: CryptoPolicy | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Validate an already parsed X.509 certificate against the policy."""
    effective = policy or CryptoPolicy()
    current = now or datetime.now(UTC)
    algorithm, bits = _key_details(certificate.public_key())
    signature_algorithm = certificate.signature_hash_algorithm
    hash_name = "eddsa" if signature_algorithm is None else signature_algorithm.name.lower()
    not_before = _cert_time(certificate, "not_valid_before_utc", "not_valid_before")
    not_after = _cert_time(certificate, "not_valid_after_utc", "not_valid_after")
    key_ok = _key_compliant(algorithm, bits, effective.min_key_bits)
    hash_ok = hash_name == "eddsa" or hash_name in effective.allowed_hashes
    time_ok = not_before <= current <= not_after
    checks: list[dict[str, Any]] = [
        {"name": "key-strength", "ok": key_ok, "detail": f"{algorithm} {bits} bits"},
        {"name": "signature-hash", "ok": hash_ok, "detail": hash_name},
        {"name": "validity", "ok": time_ok, "detail": f"{not_before.isoformat()} .. {not_after.isoformat()}"},
    ]
    hostname_ok = _hostname_matches(hostname, certificate) if hostname else True
    if hostname:
        checks.append({"name": "hostname", "ok": hostname_ok, "detail": hostname})
    return {
        "valid": all(bool(item["ok"]) for item in checks),
        "subject": certificate.subject.rfc4514_string(),
        "issuer": certificate.issuer.rfc4514_string(),
        "serial": format(certificate.serial_number, "x"),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": int((not_after - current).total_seconds() // _SECONDS_PER_DAY),
        "signature_algorithm": hash_name,
        "public_key": {"algorithm": algorithm, "bits": bits},
        "hostname": hostname,
        "hostname_matches": hostname_ok if hostname else None,
        "checks": checks,
    }


def assess_certificate(
    der: bytes,
    *,
    hostname: str | None = None,
    policy: CryptoPolicy | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Validate an X.509 certificate against the cryptographic policy."""
    certificate = x509.load_der_x509_certificate(der)
    return _assess_loaded_certificate(certificate, hostname=hostname, policy=policy, now=now)


def _version_tuple(version: str) -> tuple[int, int]:
    """Convert a dotted TLS version to a comparable tuple."""
    parts = version.split(".")
    if len(parts) != 2 or not all(part.isdigit() for part in parts):
        return (0, 0)
    return (int(parts[0]), int(parts[1]))


def _fetch_tls_peer(
    host: str,
    port: int,
    context: ssl.SSLContext,
    timeout: TimeoutConfig,
) -> tuple[str, tuple[str, str, int], bytes]:
    """Connect to a peer, returning negotiated protocol, cipher and DER certificate."""
    with ExitStack() as stack:
        stack.enter_context(timeout_context(timeout))
        raw_socket = stack.enter_context(socket.create_connection((host, port), timeout=timeout.connect))
        raw_socket.settimeout(timeout.read)
        tls_socket = stack.enter_context(context.wrap_socket(raw_socket, server_hostname=host))
        return (
            tls_socket.version() or "",
            tls_socket.cipher() or ("", "", 0),
            tls_socket.getpeercert(binary_form=True) or b"",
        )


def audit_tls(
    host: str,
    port: int = 443,
    *,
    timeout_config: TimeoutConfig | None = None,
    policy: CryptoPolicy | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Audit a remote TLS endpoint against the cryptographic policy."""
    effective = policy or CryptoPolicy()
    timeout = timeout_config or TimeoutConfig()
    context = build_ssl_context(effective)
    # Auditing assesses the certificate itself below; transport verification
    # is disabled so invalid/expired/self-signed certificates produce checks
    # instead of aborting the TLS handshake.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    result: dict[str, Any] = {
        "target": host,
        "port": port,
        "ok": False,
        "policy": effective.to_dict(),
    }
    try:
        negotiated, cipher, der = _fetch_tls_peer(host, port, context, timeout)
    except (OSError, ssl.SSLError) as exc:
        result["error"] = str(exc)
        return result
    tls_version = _TLS_VERSIONS.get(negotiated, negotiated)
    version_ok = _version_tuple(tls_version) >= _version_tuple(effective.min_tls_version)
    forward_secrecy = negotiated == "TLSv1.3" or cipher[0].startswith(("ECDHE", "DHE"))
    pfs_ok = forward_secrecy or not effective.require_forward_secrecy
    if der:
        try:
            certificate = assess_certificate(der, hostname=host, policy=effective, now=now)
        except (TypeError, ValueError) as exc:
            certificate = {"valid": False, "checks": [], "error": f"invalid certificate: {exc}"}
    else:
        certificate = {"valid": False, "checks": [], "error": "missing certificate"}
    checks: list[dict[str, Any]] = [
        {"name": "tls-version", "ok": version_ok, "detail": tls_version},
        {"name": "forward-secrecy", "ok": pfs_ok, "detail": cipher[0]},
        {
            "name": "certificate",
            "ok": bool(certificate.get("valid")),
            "detail": "valid" if certificate.get("valid") else "failed",
        },
    ]
    result.update({
        "tls_version": tls_version,
        "cipher": cipher[0],
        "protocol": cipher[1],
        "forward_secrecy": pfs_ok,
        "certificate": certificate,
        "checks": checks,
        "ok": all(bool(item["ok"]) for item in checks),
    })
    return result
