"""Tests for TLS/SNI blocking detection."""

from __future__ import annotations

import ssl
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from nadzoring.blocking import tls as tls_module
from nadzoring.blocking.tls import (
    _attempt,
    _attempt_result,
    _certificate_names,
    _classify,
    _handshake,
    _host_matches,
    _name_attribute,
    _server_name,
    _summarize,
    _tls_context,
    check_tls,
    parse_certificate,
)
from nadzoring.utils.timeout import OperationTimeoutError, TimeoutConfig


class FakeSocket:
    """Minimal socket double for the TLS handshake."""

    def __init__(self, connect_error: Exception | None = None) -> None:
        self.connect_error = connect_error
        self.timeout: float | None = None
        self.address: tuple[str, int] | None = None
        self.closed = False

    def settimeout(self, value: float) -> None:
        self.timeout = value

    def connect(self, address: tuple[str, int]) -> None:
        self.address = address
        if self.connect_error is not None:
            raise self.connect_error

    def close(self) -> None:
        self.closed = True


class FakeTlsSocket:
    """TLS socket double returned by the fake context."""

    def __init__(
        self,
        der: bytes | None,
        *,
        version: str = "TLSv1.3",
        cipher: tuple[str, str, int] | None = ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128),
    ) -> None:
        self.der = der
        self._version = version
        self._cipher = cipher

    def __enter__(self) -> FakeTlsSocket:
        return self

    def __exit__(self, *args: Any) -> None:
        return None

    def getpeercert(self, binary_form: bool = False) -> Any:
        return self.der if binary_form else {}

    def version(self) -> str:
        return self._version

    def cipher(self) -> tuple[str, str, int] | None:
        return self._cipher


class FakeContext:
    """SSL context double."""

    def __init__(self, tls_socket: FakeTlsSocket) -> None:
        self.tls_socket = tls_socket
        self.server_hostname: str | None = None

    def wrap_socket(self, sock: FakeSocket, server_hostname: str | None = None) -> FakeTlsSocket:
        _ = sock
        self.server_hostname = server_hostname
        return self.tls_socket


def attempt(
    status: str,
    *,
    address: str = "192.0.2.1",
    sni: str | None = "example.com",
    matches: str | None = None,
) -> dict[str, Any]:
    certificate = None
    if matches is not None:
        certificate = {"matches": matches}
    return {
        "address": address,
        "port": 443,
        "sni": sni,
        "status": status,
        "tls_version": "TLSv1.3" if status == "ok" else None,
        "cipher": "TLS_AES_128_GCM_SHA256" if status == "ok" else None,
        "certificate": certificate,
        "duration_ms": 1.0,
        "error": None if status == "ok" else status,
    }


def test_name_attribute_and_certificate_names(certificate_der, certificate_without_san_der):
    certificate = x509.load_der_x509_certificate(certificate_der)
    assert _name_attribute(certificate.subject, NameOID.COMMON_NAME) == "example.com"
    assert _name_attribute(x509.Name([]), NameOID.COMMON_NAME) == ""
    assert "example.com" in _certificate_names(certificate)
    without_san = x509.load_der_x509_certificate(certificate_without_san_der)
    assert _certificate_names(without_san) == []


@pytest.mark.parametrize(
    ("host", "name", "expected"),
    [
        ("example.com", "example.com", True),
        ("example.com", "other.com", False),
        ("sub.example.org", "*.example.org", True),
        ("example.org", "*.example.org", False),
        ("deep.sub.example.org", "*.example.org", False),
        ("192.0.2.1", "192.0.2.1", True),
        ("192.0.2.1", "not-an-ip", False),
        ("example.com", "", False),
    ],
)
def test_host_matches(host, name, expected):
    assert _host_matches(host, [name]) is expected


def test_parse_certificate_with_san(certificate_der):
    result = parse_certificate(certificate_der, "example.com")
    assert result["subject"] == "example.com"
    assert result["issuer"] == "Test CA"
    assert result["matches"] == "true"
    assert "example.org" in result["san"]
    assert result["not_after"]


def test_parse_certificate_mismatch(certificate_der):
    result = parse_certificate(certificate_der, "other.com")
    assert result["matches"] == "false"


def test_parse_certificate_uses_common_name_without_san(certificate_without_san_der):
    result = parse_certificate(certificate_without_san_der, "example.net")
    assert result["san"] == "example.net"
    assert result["matches"] == "true"


def test_parse_certificate_without_subject():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    from datetime import UTC, datetime, timedelta

    certificate = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([]))
        .issuer_name(x509.Name([]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(days=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=1))
        .sign(key, __import__("cryptography.hazmat.primitives.hashes", fromlist=["SHA256"]).SHA256())
    )
    der = certificate.public_bytes(serialization.Encoding.DER)
    result = parse_certificate(der, "example.com")
    assert result["subject"] == ""
    assert result["issuer"] == ""
    assert result["matches"] == "false"


def test_server_name():
    assert _server_name("192.0.2.1") is None
    assert _server_name("example.com") == "example.com"
    assert _server_name("exämple.com") == "xn--exmple-cua.com"
    long_label = "a" * 64 + ".com"
    assert _server_name(long_label) == long_label


def test_tls_context():
    context = _tls_context()
    assert context.verify_mode == ssl.CERT_NONE
    assert context.check_hostname is False


def test_handshake_success(monkeypatch, certificate_der):
    created: list[FakeSocket] = []
    tls_socket = FakeTlsSocket(certificate_der)
    context = FakeContext(tls_socket)

    def socket_factory(*args):
        sock = FakeSocket()
        created.append(sock)
        return sock

    monkeypatch.setattr(tls_module.socket, "socket", socket_factory)
    monkeypatch.setattr(tls_module, "_tls_context", lambda: context)
    result = _handshake("192.0.2.1", 443, "example.com", "example.com", TimeoutConfig(lifetime=1), 0.0)
    assert result["status"] == "ok"
    assert result["certificate"]["matches"] == "true"
    assert result["tls_version"] == "TLSv1.3"
    assert result["cipher"] == "TLS_AES_128_GCM_SHA256"
    assert context.server_hostname == "example.com"
    assert created[0].closed


def test_handshake_without_certificate(monkeypatch):
    tls_socket = FakeTlsSocket(None, cipher=None)
    monkeypatch.setattr(tls_module.socket, "socket", lambda *args: FakeSocket())
    monkeypatch.setattr(tls_module, "_tls_context", lambda: FakeContext(tls_socket))
    result = _handshake("192.0.2.1", 443, None, "example.com", TimeoutConfig(lifetime=1), 0.0)
    assert result["certificate"] is None
    assert result["cipher"] is None


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (ssl.SSLEOFError("eof"), "eof"),
        (ssl.SSLError("alert"), "alert"),
        (ConnectionResetError("reset"), "reset"),
        (TimeoutError("timeout"), "timeout"),
        (OSError("os"), "tcp_error"),
        (ValueError("value"), "error"),
    ],
)
def test_attempt_exception_mapping(monkeypatch, error, expected):
    def fail(*args):
        raise error

    monkeypatch.setattr(tls_module, "_handshake", fail)
    result = _attempt("192.0.2.1", 443, "example.com", "example.com", TimeoutConfig(lifetime=1))
    assert result["status"] == expected


def test_attempt_success_mapping(monkeypatch):
    monkeypatch.setattr(tls_module, "_handshake", lambda *args: attempt("ok"))
    result = _attempt("192.0.2.1", 443, "example.com", "example.com", TimeoutConfig(lifetime=1))
    assert result["status"] == "ok"


def test_attempt_result_shape():
    result = _attempt_result("192.0.2.1", 443, "example.com", "ok", 0.0, None)
    assert result["status"] == "ok"


def test_summarize_with_and_without_error():
    assert "reset" in _summarize([attempt("reset")])
    assert "ok" in _summarize([attempt("ok")])


def test_classify_certificate_mismatch():
    result = _classify([attempt("ok", matches="false")], [])
    assert result["status"] == "suspicious"
    assert result["reason"] == "tls_certificate_mismatch"


def test_classify_success():
    result = _classify([attempt("ok", matches="true")], [])
    assert result["status"] == "ok"
    assert result["reason"] == "tls_ok"


def test_classify_sni_filter():
    result = _classify([attempt("reset")], [attempt("ok", sni=None)])
    assert result["status"] == "blocked"
    assert result["reason"] == "tls_sni_filter"


def test_classify_sni_rejected():
    result = _classify([attempt("alert")], [attempt("ok", sni=None)])
    assert result["status"] == "suspicious"
    assert result["reason"] == "tls_sni_rejected"


def test_classify_all_failed():
    result = _classify([attempt("timeout")], [])
    assert result["status"] == "inconclusive"
    assert result["reason"] == "tls_handshake_failed"


def test_classify_no_attempts():
    result = _classify([], [])
    assert result["status"] == "error"
    assert result["reason"] == "tls_no_attempt"


def test_check_tls_no_addresses(monkeypatch):
    monkeypatch.setattr(tls_module, "resolve_addresses", lambda *args: [])
    result = check_tls("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["layer"]["status"] == "error"
    assert result["layer"]["reason"] == "tls_no_addresses"


def test_check_tls_timeout(monkeypatch):
    def fail(*args):
        raise OperationTimeoutError

    monkeypatch.setattr(tls_module, "_attempt", fail)
    result = check_tls(
        "example.com",
        timeout_config=TimeoutConfig(lifetime=1),
        addresses=["192.0.2.1"],
    )
    assert result["layer"]["status"] == "error"
    assert result["layer"]["reason"] == "tls_timeout"


def test_check_tls_sni_filter_with_control(monkeypatch):
    calls: list[str | None] = []

    def fake_attempt(address, port, server_hostname, host, config):
        calls.append(server_hostname)
        if server_hostname is None:
            return attempt("ok", sni=None)
        return attempt("reset")

    monkeypatch.setattr(tls_module, "_attempt", fake_attempt)
    result = check_tls(
        "example.com",
        timeout_config=TimeoutConfig(lifetime=1),
        addresses=["192.0.2.1"],
    )
    assert result["layer"]["status"] == "blocked"
    assert result["layer"]["reason"] == "tls_sni_filter"
    assert calls == ["example.com", None]


def test_check_tls_control_sni(monkeypatch):
    calls: list[str | None] = []

    def fake_attempt(address, port, server_hostname, host, config):
        calls.append(server_hostname)
        if server_hostname == "control.example":
            return attempt("ok", sni="control.example")
        return attempt("timeout")

    monkeypatch.setattr(tls_module, "_attempt", fake_attempt)
    result = check_tls(
        "example.com",
        timeout_config=TimeoutConfig(lifetime=1),
        addresses=["192.0.2.1"],
        control_sni="control.example",
    )
    assert result["layer"]["reason"] == "tls_sni_filter"
    assert calls == ["example.com", "control.example"]


def test_check_tls_ip_target(monkeypatch):
    monkeypatch.setattr(tls_module, "_attempt", lambda *args: attempt("ok", sni=None, matches="true"))
    result = check_tls(
        "192.0.2.1",
        timeout_config=TimeoutConfig(lifetime=1),
        addresses=["192.0.2.1"],
    )
    assert result["layer"]["status"] == "ok"
    assert result["without_sni"] == []


def test_check_tls_success_no_control(monkeypatch):
    monkeypatch.setattr(tls_module, "_attempt", lambda *args: attempt("ok", matches="true"))
    result = check_tls(
        "example.com",
        timeout_config=TimeoutConfig(lifetime=1),
        addresses=["192.0.2.1"],
    )
    assert result["layer"]["status"] == "ok"
    assert result["certificate_mismatch"] is False


def test_attempt_operation_timeout_propagates(monkeypatch):
    """Lifetime timeout errors are re-raised instead of mapped to handshake timeouts."""
    def fail(*args):
        raise OperationTimeoutError

    monkeypatch.setattr(tls_module, "_handshake", fail)
    with pytest.raises(OperationTimeoutError):
        _attempt("192.0.2.1", 443, "example.com", "example.com", TimeoutConfig(lifetime=1))
