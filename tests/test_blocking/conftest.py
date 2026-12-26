"""Shared fixtures and fakes for blocking diagnostics tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


class FakeResponse:
    """Minimal requests.Response replacement."""

    def __init__(
        self,
        payload: Any = None,
        *,
        status_code: int = 200,
        headers: dict[str, str] | None = None,
        url: str = "https://example.com/",
        content: bytes = b"",
        encoding: str | None = "utf-8",
        apparent_encoding: str | None = None,
        chunks: list[bytes] | None = None,
        json_error: Exception | None = None,
    ) -> None:
        self.payload = payload
        self.status_code = status_code
        self.headers = headers or {}
        self.url = url
        self.content = content
        self.encoding = encoding
        self.apparent_encoding = apparent_encoding
        self.chunks = chunks
        self.json_error = json_error
        self.closed = False

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code}")

    def json(self) -> Any:
        if self.json_error is not None:
            raise self.json_error
        return self.payload

    def iter_content(self, chunk_size: int = 8192) -> Any:
        _ = chunk_size
        if self.chunks is not None:
            yield from self.chunks
        else:
            yield self.content

    def close(self) -> None:
        self.closed = True


class FakeSocket:
    """Minimal socket replacement for TCP, UDP and local-IP probes."""

    def __init__(
        self,
        *,
        connect_error: Exception | None = None,
        send_error: Exception | None = None,
        recv_value: bytes = b"",
        recv_error: Exception | None = None,
        sockname: tuple[str, int] | None = None,
    ) -> None:
        self.connect_error = connect_error
        self.send_error = send_error
        self.recv_value = recv_value
        self.recv_error = recv_error
        self.sockname = sockname or ("192.0.2.10", 12345)
        self.timeout: float | None = None
        self.address: tuple[str, int] | None = None
        self.sent: bytes | None = None
        self.closed = False

    def settimeout(self, value: float) -> None:
        self.timeout = value

    def connect(self, address: tuple[str, int]) -> None:
        self.address = address
        if self.connect_error is not None:
            raise self.connect_error

    def getsockname(self) -> tuple[str, int]:
        return self.sockname

    def send(self, payload: bytes) -> int:
        if self.send_error is not None:
            raise self.send_error
        self.sent = payload
        return len(payload)

    def recv(self, size: int) -> bytes:
        _ = size
        if self.recv_error is not None:
            raise self.recv_error
        return self.recv_value

    def close(self) -> None:
        self.closed = True


def build_certificate(
    *,
    common_name: str,
    sans: list[x509.GeneralName] | None = None,
    issuer_name: str | None = None,
) -> bytes:
    """Create a self-signed DER certificate for parsing tests."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_name or common_name)])
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
    )
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    certificate = builder.sign(key, hashes.SHA256())
    return certificate.public_bytes(serialization.Encoding.DER)


@pytest.fixture(scope="session")
def certificate_der() -> bytes:
    """Certificate with DNS, wildcard and IP SANs."""
    import ipaddress

    return build_certificate(
        common_name="example.com",
        sans=[
            x509.DNSName("example.com"),
            x509.DNSName("*.example.org"),
            x509.IPAddress(ipaddress.ip_address("192.0.2.1")),
        ],
        issuer_name="Test CA",
    )


@pytest.fixture(scope="session")
def certificate_without_san_der() -> bytes:
    """Certificate with only a common name."""
    return build_certificate(common_name="example.net")
