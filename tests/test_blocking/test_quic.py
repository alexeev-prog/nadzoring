"""Tests for QUIC/UDP-443 probing."""

from __future__ import annotations

from typing import Any

import pytest

from nadzoring.blocking import quic as quic_module
from nadzoring.blocking.quic import (
    _attempt,
    _attempt_result,
    _classify,
    _is_version_negotiation,
    build_quic_probe,
    check_quic,
)
from nadzoring.utils.timeout import OperationTimeoutError, TimeoutConfig


class FakeUdpSocket:
    """Minimal UDP socket double."""

    def __init__(
        self,
        *,
        recv_value: bytes = b"",
        recv_error: Exception | None = None,
        send_error: Exception | None = None,
    ) -> None:
        self.recv_value = recv_value
        self.recv_error = recv_error
        self.send_error = send_error
        self.timeout: float | None = None
        self.address: tuple[str, int] | None = None
        self.sent: bytes | None = None
        self.closed = False

    def settimeout(self, value: float) -> None:
        self.timeout = value

    def connect(self, address: tuple[str, int]) -> None:
        self.address = address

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


def test_build_quic_probe_layout():
    payload = build_quic_probe()
    assert len(payload) == quic_module.QUIC_PROBE_SIZE
    assert payload[0] == 0xC0
    assert int.from_bytes(payload[1:5], "big") == quic_module.QUIC_PROBE_VERSION
    assert payload[5] == 8
    assert payload[14] == 8


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        (b"\x80\x00\x00\x00\x00", True),
        (b"\x80\x00", False),
        (b"\x00\x00\x00\x00\x00", False),
        (b"\x80\x00\x00\x00\x01", False),
    ],
)
def test_is_version_negotiation(payload, expected):
    assert _is_version_negotiation(payload) is expected


@pytest.mark.parametrize(
    ("socket_args", "expected"),
    [
        ({"recv_value": b"\x80\x00\x00\x00\x00\x00"}, "version_negotiation"),
        ({"recv_value": b"\x40\x00\x00\x00\x01"}, "udp_response"),
        ({"recv_error": TimeoutError()}, "timeout"),
        ({"recv_error": ConnectionRefusedError()}, "refused"),
        ({"recv_error": OSError(101, "unreachable")}, "unreachable"),
        ({"recv_error": OSError(99, "error")}, "error"),
    ],
)
def test_attempt_statuses(monkeypatch, socket_args, expected):
    created: list[FakeUdpSocket] = []

    def factory(*args):
        sock = FakeUdpSocket(**socket_args)
        created.append(sock)
        return sock

    monkeypatch.setattr(quic_module.socket, "socket", factory)
    result = _attempt("192.0.2.1", 443, TimeoutConfig(lifetime=1))
    assert result["status"] == expected
    assert created[0].closed


def test_attempt_sends_probe(monkeypatch):
    sock = FakeUdpSocket(recv_value=b"\x80\x00\x00\x00\x00")
    monkeypatch.setattr(quic_module.socket, "socket", lambda *args: sock)
    _attempt("192.0.2.1", 443, TimeoutConfig(read=2, lifetime=3))
    assert sock.sent is not None
    assert len(sock.sent) == quic_module.QUIC_PROBE_SIZE
    assert sock.timeout == 2


def test_attempt_send_error(monkeypatch):
    sock = FakeUdpSocket(send_error=OSError(101, "unreachable"))
    monkeypatch.setattr(quic_module.socket, "socket", lambda *args: sock)
    result = _attempt("192.0.2.1", 443, TimeoutConfig(lifetime=1))
    assert result["status"] == "unreachable"


def test_attempt_result_shape():
    result = _attempt_result("192.0.2.1", 443, "timeout", 0.0, "No UDP response")
    assert result["status"] == "timeout"


@pytest.mark.parametrize(
    ("statuses", "expected_status", "expected_reason"),
    [
        (["version_negotiation"], "ok", "quic_reachable"),
        (["udp_response"], "ok", "quic_reachable"),
        (["timeout"], "suspicious", "quic_timeout"),
        (["refused"], "inconclusive", "quic_refused"),
        (["unreachable"], "inconclusive", "quic_unreachable"),
        (["error"], "error", "quic_error"),
    ],
)
def test_classify(statuses, expected_status, expected_reason):
    attempts: list[dict[str, Any]] = [
        {
            "address": "192.0.2.1",
            "port": 443,
            "status": status,
            "duration_ms": 1.0,
            "error": None if status != "error" else "error",
        }
        for status in statuses
    ]
    result = _classify(attempts)
    assert result["status"] == expected_status
    assert result["reason"] == expected_reason


def test_check_quic_no_addresses(monkeypatch):
    monkeypatch.setattr(quic_module, "resolve_addresses", lambda *args: [])
    result = check_quic("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["layer"]["status"] == "error"
    assert result["layer"]["reason"] == "quic_no_addresses"


def test_check_quic_timeout(monkeypatch):
    def fail(*args):
        raise OperationTimeoutError

    monkeypatch.setattr(quic_module, "_attempt", fail)
    monkeypatch.setattr(quic_module, "resolve_addresses", lambda *args: ["192.0.2.1"])
    result = check_quic("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["layer"]["status"] == "error"
    assert result["layer"]["reason"] == "quic_probe_timeout"


def test_check_quic_normal(monkeypatch):
    monkeypatch.setattr(
        quic_module,
        "_attempt",
        lambda address, port, config: {
            "address": address,
            "port": port,
            "status": "version_negotiation",
            "duration_ms": 1.0,
            "error": None,
        },
    )
    result = check_quic(
        "example.com",
        timeout_config=TimeoutConfig(lifetime=1),
        addresses=["192.0.2.1"],
    )
    assert result["layer"]["status"] == "ok"


def test_check_quic_uses_supplied_addresses(monkeypatch):
    called = False

    def fake_resolve(*args):
        nonlocal called
        called = True
        return []

    monkeypatch.setattr(quic_module, "resolve_addresses", fake_resolve)
    monkeypatch.setattr(
        quic_module,
        "_attempt",
        lambda address, port, config: {
            "address": address,
            "port": port,
            "status": "timeout",
            "duration_ms": 1.0,
            "error": "timeout",
        },
    )
    result = check_quic(
        "example.com",
        timeout_config=TimeoutConfig(lifetime=1),
        addresses=["192.0.2.9"],
    )
    assert result["attempts"][0]["address"] == "192.0.2.9"
    assert called is False


def test_attempt_operation_timeout_propagates(monkeypatch):
    """Lifetime timeout errors are re-raised instead of mapped to probe timeouts."""
    sock = FakeUdpSocket(recv_error=OperationTimeoutError())
    monkeypatch.setattr(quic_module.socket, "socket", lambda *args: sock)
    with pytest.raises(OperationTimeoutError):
        _attempt("192.0.2.1", 443, TimeoutConfig(lifetime=1))
