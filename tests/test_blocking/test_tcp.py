"""Tests for TCP reachability probing."""

from __future__ import annotations

import socket
from typing import Any

import pytest

from nadzoring.blocking import tcp as tcp_module
from nadzoring.blocking.tcp import (
    _attempt,
    _attempt_result,
    _classify,
    _os_error_status,
    check_tcp,
    resolve_addresses,
)
from nadzoring.utils.timeout import OperationTimeoutError, TimeoutConfig


class FakeSocket:
    """Minimal socket double."""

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


def attempt(address: str = "192.0.2.1", status: str = "connected") -> dict[str, Any]:
    return {
        "address": address,
        "port": 443,
        "status": status,
        "duration_ms": 1.0,
        "error": None if status == "connected" else status,
    }


def test_resolve_addresses_ip_literal():
    assert resolve_addresses("192.0.2.1", 443, TimeoutConfig(lifetime=1)) == ["192.0.2.1"]
    assert resolve_addresses("[2001:db8::1]", 443, TimeoutConfig(lifetime=1)) == ["2001:db8::1"]


def test_resolve_addresses_deduplicates_and_limits(monkeypatch):
    infos = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 443)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 443)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.2", 443)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.3", 443)),
    ]
    monkeypatch.setattr(tcp_module.socket, "getaddrinfo", lambda *args, **kwargs: infos)
    result = resolve_addresses("example.com", 443, TimeoutConfig(lifetime=1), max_addresses=2)
    assert result == ["192.0.2.1", "192.0.2.2"]


@pytest.mark.parametrize("error", [socket.gaierror(), OSError("boom"), OperationTimeoutError()])
def test_resolve_addresses_failures(monkeypatch, error):
    def fail(*args, **kwargs):
        raise error

    monkeypatch.setattr(tcp_module.socket, "getaddrinfo", fail)
    assert resolve_addresses("example.com", 443, TimeoutConfig(lifetime=1)) == []


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (TimeoutError(), "timeout"),
        (ConnectionResetError(), "reset"),
        (ConnectionRefusedError(), "refused"),
    ],
)
def test_attempt_common_failures(monkeypatch, error, expected):
    monkeypatch.setattr(tcp_module.socket, "socket", lambda *args: FakeSocket(error))
    result = _attempt("192.0.2.1", 443, TimeoutConfig(lifetime=1))
    assert result["status"] == expected


@pytest.mark.parametrize(
    ("errno_value", "expected"),
    [(101, "unreachable"), (113, "unreachable"), (111, "refused"), (104, "reset"), (99, "error")],
)
def test_attempt_os_errors(monkeypatch, errno_value, expected):
    error = OSError(errno_value, "error")
    monkeypatch.setattr(tcp_module.socket, "socket", lambda *args: FakeSocket(error))
    result = _attempt("192.0.2.1", 443, TimeoutConfig(lifetime=1))
    assert result["status"] == expected


def test_attempt_success(monkeypatch):
    created: list[FakeSocket] = []

    def factory(*args):
        sock = FakeSocket()
        created.append(sock)
        return sock

    monkeypatch.setattr(tcp_module.socket, "socket", factory)
    result = _attempt("192.0.2.1", 443, TimeoutConfig(connect=2, read=3, lifetime=4))
    assert result["status"] == "connected"
    assert result["duration_ms"] is not None
    assert created[0].address == ("192.0.2.1", 443)
    assert created[0].timeout == 2
    assert created[0].closed


def test_os_error_status_direct():
    assert _os_error_status(OSError(101, "x")) == "unreachable"
    assert _os_error_status(OSError(111, "x")) == "refused"
    assert _os_error_status(OSError(104, "x")) == "reset"
    assert _os_error_status(OSError(1, "x")) == "error"


def test_attempt_result_shape():
    result = _attempt_result("192.0.2.1", 443, "connected", 0.0, None)
    assert result["status"] == "connected"


@pytest.mark.parametrize(
    ("statuses", "expected_status", "expected_reason"),
    [
        (["connected", "timeout"], "ok", "tcp_connected"),
        (["timeout", "timeout"], "blocked", "tcp_filtered"),
        (["reset"], "blocked", "tcp_filtered"),
        (["refused"], "inconclusive", "tcp_refused"),
        (["unreachable"], "inconclusive", "tcp_unreachable"),
        (["error"], "error", "tcp_error"),
    ],
)
def test_classify(statuses, expected_status, expected_reason):
    result = _classify([attempt(f"192.0.2.{index}", status) for index, status in enumerate(statuses)])
    assert result["status"] == expected_status
    assert result["reason"] == expected_reason


def test_check_tcp_no_addresses(monkeypatch):
    monkeypatch.setattr(tcp_module, "resolve_addresses", lambda *args: [])
    result = check_tcp("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["layer"]["status"] == "error"
    assert result["layer"]["reason"] == "tcp_no_addresses"


def test_check_tcp_timeout(monkeypatch):
    def fail(*args):
        raise OperationTimeoutError

    monkeypatch.setattr(tcp_module, "resolve_addresses", lambda *args: ["192.0.2.1"])
    monkeypatch.setattr(tcp_module, "_attempt", fail)
    result = check_tcp("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["layer"]["status"] == "error"
    assert result["layer"]["reason"] == "tcp_timeout"


def test_check_tcp_normal(monkeypatch):
    monkeypatch.setattr(tcp_module, "resolve_addresses", lambda *args: ["192.0.2.1"])
    monkeypatch.setattr(tcp_module, "_attempt", lambda address, port, config: attempt(address))
    result = check_tcp("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["layer"]["status"] == "ok"
    assert result["addresses"] == ["192.0.2.1"]


def test_check_tcp_uses_supplied_addresses(monkeypatch):
    called = False

    def fake_resolve(*args):
        nonlocal called
        called = True
        return []

    monkeypatch.setattr(tcp_module, "resolve_addresses", fake_resolve)
    monkeypatch.setattr(tcp_module, "_attempt", lambda address, port, config: attempt(address))
    result = check_tcp(
        "example.com",
        timeout_config=TimeoutConfig(lifetime=1),
        addresses=["192.0.2.9"],
    )
    assert result["addresses"] == ["192.0.2.9"]
    assert called is False


def test_attempt_operation_timeout_propagates(monkeypatch):
    """Lifetime timeout errors are not converted into ordinary TCP failures."""
    monkeypatch.setattr(tcp_module.socket, "socket", lambda *args: FakeSocket(OperationTimeoutError()))
    with pytest.raises(OperationTimeoutError):
        _attempt("192.0.2.1", 443, TimeoutConfig(lifetime=1))


def test_check_tcp_clips_probe_config_to_lifetime(monkeypatch):
    """Attempt configs are clipped to the remaining layer budget."""
    seen: list[TimeoutConfig] = []

    def fake_attempt(address, port, config):
        seen.append(config)
        return attempt(address)

    monkeypatch.setattr(tcp_module, "resolve_addresses", lambda *args: ["192.0.2.1", "192.0.2.2"])
    monkeypatch.setattr(tcp_module, "_attempt", fake_attempt)
    check_tcp("example.com", timeout_config=TimeoutConfig(connect=5, read=10, lifetime=0.5))
    assert len(seen) == 2
    assert all(config.connect <= 0.5 and config.lifetime <= 0.5 for config in seen)
