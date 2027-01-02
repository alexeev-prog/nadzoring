"""Tests for the dashboard-managed MCP server lifecycle and preflight checks."""

from __future__ import annotations

import logging
import socket
import threading
import time
from pathlib import Path
from typing import Any

from nadzoring.mcp import sdk as mcp_sdk
from nadzoring.web import mcp_control
from nadzoring.web.mcp_control import McpServerManager


def _free_port() -> int:
    """Reserve and release an ephemeral loopback port."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _manager(tmp_path: Path, **overrides: Any) -> McpServerManager:
    """Create a manager with isolated temporary state."""
    values: dict[str, Any] = {
        "host": "127.0.0.1",
        "port": _free_port(),
        "allow_mutating": False,
        "tokens_file": tmp_path / "api_tokens.json",
        "config_file": tmp_path / "nadzoring.toml",
    }
    values.update(overrides)
    return McpServerManager(**values)


def _patch_build(monkeypatch: Any, server: Any) -> None:
    """Make every manager build the supplied fake uvicorn server."""
    monkeypatch.setattr(McpServerManager, "_build_server", lambda _self: server)


def _ipv6_available() -> bool:
    """Return whether the loopback IPv6 address can be bound locally."""
    if not socket.has_ipv6:
        return False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
            sock.bind(("::1", 0))
    except OSError:
        return False
    return True


class _FakeServer:
    """Minimal uvicorn server stub for failure and timeout scenarios."""

    def __init__(
        self,
        *,
        started: bool = False,
        error: BaseException | None = None,
        hold: threading.Event | None = None,
    ) -> None:
        """Configure the fake startup result."""
        self.started = started
        self.should_exit = False
        self._error = error
        self._hold = hold

    def run(self) -> None:
        """Simulate server execution."""
        if self._error is not None:
            raise self._error
        if self._hold is not None:
            while not self.should_exit:
                time.sleep(0.005)
            self._hold.wait(1.0)


def test_preflight_checks_sdk_host_port_and_normalises_host(tmp_path: Path, monkeypatch):
    """Preflight reports SDK, loopback and port availability issues."""
    manager = _manager(tmp_path)
    payload = manager.preflight()
    assert payload["ok"] is True
    assert payload["host"] == "127.0.0.1"
    assert [check["id"] for check in payload["checks"]] == ["sdk", "host", "port"]
    assert all(check["ok"] for check in payload["checks"])

    localhost = _manager(tmp_path, host="localhost").preflight()
    assert localhost["ok"] is True
    assert localhost["host"] == "127.0.0.1"

    if _ipv6_available():
        ipv6 = _manager(tmp_path, host="::1").preflight()
        assert ipv6["host"] == "::1"
        assert ipv6["checks"][1]["ok"] is True
        assert ipv6["checks"][2]["ok"] is True

    invalid_host = _manager(tmp_path, host="0.0.0.0").preflight()
    assert invalid_host["ok"] is False
    assert invalid_host["checks"][1]["ok"] is False
    assert "loopback-only" in invalid_host["checks"][1]["detail"]

    invalid_port = _manager(tmp_path, port=0).preflight()
    assert invalid_port["ok"] is False
    assert invalid_port["checks"][2]["ok"] is False
    assert "outside" in invalid_port["checks"][2]["detail"]

    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        busy_port = int(busy.getsockname()[1])
        occupied = _manager(tmp_path, port=busy_port).preflight()
        assert occupied["ok"] is False
        assert occupied["checks"][2]["ok"] is False
        assert "already in use" in occupied["checks"][2]["detail"]

    def missing_sdk(_name: str) -> Any:
        raise ModuleNotFoundError("No module named 'mcp'", name="mcp")

    with monkeypatch.context() as patch:
        patch.setattr(mcp_sdk.importlib, "import_module", missing_sdk)
        missing = manager.preflight()
    assert missing["ok"] is False
    assert missing["checks"][0]["ok"] is False
    assert "not installed" in missing["checks"][0]["detail"]


def test_snapshot_logs_and_stop_when_stopped(tmp_path: Path):
    """Snapshot covers IPv6 URLs, logs are bounded and stop is idempotent."""
    manager = _manager(tmp_path, allow_mutating=True)
    snapshot = manager.snapshot()
    assert snapshot["state"] == "stopped"
    assert snapshot["running"] is False
    assert snapshot["allow_mutating"] is True
    assert snapshot["uptime_seconds"] == 0
    assert snapshot["last_error"] is None
    assert snapshot["url"].startswith("http://127.0.0.1:")

    ipv6 = _manager(tmp_path, host="::1", port=8766).snapshot()
    assert ipv6["url"] == "http://[::1]:8766/mcp"

    manager.add_log("INFO", "first")
    manager.add_log("warning", "second")
    assert [entry["level"] for entry in manager.logs()] == ["info", "warning"]
    assert manager.logs(0)[-1]["message"] == "second"
    assert len(manager.logs(1)) == 1
    assert manager.stop()["state"] == "stopped"

    manager._remove_handler()
    manager._remove_handler()


def test_start_stop_real_server_and_log_relay(tmp_path: Path):
    """The manager starts a real HTTP server, relays logs and stops cleanly."""
    manager = _manager(tmp_path)
    started = manager.start()
    try:
        assert started["state"] == "running"
        assert started["running"] is True
        assert started["url"].startswith("http://127.0.0.1:")
        assert started["uptime_seconds"] >= 0
        logging.getLogger("uvicorn.error").warning("relay-check-message")
        entries = manager.logs()
        assert any("Starting MCP server" in entry["message"] for entry in entries)
        assert any("listening" in entry["message"] for entry in entries)
        assert any(entry["message"] == "relay-check-message" for entry in entries)
        duplicate = manager.start()
        assert duplicate["state"] == "running"
    finally:
        stopped = manager.stop()
    assert stopped["state"] == "stopped"
    assert stopped["running"] is False
    assert stopped["uptime_seconds"] == 0
    assert any("Stopping MCP server" in entry["message"] for entry in manager.logs())
    assert any("MCP server stopped" in entry["message"] for entry in manager.logs())
    assert manager.stop()["state"] == "stopped"


def test_start_build_failure_records_error(tmp_path: Path, monkeypatch):
    """Import or application build failures surface as error state."""
    manager = _manager(tmp_path)

    def broken_build(_self: Any) -> Any:
        raise RuntimeError("build exploded")

    monkeypatch.setattr(McpServerManager, "_build_server", broken_build)
    snapshot = manager.start()
    assert snapshot["state"] == "error"
    assert snapshot["running"] is False
    assert "build exploded" in snapshot["last_error"]
    assert manager.logs()[-1]["level"] == "error"


def test_start_fake_server_errors_and_unexpected_exit(tmp_path: Path, monkeypatch):
    """Thread exceptions and early exits transition to an error state."""
    exited = _manager(tmp_path)
    _patch_build(monkeypatch, _FakeServer(started=False))
    exited_snapshot = exited.start()
    assert exited_snapshot["state"] == "error"
    assert "exited unexpectedly" in exited_snapshot["last_error"]

    failed = _manager(tmp_path)
    _patch_build(monkeypatch, _FakeServer(started=False, error=RuntimeError("boom")))
    failed_snapshot = failed.start()
    assert failed_snapshot["state"] == "error"
    assert "MCP server error: boom" in failed_snapshot["last_error"]

    exited_code = _manager(tmp_path)
    _patch_build(monkeypatch, _FakeServer(started=False, error=SystemExit(2)))
    code_snapshot = exited_code.start()
    assert code_snapshot["state"] == "error"
    assert "exited with code 2" in code_snapshot["last_error"]


def test_start_bind_failure_captures_uvicorn_error_and_removes_handler(tmp_path: Path):
    """A real bind failure records the uvicorn error and detaches its log relay."""
    logger = logging.getLogger("uvicorn.error")
    before = list(logger.handlers)
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        port = int(busy.getsockname()[1])
        manager = _manager(tmp_path, port=port)
        snapshot = manager.start()
        after = list(logger.handlers)
    assert snapshot["state"] == "error"
    assert snapshot["running"] is False
    assert "MCP server failed to start" in snapshot["last_error"]
    assert "use" in snapshot["last_error"].lower()
    assert after == before
    assert any(entry["level"] == "error" for entry in manager.logs())


def test_start_timeout_and_stop_timeout(tmp_path: Path, monkeypatch):
    """Startup and shutdown deadlines report errors and retain logs."""
    monkeypatch.setattr(mcp_control, "_START_TIMEOUT", 0.05)
    monkeypatch.setattr(mcp_control, "_STOP_TIMEOUT", 0.01)
    slow_release = threading.Event()
    never_started = _manager(tmp_path)
    _patch_build(monkeypatch, _FakeServer(started=False, hold=slow_release))
    snapshot = never_started.start()
    assert snapshot["state"] == "error"
    assert snapshot["last_error"] == "MCP server did not start in time"
    slow_release.set()
    time.sleep(0.05)

    hold = threading.Event()
    stuck = _manager(tmp_path)
    _patch_build(monkeypatch, _FakeServer(started=True, hold=hold))
    running = stuck.start()
    assert running["state"] == "running"
    stopped = stuck.stop()
    assert stopped["state"] == "running"
    assert stopped["running"] is True
    assert stopped["last_error"] == "MCP server did not stop in time"
    assert any("did not stop in time" in entry["message"] for entry in stuck.logs())
    hold.set()
    deadline = time.monotonic() + 1.0
    while stuck.snapshot()["state"] != "stopped" and time.monotonic() < deadline:
        time.sleep(0.01)
    final = stuck.snapshot()
    assert final["state"] == "stopped"
    assert final["last_error"] is None
    assert stuck.stop()["state"] == "stopped"
