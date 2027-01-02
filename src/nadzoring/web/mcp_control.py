"""Background lifecycle control for the dashboard-managed MCP HTTP server."""

from __future__ import annotations

import logging
import socket
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

from nadzoring.history import utc_now
from nadzoring.mcp.loopback import endpoint_url, normalize_loopback_host
from nadzoring.mcp.sdk import mcp_sdk_installed

_MAX_LOG_LINES: int = 300
_START_TIMEOUT: float = 10.0
_STOP_TIMEOUT: float = 10.0
_POLL_INTERVAL: float = 0.02
_PORT_MAX: int = 65535
_LOG_LOGGERS: tuple[str, ...] = ("uvicorn.error", "uvicorn.access")


def _latest_error_message(entries: deque[dict[str, str]]) -> str | None:
    """Return the most recent error-level log message, if any."""
    for entry in reversed(entries):
        if entry["level"] in {"error", "critical"}:
            return entry["message"]
    return None


def _port_available(host: str, port: int) -> tuple[bool, str]:
    """Check whether a loopback port can be bound."""
    if not 1 <= port <= _PORT_MAX:
        return False, f"Port {port} is outside 1..{_PORT_MAX}"
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.bind((host, port))
    except OSError:
        return False, f"Port {port} on {host} is already in use"
    return True, f"Port {port} is available"


class _LogRelay(logging.Handler):
    """Forward uvicorn log records into the manager's ring buffer."""

    def __init__(self, manager: McpServerManager) -> None:
        """Bind the relay to one manager."""
        super().__init__()
        self._manager = manager

    def emit(self, record: logging.LogRecord) -> None:
        """Append one formatted log record."""
        self._manager.add_log(record.levelname.lower(), record.getMessage())


class McpServerManager:
    """Start, stop and inspect a dashboard-managed loopback MCP HTTP server."""

    def __init__(
        self,
        *,
        host: str,
        port: int,
        allow_mutating: bool,
        tokens_file: Path,
        config_file: Path | None = None,
    ) -> None:
        """Store MCP server settings and initialise process state."""
        self._host = host
        self._port = port
        self._allow_mutating = allow_mutating
        self._tokens_file = tokens_file
        self._config_file = config_file
        self._lock = threading.Lock()
        self._logs: deque[dict[str, str]] = deque(maxlen=_MAX_LOG_LINES)
        self._state = "stopped"
        self._server: Any = None
        self._thread: threading.Thread | None = None
        self._handler: _LogRelay | None = None
        self._started_ts: float | None = None
        self._last_error: str | None = None
        self._stop_requested = False

    def preflight(self) -> dict[str, Any]:
        """Report whether the MCP server can be started.

        Returns:
            Preflight mapping with an overall ``ok`` flag, individual SDK/host/port
            checks, loopback host and port metadata.
        """
        checks: list[dict[str, Any]] = []
        sdk_ok = mcp_sdk_installed()
        checks.append({
            "id": "sdk",
            "ok": sdk_ok,
            "detail": "MCP SDK is available" if sdk_ok else "MCP extra is not installed",
        })
        formatted_host = "127.0.0.1"
        host_ok = True
        host_detail = "Loopback host: 127.0.0.1"
        try:
            formatted_host = normalize_loopback_host(self._host)
            host_detail = f"Loopback host: {formatted_host}"
        except ValueError as exc:
            host_ok = False
            host_detail = str(exc)
        checks.append({"id": "host", "ok": host_ok, "detail": host_detail})
        port_ok, port_detail = _port_available(formatted_host, self._port)
        checks.append({"id": "port", "ok": port_ok, "detail": port_detail})
        return {
            "ok": sdk_ok and host_ok and port_ok,
            "checks": checks,
            "host": formatted_host,
            "port": self._port,
            "transport": "http",
        }

    def snapshot(self) -> dict[str, Any]:
        """Return the current server state and endpoint metadata.

        Returns:
            Snapshot with state, running flag, loopback endpoint, uptime and last error.
        """
        with self._lock:
            return self._snapshot_while_locked()

    def add_log(self, level: str, message: str) -> None:
        """Append one thread-safe log entry.

        Args:
            level: Log level name (stored lower-case).
            message: Human-readable log message.
        """
        entry = {"time": utc_now(), "level": level.lower(), "message": message}
        with self._lock:
            self._logs.append(entry)

    def logs(self, limit: int = 200) -> list[dict[str, str]]:
        """Return the most recent log entries.

        Args:
            limit: Maximum number of newest entries to return (at least one).

        Returns:
            List of timestamped log entries with ``time``, ``level`` and ``message``.
        """
        with self._lock:
            entries = list(self._logs)
        return entries[-max(1, limit):]

    def start(self) -> dict[str, Any]:
        """Start the MCP HTTP server in a background thread.

        Returns:
            Server snapshot after the start attempt, including error details on failure.
        """
        with self._lock:
            if self._state in {"starting", "running", "stopping"}:
                return self._snapshot_while_locked()
            self._state = "starting"
            self._last_error = None
            self._started_ts = None
            self._stop_requested = False
        self.add_log("info", f"Starting MCP server on {endpoint_url(self._host, self._port)}")
        try:
            server = self._build_server()
        except Exception as exc:
            self._fail(f"Cannot start MCP server: {exc}")
            return self.snapshot()
        handler = _LogRelay(self)
        self._attach_handler(handler)
        thread = threading.Thread(target=self._run_server, args=(server,), name="nadzoring-mcp", daemon=True)
        with self._lock:
            self._server = server
            self._thread = thread
            self._handler = handler
        thread.start()
        self._wait_started(server, thread)
        with self._lock:
            if server.started and self._state == "starting":
                self._state = "running"
                self._started_ts = time.time()
        snapshot = self.snapshot()
        if snapshot["state"] == "running":
            self.add_log("info", f"MCP server listening at {endpoint_url(self._host, self._port)}")
        else:
            self._stop_unstarted(server, thread)
        return self.snapshot()

    def stop(self) -> dict[str, Any]:
        """Stop the running MCP HTTP server and wait for shutdown.

        Returns:
            Server snapshot after the stop attempt; a timeout restores the active
            state with ``last_error`` so the operation can be retried.
        """
        with self._lock:
            if self._state not in {"starting", "running"}:
                return self._snapshot_while_locked()
            previous_state = self._state
            self._state = "stopping"
            self._stop_requested = True
            server = self._server
            thread = self._thread
        self.add_log("info", "Stopping MCP server")
        if server is not None:
            server.should_exit = True
        if thread is not None:
            thread.join(timeout=_STOP_TIMEOUT)
        timed_out = False
        with self._lock:
            if self._state == "stopping":
                self._state = previous_state
                self._last_error = "MCP server did not stop in time"
                timed_out = True
        if timed_out:
            self.add_log("error", "MCP server did not stop in time")
        return self.snapshot()

    def _snapshot_while_locked(self) -> dict[str, Any]:
        """Build a snapshot while the caller already holds the state lock."""
        uptime = 0
        if self._state == "running" and self._started_ts is not None:
            uptime = max(0, int(time.time() - self._started_ts))
        return {
            "state": self._state,
            "running": self._state == "running",
            "transport": "http",
            "host": self._host,
            "port": self._port,
            "url": endpoint_url(self._host, self._port),
            "allow_mutating": self._allow_mutating,
            "uptime_seconds": uptime,
            "last_error": self._last_error,
        }

    def _build_server(self) -> Any:
        """Build the uvicorn server with the MCP ASGI application."""
        import uvicorn

        from nadzoring.config import load_config
        from nadzoring.mcp.runtime import ToolRuntime
        from nadzoring.mcp.server import create_http_app

        config = load_config(self._config_file)
        runtime = ToolRuntime.from_config(config, allow_mutating=self._allow_mutating, tokens_file=self._tokens_file)
        app = create_http_app(runtime, host=self._host, port=self._port)
        uv_config = uvicorn.Config(app, host=self._host, port=self._port, log_level="info", log_config=None)
        return uvicorn.Server(uv_config)

    def _wait_started(self, server: Any, thread: threading.Thread) -> None:
        """Wait until uvicorn reports startup, failure or timeout."""
        deadline = time.monotonic() + _START_TIMEOUT
        while not server.started and thread.is_alive() and time.monotonic() < deadline:
            time.sleep(_POLL_INTERVAL)

    def _stop_unstarted(self, server: Any, thread: threading.Thread) -> None:
        """Abort a server that failed to become ready."""
        server.should_exit = True
        thread.join(timeout=_STOP_TIMEOUT)
        message: str | None = None
        with self._lock:
            if self._state == "starting":
                self._state = "error"
                self._last_error = "MCP server did not start in time"
                self._started_ts = None
                message = self._last_error
        if message is not None:
            self.add_log("error", message)

    def _run_server(self, server: Any) -> None:
        """Run uvicorn in its background thread and finalise state."""
        error: str | None = None
        try:
            server.run()
        except SystemExit as exc:
            with self._lock:
                detail = _latest_error_message(self._logs)
            error = (
                f"MCP server failed to start: {detail}"
                if detail
                else f"MCP server exited with code {exc.code}"
            )
        except Exception as exc:
            error = f"MCP server error: {exc}"
        self._finish(error, server)

    def _finish(self, error: str | None, server: Any) -> None:
        """Update state after the server thread returns."""
        self._remove_handler()
        with self._lock:
            if self._server is server:
                self._server = None
                self._thread = None
            if error is not None:
                self._state = "error"
                self._last_error = error
            elif self._state == "stopping" or (
                self._stop_requested and self._state in {"starting", "running"}
            ):
                self._state = "stopped"
                self._last_error = None
            elif self._state in {"starting", "running"}:
                self._state = "error"
                self._last_error = "MCP server exited unexpectedly"
            self._started_ts = None
            state = self._state
            last_error = self._last_error
        if state == "error":
            self.add_log("error", last_error or "MCP server error")
        else:
            self.add_log("info", "MCP server stopped")

    def _fail(self, message: str) -> None:
        """Record a startup failure."""
        with self._lock:
            self._state = "error"
            self._last_error = message
            self._started_ts = None
        self.add_log("error", message)

    def _attach_handler(self, handler: logging.Handler) -> None:
        """Attach the log relay to uvicorn loggers."""
        for name in _LOG_LOGGERS:
            logging.getLogger(name).addHandler(handler)

    def _remove_handler(self) -> None:
        """Detach the log relay from uvicorn loggers."""
        with self._lock:
            handler = self._handler
            self._handler = None
        if handler is None:
            return
        for name in _LOG_LOGGERS:
            logging.getLogger(name).removeHandler(handler)
