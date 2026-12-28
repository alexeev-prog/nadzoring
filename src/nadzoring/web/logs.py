"""Persistent audit and activity log for the local web dashboard."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

from nadzoring.config import default_history_path
from nadzoring.history import utc_now
from nadzoring.logger import get_logger

logger = get_logger(__name__)

_SENSITIVE_KEYS: frozenset[str] = frozenset((
    "password",
    "secret",
    "token",
    "token_hash",
    "csrf",
    "cookie",
    "session",
    "totp",
    "passphrase",
    "private_key",
    "authorization",
    "api_key",
    "access_token",
    "credential",
    "signature",
))
_SENSITIVE_SUFFIXES: tuple[str, ...] = (
    "_password",
    "_secret",
    "_token",
    "_passphrase",
    "_private_key",
    "_api_key",
    "_access_token",
    "_credential",
    "_signature",
)
_MAX_READ_LIMIT: int = 1000


def _is_sensitive_key(key: Any) -> bool:
    """Return whether a structured-log key holds secret material."""
    lowered = str(key).lower()
    if lowered in _SENSITIVE_KEYS or lowered.endswith(_SENSITIVE_SUFFIXES):
        return True
    return any(marker in lowered for marker in ("password", "passphrase", "private_key"))


def default_log_path() -> Path:
    """Return the default dashboard event log path.

    Returns:
        ``web-events.jsonl`` in the Nadzoring XDG state directory.
    """
    return default_history_path().parent / "web-events.jsonl"


def redact(value: Any) -> Any:
    """Recursively redact sensitive values before writing a log record.

    Args:
        value: Arbitrary JSON-like value.

    Returns:
        A copy with sensitive dictionary keys replaced by ``"[redacted]"``.
    """
    if isinstance(value, dict):
        return {
            str(key): "[redacted]" if _is_sensitive_key(key) else redact(item)
            for key, item in value.items()
        }
    if isinstance(value, list | tuple):
        return [redact(item) for item in value]
    return value


class EventLog:
    """Append-only JSON Lines event log with simple size-based rotation."""

    def __init__(self, path: Path, *, max_bytes: int = 2_000_000) -> None:
        """Configure the log destination.

        Args:
            path: JSON Lines file path.
            max_bytes: Rotate to ``<path>.1`` when an append would exceed it.
        """
        self.path = path
        self.max_bytes = max_bytes
        self._lock = threading.Lock()

    def append(self, event: str, message: str = "", *, level: str = "info", **data: Any) -> dict[str, Any]:
        """Append one event and return the stored record.

        Args:
            event: Stable event identifier such as ``run`` or ``login``.
            message: Short human-readable summary.
            level: Severity name (``info``, ``warning`` or ``error``).
            **data: Structured details; sensitive keys are redacted.

        Returns:
            The record written to the log.
        """
        record = {
            "timestamp": utc_now(),
            "level": level.lower(),
            "event": event,
            "message": message,
            "data": redact(data),
        }
        encoded = json.dumps(record, ensure_ascii=False, default=str)
        line = f"{encoded}\n"
        try:
            with self._lock:
                self._write(line)
        except OSError as exc:
            logger.warning("Cannot write web event log %s: %s", self.path, exc)
        return record

    def read(
        self,
        *,
        limit: int = 200,
        level: str | None = None,
        event: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return newest events matching optional level and event filters.

        Args:
            limit: Maximum number of events (clamped to 0..1000).
            level: Exact severity filter.
            event: Exact event identifier filter.

        Returns:
            Matching event records ordered newest first.
        """
        if limit <= 0:
            return []
        requested = min(limit, _MAX_READ_LIMIT)
        matches: list[dict[str, Any]] = []
        for record in reversed(self._iter_records()):
            if level is not None and record.get("level") != level:
                continue
            if event is not None and record.get("event") != event:
                continue
            matches.append(record)
            if len(matches) >= requested:
                break
        return matches

    def count(self, *, event: str | None = None) -> int:
        """Count stored events, optionally restricted to one event id.

        Args:
            event: Exact event identifier filter.

        Returns:
            Number of matching records.
        """
        records = self._iter_records()
        if event is None:
            return len(records)
        return sum(1 for record in records if record.get("event") == event)

    def _write(self, line: str) -> None:
        """Write one encoded line, rotating the log when it is full."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if (
            self.max_bytes > 0
            and self.path.exists()
            and self.path.stat().st_size + len(line.encode("utf-8")) > self.max_bytes
        ):
            backup = Path(f"{self.path}.1")
            backup.unlink(missing_ok=True)
            self.path.replace(backup)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(line)
            handle.flush()

    def _iter_records(self) -> list[dict[str, Any]]:
        """Read every valid record from disk, ignoring malformed lines."""
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            return []
        except (OSError, UnicodeDecodeError) as exc:
            logger.warning("Cannot read web event log %s: %s", self.path, exc)
            return []
        records: list[dict[str, Any]] = []
        for line in lines:
            if not line.strip():
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                records.append(parsed)
        return records
