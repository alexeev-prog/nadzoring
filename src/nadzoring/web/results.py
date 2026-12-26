"""Encrypted persistence for recent command execution results.

Saved results are encrypted at rest with the dashboard storage key and bound
to the ``command-results`` associated-data label.  Only metadata is listed by
the dashboard API; full result payloads are fetched individually.
"""

from __future__ import annotations

import json
import math
import re
import uuid
from pathlib import Path
from typing import Any

from nadzoring.history import utc_now
from nadzoring.logger import get_logger
from nadzoring.security.at_rest import (
    StorageDataError,
    StorageEncryptionError,
    load_storage_json_auto,
    load_storage_key,
    storage_key_path,
    write_storage_json,
)

logger = get_logger(__name__)

MAX_SAVED_RESULTS: int = 100
MAX_RESULT_BYTES: int = 1_500_000
_RESULT_ID_RE = re.compile(r"^[a-f0-9]{12}$")
_MAX_COMMAND_LENGTH: int = 160


def results_path(log_file: str | Path) -> Path:
    """Return the saved command-results store path next to the event log."""
    return Path(log_file).expanduser().parent / "command-results.json"


def _command_value(payload: dict[str, Any]) -> str:
    """Validate the command name of a saved result."""
    command = payload.get("command")
    if not isinstance(command, str) or not command.strip():
        raise TypeError("'command' must be a string")
    cleaned = command.strip()
    if len(cleaned) > _MAX_COMMAND_LENGTH or any(ord(char) < 32 for char in cleaned):
        raise ValueError(f"command must be at most {_MAX_COMMAND_LENGTH} printable characters")
    return cleaned


def _duration_value(payload: dict[str, Any]) -> float:
    """Validate a result duration in milliseconds."""
    duration = payload.get("duration_ms", 0.0)
    if isinstance(duration, bool) or not isinstance(duration, int | float):
        raise TypeError("'duration_ms' must be a number")
    numeric_duration = float(duration)
    if not math.isfinite(numeric_duration) or numeric_duration < 0:
        raise ValueError("'duration_ms' must be a finite non-negative number")
    return numeric_duration


def _typed_result_fields(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate typed scalar and object fields of a saved result."""
    ok = payload.get("ok", False)
    if not isinstance(ok, bool):
        raise TypeError("'ok' must be a boolean")
    exit_code = payload.get("exit_code")
    if exit_code is not None and (isinstance(exit_code, bool) or not isinstance(exit_code, int)):
        raise TypeError("'exit_code' must be an integer or null")
    stdout = payload.get("stdout", "")
    stderr = payload.get("stderr", "")
    if not isinstance(stdout, str) or not isinstance(stderr, str):
        raise TypeError("'stdout' and 'stderr' must be strings")
    error = payload.get("error")
    if error is not None and not isinstance(error, str):
        raise TypeError("'error' must be a string or null")
    timed_out = payload.get("timed_out", False)
    if not isinstance(timed_out, bool):
        raise TypeError("'timed_out' must be a boolean")
    values = payload.get("values", {})
    if not isinstance(values, dict):
        raise TypeError("'values' must be an object")
    return {
        "ok": ok,
        "exit_code": exit_code,
        "duration_ms": _duration_value(payload),
        "stdout": stdout,
        "stderr": stderr,
        "error": error,
        "timed_out": timed_out,
        "values": values,
    }


def _validate_result(payload: Any) -> dict[str, Any]:
    """Validate and sanitise a command result payload for persistence."""
    if not isinstance(payload, dict):
        raise TypeError("'result' must be an object")
    fields = _typed_result_fields(payload)
    clean = {
        "command": _command_value(payload),
        "ok": fields["ok"],
        "exit_code": fields["exit_code"],
        "duration_ms": fields["duration_ms"],
        "stdout": fields["stdout"],
        "stderr": fields["stderr"],
        "data": payload.get("data"),
        "error": fields["error"],
        "timed_out": fields["timed_out"],
        "values": fields["values"],
    }
    try:
        encoded = json.dumps(clean, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("'result' must contain JSON-serialisable finite values") from exc
    if len(encoded) > MAX_RESULT_BYTES:
        raise ValueError(f"Saved result exceeds {MAX_RESULT_BYTES} bytes")
    return clean


def _resolve_key(log_file: str | Path, key: bytes | None, *, create: bool) -> bytes:
    """Resolve an explicit or sibling storage key for the results store."""
    if key is not None:
        return key
    return load_storage_key(storage_key_path(results_path(log_file)), create=create)


def _valid_records(raw: Any) -> list[dict[str, Any]]:
    """Filter persisted records to valid saved-result entries."""
    if not isinstance(raw, list):
        return []
    return [
        item
        for item in raw
        if isinstance(item, dict)
        and isinstance(item.get("id"), str)
        and _RESULT_ID_RE.fullmatch(str(item["id"]))
        and isinstance(item.get("command"), str)
        and isinstance(item.get("timestamp"), str)
    ]


def load_results(
    log_file: str | Path,
    *,
    key: bytes | None = None,
    limit: int = MAX_SAVED_RESULTS,
    command: str | None = None,
) -> list[dict[str, Any]]:
    """Load persisted saved results newest first.

    Args:
        log_file: Dashboard event log path used to locate the results store.
        key: Optional explicit storage key; the sibling key is auto-discovered.
        limit: Maximum number of records to return.
        command: Optional exact command id filter.

    Returns:
        Valid saved result records; missing or corrupt plaintext stores yield ``[]``.

    Raises:
        StorageEncryptionError: When the encrypted store cannot be decrypted.
    """
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise TypeError("limit must be an integer")
    if limit < 1:
        raise ValueError("limit must be at least 1")
    wanted = _command_value({"command": command}) if command is not None else None
    destination = results_path(log_file)
    try:
        raw = load_storage_json_auto(destination, key=key, aad="command-results")
    except FileNotFoundError:
        return []
    except StorageDataError as exc:
        logger.warning("Cannot read saved command results %s: %s", destination, exc)
        return []
    except StorageEncryptionError:
        raise
    except (OSError, ValueError) as exc:
        logger.warning("Cannot read saved command results %s: %s", destination, exc)
        return []
    records = _valid_records(raw)
    if wanted is not None:
        records = [item for item in records if item.get("command") == wanted]
    return records[:limit]


def load_result_commands(
    log_file: str | Path,
    *,
    key: bytes | None = None,
    limit: int = MAX_SAVED_RESULTS,
) -> list[dict[str, Any]]:
    """Return saved-result counts grouped by command id.

    Args:
        log_file: Dashboard event log path used to locate the results store.
        key: Optional explicit storage key; the sibling key is auto-discovered.
        limit: Maximum number of records considered.

    Returns:
        Sorted list of ``{"command": str, "count": int}`` entries.
    """
    counts: dict[str, int] = {}
    for record in load_results(log_file, key=key, limit=limit):
        name = str(record.get("command", ""))
        if name:
            counts[name] = counts.get(name, 0) + 1
    return [{"command": name, "count": counts[name]} for name in sorted(counts)]


def _load_results_for_write(
    log_file: str | Path,
    key: bytes | None,
    *,
    limit: int,
) -> list[dict[str, Any]]:
    """Load existing results for append, refusing to overwrite undecryptable data."""
    destination = results_path(log_file)
    try:
        raw = load_storage_json_auto(destination, key=key, aad="command-results")
    except FileNotFoundError:
        return []
    except StorageDataError as exc:
        logger.warning("Cannot read saved command results %s: %s", destination, exc)
        return []
    except StorageEncryptionError:
        raise
    except (OSError, ValueError) as exc:
        logger.warning("Cannot read saved command results %s: %s", destination, exc)
        return []
    return _valid_records(raw)[:limit]


def save_result(
    payload: dict[str, Any],
    log_file: str | Path,
    *,
    key: bytes | None = None,
    limit: int = MAX_SAVED_RESULTS,
) -> dict[str, Any]:
    """Validate, encrypt and store one command result.

    Args:
        payload: Command result dictionary.
        log_file: Dashboard event log path used to locate the results store.
        key: Optional explicit storage key; creates the sibling key if missing.
        limit: Maximum records retained.

    Returns:
        Stored record including ``id`` and ``timestamp``.
    """
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise TypeError("limit must be an integer")
    if limit < 1:
        raise ValueError("limit must be at least 1")
    clean = _validate_result(payload)
    resolved_key = _resolve_key(log_file, key, create=True)
    existing = _load_results_for_write(log_file, resolved_key, limit=limit)
    record = {
        "id": uuid.uuid4().hex[:12],
        "timestamp": utc_now(),
        **clean,
    }
    records = [record, *existing][:limit]
    write_storage_json(
        results_path(log_file),
        records,
        key=resolved_key,
        aad="command-results",
        encrypted=True,
        mode=0o600,
    )
    return record


def get_result(
    result_id: str,
    log_file: str | Path,
    *,
    key: bytes | None = None,
) -> dict[str, Any] | None:
    """Return one stored result by id, or ``None`` when missing."""
    if not isinstance(result_id, str) or not _RESULT_ID_RE.fullmatch(result_id):
        return None
    return next((item for item in load_results(log_file, key=key) if item.get("id") == result_id), None)


def delete_result(
    result_id: str,
    log_file: str | Path,
    *,
    key: bytes | None = None,
) -> bool:
    """Delete one stored result by id, rewriting the encrypted store."""
    if not isinstance(result_id, str) or not _RESULT_ID_RE.fullmatch(result_id):
        return False
    records = load_results(log_file, key=key)
    remaining = [item for item in records if item.get("id") != result_id]
    if len(remaining) == len(records):
        return False
    resolved_key = _resolve_key(log_file, key, create=True)
    write_storage_json(
        results_path(log_file),
        remaining,
        key=resolved_key,
        aad="command-results",
        encrypted=True,
        mode=0o600,
    )
    return True


def result_metadata(record: dict[str, Any]) -> dict[str, Any]:
    """Return non-sensitive metadata for a stored result listing."""
    try:
        size = len(json.dumps(record, ensure_ascii=False, allow_nan=False).encode("utf-8"))
    except (TypeError, ValueError):
        size = 0
    return {
        "id": record.get("id", ""),
        "timestamp": record.get("timestamp", ""),
        "command": record.get("command", ""),
        "ok": bool(record.get("ok")),
        "exit_code": record.get("exit_code"),
        "duration_ms": record.get("duration_ms", 0.0),
        "error": record.get("error"),
        "timed_out": bool(record.get("timed_out")),
        "size": size,
        "encrypted": True,
    }
