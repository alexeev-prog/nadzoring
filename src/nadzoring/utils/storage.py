"""Atomic persistence helpers shared by CLI and dashboard stores."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any


def _write_temporary(descriptor: int, temporary: Path, text: str, mode: int | None) -> None:
    """Write and flush a temporary file, optionally changing its mode."""
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    if mode is not None:
        temporary.chmod(mode)


def atomic_write_text(path: Path, text: str, *, mode: int | None = None) -> Path:
    """Write text atomically, optionally restricting file permissions.

    Args:
        path: Destination path.
        text: UTF-8 content to write.
        mode: Optional POSIX permission bits applied before the rename.

    Returns:
        The written path.

    Raises:
        OSError: When the file cannot be written or replaced.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        _write_temporary(descriptor, temporary, text, mode)
        temporary.replace(path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    return path


def atomic_write_json(path: Path, value: Any, *, mode: int | None = None) -> Path:
    """Serialise a value as pretty JSON and write it atomically.

    Args:
        path: Destination path.
        value: JSON-serialisable value.
        mode: Optional POSIX permission bits.

    Returns:
        The written path.
    """
    return atomic_write_text(path, json.dumps(value, indent=2, ensure_ascii=False), mode=mode)
