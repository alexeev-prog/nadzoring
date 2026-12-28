"""Offline cryptographic hash helpers."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from nadzoring.config import SUPPORTED_HASHES

_READ_CHUNK_SIZE: int = 65536


def _algorithm(name: str) -> str:
    """Validate a supported hash algorithm name."""
    algorithm = name.strip().lower()
    if algorithm not in SUPPORTED_HASHES:
        supported = ", ".join(SUPPORTED_HASHES)
        raise ValueError(f"Unsupported hash algorithm: {name}. Use one of: {supported}")
    return algorithm


def hash_text(value: str, *, algorithm: str = "sha256") -> dict[str, Any]:
    """Return a hexadecimal digest for a string."""
    selected = _algorithm(algorithm)
    payload = value.encode("utf-8")
    digest = hashlib.new(selected, payload).hexdigest()
    return {"algorithm": selected, "digest": digest, "bytes": len(payload)}


def hash_file(path: str | Path, *, algorithm: str = "sha256") -> dict[str, Any]:
    """Return a hexadecimal digest for a file read in chunks."""
    selected = _algorithm(algorithm)
    digest = hashlib.new(selected)
    total = 0
    source = Path(path).expanduser()
    try:
        with source.open("rb") as handle:
            while chunk := handle.read(_READ_CHUNK_SIZE):
                digest.update(chunk)
                total += len(chunk)
    except OSError as exc:
        raise ValueError(f"Cannot read file: {exc}") from exc
    return {"algorithm": selected, "digest": digest.hexdigest(), "bytes": total, "path": str(source)}
