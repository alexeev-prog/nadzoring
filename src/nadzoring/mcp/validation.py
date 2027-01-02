"""Validation, result envelopes and bounded JSON serialisation for MCP tools."""

from __future__ import annotations

import dataclasses
import json
import math
import re
from collections.abc import Mapping
from datetime import date, datetime
from enum import Enum
from functools import lru_cache, partial
from pathlib import Path
from typing import Annotated, Any, Literal, cast

from mcp.server.mcpserver.utilities.func_metadata import ArgModelBase
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, create_model

from nadzoring.web.catalog import catalog_index

MAX_PAYLOAD_BYTES: int = 2_000_000
_MAX_SUMMARY_LENGTH: int = 500
_TRUNCATED_SUFFIX: str = " (output truncated)"
_TRUNCATED_BUDGET: int = _MAX_SUMMARY_LENGTH - len(_TRUNCATED_SUFFIX)
_MIN_TRUNCATION_BUDGET: int = 256
_MAX_PATH_LENGTH: int = 4096
_MAX_TIMEOUT_SECONDS: int = 3600
_MAX_ERROR_MESSAGE_LENGTH: int = 2000
_HELP_TEXT_LIMIT: int = 200
_MODEL_CACHE_SIZE: int = 64
_ANSI_ESCAPE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

ERROR_CODES: tuple[str, ...] = (
    "invalid_arguments",
    "not_allowed",
    "forbidden",
    "timeout",
    "command_failed",
    "domain_error",
    "not_found",
    "connection_refused",
    "invalid_result",
    "internal_error",
)

_ENVELOPE_KEYS = frozenset(("ok", "data", "error", "meta"))
_ERROR_KEYS = frozenset(("code", "message"))
_META_KEYS = frozenset(("tool", "duration_ms", "truncated"))
_HIDDEN_PARAMS: frozenset[str] = frozenset((
    "output",
    "save",
    "no_color",
    "verbose",
    "quiet",
    "watch",
    "proxy",
    "interval",
    "cycles",
))


class EnvelopeValidationError(ValueError):
    """Raised when an MCP result envelope is malformed or unsafe."""


class McpInput(ArgModelBase):
    """Strict Pydantic base model for all MCP tool arguments."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        hide_input_in_errors=True,
        str_strip_whitespace=True,
        allow_inf_nan=False,
        arbitrary_types_allowed=True,
    )


class TimedInput(McpInput):
    """Shared timeout options matching the CLI timeout model."""

    timeout: float | None = Field(
        default=None,
        gt=0,
        le=_MAX_TIMEOUT_SECONDS,
        description="Lifetime timeout in seconds. Applies to connect and read phases unless overridden.",
    )
    connect_timeout: float | None = Field(
        default=None,
        gt=0,
        le=_MAX_TIMEOUT_SECONDS,
        description="Connection timeout in seconds.",
    )
    read_timeout: float | None = Field(
        default=None,
        gt=0,
        le=_MAX_TIMEOUT_SECONDS,
        description="Read timeout in seconds.",
    )


def sanitize_text(text: str) -> str:
    """Remove ANSI sequences and control characters from response text.

    Args:
        text: Raw text that may contain terminal escapes or control bytes.

    Returns:
        Cleaned single-line-safe text without ANSI escapes or control characters.
    """
    cleaned = _ANSI_ESCAPE.sub("", text).replace("\r\n", "\n").replace("\r", "\n")
    return _CONTROL_CHARS.sub("", cleaned).strip()


def make_error(code: str, message: str) -> dict[str, str]:
    """Build a validated error object with a stable code.

    Args:
        code: One of the stable MCP error codes in :data:`ERROR_CODES`.
        message: Human-readable error text; sanitised and length-bounded.

    Returns:
        Mapping with ``code`` and ``message`` keys.

    Raises:
        EnvelopeValidationError: When ``code`` is not part of the stable set.
    """
    if code not in ERROR_CODES:
        raise EnvelopeValidationError(f"Unknown MCP error code: {code}")
    cleaned = sanitize_text(message)[:_MAX_ERROR_MESSAGE_LENGTH]
    return {"code": code, "message": cleaned or code}


def _json_safe_scalar(value: Any) -> Any:
    """Convert scalar JSON-compatible values."""
    if value is None or isinstance(value, bool | int):
        return value
    if isinstance(value, str):
        return sanitize_text(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise EnvelopeValidationError("Result contains a non-finite number")
        return value
    raise EnvelopeValidationError(f"Unsupported result type: {type(value).__name__}")


def _json_safe_special(value: Any) -> Any:
    """Convert enums, paths, dates and bytes."""
    if isinstance(value, Enum):
        return _json_safe(value.value)
    if isinstance(value, Path):
        return sanitize_text(str(value))
    if isinstance(value, datetime | date):
        return value.isoformat()
    return value.decode("utf-8", errors="replace")


def _json_key(key: Any) -> str:
    """Validate and stringify one mapping key."""
    if not isinstance(key, str | int | float | bool):
        raise EnvelopeValidationError("Result mapping keys must be JSON scalars")
    return sanitize_text(str(key))


def _json_safe_mapping(value: Mapping[Any, Any]) -> dict[str, Any]:
    """Convert a mapping recursively."""
    return {_json_key(key): _json_safe(item) for key, item in value.items()}


def _json_safe(value: Any) -> Any:
    """Convert a domain value into strict JSON-compatible data."""
    if isinstance(value, BaseModel):
        return _json_safe(value.model_dump(mode="json"))
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        fields = {field.name: getattr(value, field.name) for field in dataclasses.fields(value)}
        return _json_safe_mapping(fields)
    if isinstance(value, Enum | Path | datetime | date | bytes):
        return _json_safe_special(value)
    if isinstance(value, Mapping):
        return _json_safe_mapping(value)
    if isinstance(value, list | tuple):
        return [_json_safe(item) for item in value]
    if isinstance(value, set | frozenset):
        return [_json_safe(item) for item in sorted(value, key=str)]
    return _json_safe_scalar(value)


def _assert_mapping_safe(value: Mapping[str, Any]) -> None:
    """Reject non-string keys and unsafe values in a mapping."""
    for key, entry in value.items():
        if not isinstance(key, str):
            raise EnvelopeValidationError("Envelope mapping keys must be strings")
        _assert_json_safe(entry)


def _assert_json_safe(value: Any) -> None:
    """Reject values that are not safe, finite JSON."""
    if value is None or isinstance(value, bool | int | str):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise EnvelopeValidationError("Envelope contains a non-finite number")
        return
    if isinstance(value, list | tuple):
        for entry in value:
            _assert_json_safe(entry)
        return
    if isinstance(value, Mapping):
        _assert_mapping_safe(value)
        return
    raise EnvelopeValidationError(f"Envelope contains non-JSON value: {type(value).__name__}")


def _serialized(value: Any) -> str:
    """Serialise a JSON-safe value deterministically."""
    try:
        return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise EnvelopeValidationError(f"Envelope is not JSON serialisable: {exc}") from exc


def _size_bytes(text: str) -> int:
    return len(text.encode("utf-8"))


def _validate_error(error: Any, *, ok: bool) -> None:
    """Validate consistency and shape of the envelope error field."""
    if ok and error is not None:
        raise EnvelopeValidationError("Successful envelope must not contain an error")
    if not ok and error is None:
        raise EnvelopeValidationError("Failed envelope must contain an error")
    if error is None:
        return
    if not isinstance(error, Mapping) or set(error.keys()) != _ERROR_KEYS:
        raise EnvelopeValidationError("Envelope error must contain code and message")
    if not isinstance(error["code"], str) or error["code"] not in ERROR_CODES:
        raise EnvelopeValidationError("Envelope error code is not stable and known")
    if not isinstance(error["message"], str) or not error["message"]:
        raise EnvelopeValidationError("Envelope error message must be a non-empty string")


def _validate_meta(meta: Any) -> None:
    """Validate the envelope meta field."""
    if not isinstance(meta, Mapping) or set(meta.keys()) != _META_KEYS:
        raise EnvelopeValidationError("Envelope meta must contain tool, duration_ms and truncated")
    if not isinstance(meta["tool"], str) or not meta["tool"]:
        raise EnvelopeValidationError("Envelope meta.tool must be a non-empty string")
    duration = meta["duration_ms"]
    if isinstance(duration, bool) or not isinstance(duration, int | float):
        raise EnvelopeValidationError("Envelope meta.duration_ms must be a finite non-negative number")
    if not math.isfinite(duration) or duration < 0:
        raise EnvelopeValidationError("Envelope meta.duration_ms must be a finite non-negative number")
    if not isinstance(meta["truncated"], bool):
        raise EnvelopeValidationError("Envelope meta.truncated must be a boolean")


def validate_envelope(
    envelope: Mapping[str, Any],
    *,
    max_bytes: int = MAX_PAYLOAD_BYTES,
) -> dict[str, Any]:
    """Validate an outgoing MCP result envelope.

    Args:
        envelope: Candidate envelope with ``ok``, ``data``, ``error`` and ``meta``.
        max_bytes: Maximum serialised UTF-8 size in bytes.

    Returns:
        A shallow copy of the validated envelope.

    Raises:
        EnvelopeValidationError: When the shape, values, JSON safety or size is invalid.
    """
    if not isinstance(envelope, Mapping) or set(envelope.keys()) != _ENVELOPE_KEYS:
        raise EnvelopeValidationError("Envelope must contain exactly ok, data, error and meta")
    ok = envelope["ok"]
    if not isinstance(ok, bool):
        raise EnvelopeValidationError("Envelope ok must be a boolean")
    _validate_error(envelope["error"], ok=ok)
    _validate_meta(envelope["meta"])
    _assert_json_safe(envelope["data"])
    _assert_json_safe(envelope["error"])
    if _size_bytes(_serialized(envelope)) > max_bytes:
        raise EnvelopeValidationError(f"Envelope exceeds the {max_bytes} byte limit")
    return dict(envelope)


def _truncated_payload(
    envelope: dict[str, Any],
    serialized_data: str,
    *,
    max_bytes: int,
) -> dict[str, Any]:
    """Find the largest preview that keeps the envelope within ``max_bytes``."""
    low = 0
    high = len(serialized_data)
    best: dict[str, Any] | None = None
    while low <= high:
        middle = (low + high) // 2
        candidate = {
            **envelope,
            "data": {"truncated": True, "preview": serialized_data[:middle]},
            "meta": {**envelope["meta"], "truncated": True},
        }
        if _size_bytes(_serialized(candidate)) <= max_bytes:
            best = candidate
            low = middle + 1
        else:
            high = middle - 1
    if best is None:
        raise EnvelopeValidationError("max_bytes is too small for an MCP envelope")
    return best


def build_envelope(
    tool: str,
    data: Any,
    *,
    duration_ms: float,
    error: dict[str, str] | None = None,
    truncated: bool = False,
    max_bytes: int = MAX_PAYLOAD_BYTES,
) -> dict[str, Any]:
    """Build, bound and validate an MCP result envelope.

    Args:
        tool: Tool name recorded in ``meta.tool``.
        data: JSON-safe result payload; oversized payloads are truncated.
        duration_ms: Non-negative execution duration in milliseconds.
        error: Optional error mapping; its presence makes ``ok`` false.
        truncated: Initial truncation flag for the result metadata.
        max_bytes: Maximum serialised envelope size in bytes.

    Returns:
        Validated envelope with bounded payload and metadata.

    Raises:
        EnvelopeValidationError: When the payload cannot be made JSON-safe or bounded.
    """
    if max_bytes < _MIN_TRUNCATION_BUDGET:
        raise EnvelopeValidationError("max_bytes is too small for an MCP envelope")
    safe_data = _json_safe(data)
    envelope: dict[str, Any] = {
        "ok": error is None,
        "data": safe_data,
        "error": error,
        "meta": {
            "tool": tool,
            "duration_ms": round(max(0, float(duration_ms)), 2),
            "truncated": truncated,
        },
    }
    if _size_bytes(_serialized(envelope)) > max_bytes:
        envelope = _truncated_payload(envelope, _serialized(safe_data), max_bytes=max_bytes)
    return validate_envelope(envelope, max_bytes=max_bytes)


def serialize_envelope(envelope: Mapping[str, Any]) -> str:
    """Serialise a validated MCP envelope as compact JSON text.

    MCP clients that do not consume ``structuredContent`` read the
    ``TextContent`` block, so the block must carry the actual tool result, not
    only a status line.

    Args:
        envelope: Validated MCP result envelope.

    Returns:
        Compact JSON representation of the envelope.
    """
    return _serialized(envelope)


def summarize_envelope(envelope: Mapping[str, Any]) -> str:
    """Return a short, ANSI-free text summary of an envelope.

    Args:
        envelope: Validated MCP result envelope.

    Returns:
        Single-line summary bounded to the summary length limit.
    """
    meta = envelope["meta"]
    tool = str(meta["tool"])
    duration = float(meta["duration_ms"])
    error = envelope["error"]
    if isinstance(error, Mapping):
        text = f"{tool} failed ({error['code']}): {error['message']}"
    else:
        text = f"{tool} succeeded in {duration:.1f} ms"
    cleaned = sanitize_text(text)
    if meta["truncated"]:
        clipped = cleaned[:_TRUNCATED_BUDGET]
        return f"{clipped}{_TRUNCATED_SUFFIX}"
    return cleaned[:_MAX_SUMMARY_LENGTH]


def validate_path_text(value: str) -> str:
    """Validate a generic path string without touching the filesystem.

    Args:
        value: Candidate path string.

    Returns:
        The original path string when valid.

    Raises:
        ValueError: When the path contains NUL bytes or exceeds the length limit.
    """
    if "\x00" in value or len(value) > _MAX_PATH_LENGTH:
        raise ValueError("path contains invalid characters or is too long")
    return value


def validate_existing_file(value: str) -> str:
    """Validate that a path points to an existing file.

    Args:
        value: Candidate filesystem path.

    Returns:
        The original path string when it points to an existing regular file.

    Raises:
        ValueError: When the path is invalid, missing, or points to a directory.
    """
    validate_path_text(value)
    path = Path(value).expanduser()
    if not path.exists():
        raise ValueError(f"path does not exist: {value}")
    if path.is_dir():
        raise ValueError(f"path is a directory: {value}")
    return value


def _path_validator(
    value: str,
    *,
    exists: bool,
    dir_okay: bool,
    file_okay: bool,
) -> str:
    """Validate a path argument against Click.Path metadata."""
    validate_path_text(value)
    path = Path(value).expanduser()
    if exists and not path.exists():
        raise ValueError(f"path does not exist: {value}")
    if not dir_okay and path.is_dir():
        raise ValueError(f"path is a directory: {value}")
    if not file_okay and path.is_file():
        raise ValueError(f"path is a file: {value}")
    return value


def _base_annotation(spec: dict[str, Any]) -> Any:
    """Return the base Pydantic annotation for a catalog parameter type."""
    kind = spec["kind"]
    if kind == "choice":
        choices = tuple(str(item) for item in spec.get("choices", []))
        return Literal[choices] if choices else str
    if kind == "int":
        return int
    if kind == "float":
        return float
    if kind == "bool":
        return bool
    if kind == "path":
        validator = AfterValidator(
            partial(
                _path_validator,
                exists=bool(spec.get("exists")),
                dir_okay=bool(spec.get("dir_okay", True)),
                file_okay=bool(spec.get("file_okay", True)),
            )
        )
        return Annotated[str, validator]
    return str


def _param_field(param: dict[str, Any]) -> tuple[Any, Any]:
    """Build one Pydantic field definition from catalog metadata."""
    spec = param["type"]
    kind = spec["kind"]
    description = str(param.get("help") or "")[:_HELP_TEXT_LIMIT] or None
    base = _base_annotation(spec)
    constraints: dict[str, Any] = {}
    if kind in {"int", "float"}:
        if spec.get("min") is not None:
            constraints["ge"] = spec["min"]
        if spec.get("max") is not None:
            constraints["le"] = spec["max"]
    required = bool(param["required"])
    is_variadic_argument = param["kind"] == "argument" and param.get("nargs") == -1
    multiple = bool(param.get("multiple")) or is_variadic_argument
    if multiple:
        # Dynamic annotation built from catalog metadata; Pydantic resolves it at model creation.
        annotation: Any = list[base]  # type: ignore[valid-type]
        if required:
            return annotation, Field(default=..., description=description, min_length=1)
        return annotation, Field(default=None, description=description)
    if required:
        if kind in {"str", "path"}:
            constraints["min_length"] = 1
        return base, Field(default=..., description=description, **constraints)
    default = param.get("default")
    if kind == "bool":
        return base, Field(default=bool(default), description=description)
    if default is None:
        optional: Any = base | None
        return optional, Field(default=None, description=description, **constraints)
    return base, Field(default=default, description=description, **constraints)


def build_model_from_entry(entry: dict[str, Any]) -> type[McpInput]:
    """Create a strict Pydantic input model from a catalog entry.

    Args:
        entry: Catalogue entry produced by :mod:`nadzoring.web.catalog`.

    Returns:
        New strict :class:`McpInput` subclass with one field per visible parameter.
    """
    fields: dict[str, Any] = {}
    for param in entry["params"]:
        name = str(param["name"])
        if param.get("hidden") or name in _HIDDEN_PARAMS:
            continue
        annotation, field_info = _param_field(param)
        fields[name] = (annotation, field_info)
    prefix = str(entry["id"]).replace(" ", "_").replace("-", "_")
    return cast(type[McpInput], create_model(f"{prefix}_arguments", __base__=McpInput, **fields))


@lru_cache(maxsize=_MODEL_CACHE_SIZE)
def catalog_input_model(command_id: str) -> type[McpInput]:
    """Return the cached strict input model for a catalogued CLI command.

    Args:
        command_id: Catalogue command identifier such as ``"crypto encrypt"``.

    Returns:
        Cached strict Pydantic input model for the command.

    Raises:
        ValueError: When the command id is not present in the catalogue.
    """
    entry = catalog_index().get(command_id)
    if entry is None:
        raise ValueError(f"Unknown command: {command_id}")
    return build_model_from_entry(entry)
