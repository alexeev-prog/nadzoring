"""Tests for MCP validation, envelopes, truncation and dynamic input models."""

from __future__ import annotations

import dataclasses
import json
from datetime import UTC, date, datetime
from enum import Enum
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

from nadzoring.mcp import validation as v


class _Color(Enum):
    """Sample enum for JSON-safe conversion."""

    RED = "red"


@dataclasses.dataclass
class _Sample:
    """Sample dataclass for JSON-safe conversion."""

    name: str
    count: int


class _Payload(BaseModel):
    """Sample Pydantic model for JSON-safe conversion."""

    value: int


def _envelope(**overrides: Any) -> dict[str, Any]:
    """Build a valid envelope with optional overrides."""
    base: dict[str, Any] = {
        "ok": True,
        "data": {"value": 1},
        "error": None,
        "meta": {"tool": "demo", "duration_ms": 1.5, "truncated": False},
    }
    base.update(overrides)
    return base


def test_sanitize_text_and_make_error():
    """ANSI/control characters are removed and error codes are validated."""
    assert v.sanitize_text("\x1b[31mred\x1b[0m\r\nline\x07") == "red\nline"
    assert v.sanitize_text("plain\rtext") == "plain\ntext"
    assert v.sanitize_text("   ") == ""
    assert v.make_error("timeout", "\x1b[31mtoo slow\x1b[0m") == {"code": "timeout", "message": "too slow"}
    long_message = "x" * 2500
    assert len(v.make_error("domain_error", long_message)["message"]) == v._MAX_ERROR_MESSAGE_LENGTH
    assert v.make_error("timeout", "   ")["message"] == "timeout"
    with pytest.raises(v.EnvelopeValidationError, match="Unknown MCP error code"):
        v.make_error("nope", "x")


def test_json_safe_conversions_and_errors():
    """Domain values convert to strict JSON-compatible structures."""
    assert v._json_safe(None) is None
    assert v._json_safe(True) is True
    assert v._json_safe(5) == 5
    assert v._json_safe("  text \x1b[0m") == "text"
    assert v._json_safe(1.25) == 1.25
    assert v._json_safe(_Color.RED) == "red"
    assert v._json_safe(Path("/tmp/x")) == "/tmp/x"
    assert v._json_safe(datetime(2026, 1, 2, tzinfo=UTC)) == "2026-01-02T00:00:00+00:00"
    assert v._json_safe(date(2026, 1, 2)) == "2026-01-02"
    assert v._json_safe(b"abc") == "abc"
    assert v._json_safe(_Sample("x", 2)) == {"name": "x", "count": 2}
    assert v._json_safe(_Payload(value=3)) == {"value": 3}
    assert v._json_safe((1, "x")) == [1, "x"]
    assert v._json_safe({2, 1}) == [1, 2]
    assert v._json_safe(frozenset({"b", "a"})) == ["a", "b"]
    assert v._json_safe({1: "one", False: "no", 1.5: "f", "k": "v"}) == {
        "1": "one",
        "False": "no",
        "1.5": "f",
        "k": "v",
    }
    for bad in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(v.EnvelopeValidationError, match="non-finite"):
            v._json_safe(bad)
    with pytest.raises(v.EnvelopeValidationError, match="Unsupported result type"):
        v._json_safe(object())
    with pytest.raises(v.EnvelopeValidationError, match="keys must be JSON scalars"):
        v._json_safe({(1, 2): "x"})


def test_build_envelope_success_error_truncation_and_limits():
    """Envelope builder bounds payloads, flags truncation and validates output."""
    envelope = v.build_envelope("demo", {"b": 2, "a": [1, 2]}, duration_ms=-5)
    assert envelope["ok"] is True
    assert envelope["error"] is None
    assert envelope["meta"] == {"tool": "demo", "duration_ms": 0, "truncated": False}
    failed = v.build_envelope("demo", None, duration_ms=2.345, error=v.make_error("domain_error", "bad"))
    assert failed["ok"] is False
    assert failed["error"] == {"code": "domain_error", "message": "bad"}
    assert failed["meta"]["duration_ms"] == 2.35
    flagged = v.build_envelope("demo", [], duration_ms=1, truncated=True)
    assert flagged["meta"]["truncated"] is True
    assert "(output truncated)" in v.summarize_envelope(flagged)

    oversized = v.build_envelope("demo", {"blob": "z" * 2000}, duration_ms=1, max_bytes=400)
    assert oversized["ok"] is True
    assert oversized["meta"]["truncated"] is True
    assert oversized["data"]["truncated"] is True
    assert "preview" in oversized["data"]
    assert len(v._serialized(oversized).encode("utf-8")) <= 400

    with pytest.raises(v.EnvelopeValidationError, match="max_bytes is too small"):
        v.build_envelope("demo", {}, duration_ms=1, max_bytes=10)
    with pytest.raises(v.EnvelopeValidationError, match="max_bytes is too small"):
        v._truncated_payload(_envelope(), "data", max_bytes=1)
    with pytest.raises(v.EnvelopeValidationError, match="non-finite"):
        v.build_envelope("demo", float("nan"), duration_ms=1)

    default_limited = v.build_envelope("demo", {"blob": "z" * v.MAX_PAYLOAD_BYTES}, duration_ms=1)
    assert default_limited["meta"]["truncated"] is True
    assert default_limited["data"]["truncated"] is True
    assert len(v._serialized(default_limited).encode("utf-8")) <= v.MAX_PAYLOAD_BYTES
    assert v.summarize_envelope(default_limited).endswith("(output truncated)")


def test_validate_envelope_rejects_every_invalid_shape():
    """Envelope validation enforces exact keys, consistency, types and JSON safety."""
    valid = _envelope()
    assert v.validate_envelope(valid) == valid
    assert v.validate_envelope(valid) is not valid

    invalid_payloads: list[Any] = [
        [],
        {"ok": True},
        _envelope(extra=1),
        _envelope(ok=1),
        _envelope(ok=True, error=v.make_error("timeout", "x")),
        _envelope(ok=False, error=None),
        _envelope(ok=False, error={"code": "timeout"}),
        _envelope(ok=False, error={"code": "unknown", "message": "x"}),
        _envelope(ok=False, error={"code": "timeout", "message": ""}),
        _envelope(meta=None),
        _envelope(meta={"tool": "demo"}),
        _envelope(meta={"tool": "", "duration_ms": 1, "truncated": False}),
        _envelope(meta={"tool": "demo", "duration_ms": True, "truncated": False}),
        _envelope(meta={"tool": "demo", "duration_ms": float("nan"), "truncated": False}),
        _envelope(meta={"tool": "demo", "duration_ms": -1, "truncated": False}),
        _envelope(meta={"tool": "demo", "duration_ms": 1, "truncated": 0}),
        _envelope(data={"nested": object()}),
        _envelope(data=float("nan")),
        _envelope(data={1: "non-string-key"}),
        _envelope(data={1, 2}),
    ]
    for payload in invalid_payloads:
        with pytest.raises(v.EnvelopeValidationError):
            v.validate_envelope(payload)
    with pytest.raises(v.EnvelopeValidationError, match="exceeds"):
        v.validate_envelope(_envelope(), max_bytes=10)


def test_assert_json_safe_supports_lists_and_rejects_non_json():
    """JSON-safety assertions accept valid containers and reject others."""
    v._assert_json_safe(1.5)
    v._assert_json_safe([1, {"ok": True}, ("x", None)])
    with pytest.raises(v.EnvelopeValidationError, match="not JSON serialisable"):
        v._serialized({"bad": object()})
    with pytest.raises(v.EnvelopeValidationError, match="non-JSON"):
        v._assert_json_safe({"x": object()})
    with pytest.raises(v.EnvelopeValidationError, match="non-finite"):
        v._assert_json_safe([float("inf")])
    with pytest.raises(v.EnvelopeValidationError, match="keys must be strings"):
        v._assert_json_safe({1: "x"})


def test_summarize_envelope_formats_success_failure_and_truncation():
    """Summary text is short, ANSI-free and reports failures/truncation."""
    success = v.build_envelope("demo", {"value": 1}, duration_ms=12.34)
    assert v.summarize_envelope(success) == "demo succeeded in 12.3 ms"
    assert v.serialize_envelope(success) == v._serialized(success)
    assert json.loads(v.serialize_envelope(success)) == success
    failure = v.build_envelope("demo", None, duration_ms=1, error=v.make_error("timeout", "slow"))
    assert v.summarize_envelope(failure) == "demo failed (timeout): slow"
    assert json.loads(v.serialize_envelope(failure)) == failure
    truncated = v.build_envelope(
        "demo",
        None,
        duration_ms=1,
        error=v.make_error("domain_error", "y" * 1000),
        truncated=True,
    )
    summary = v.summarize_envelope(truncated)
    assert summary.endswith("(output truncated)")
    assert len(summary) == v._MAX_SUMMARY_LENGTH


def test_path_validators(tmp_path: Path):
    """Path helpers enforce null bytes, length, existence and file/dir kinds."""
    file_path = tmp_path / "file.txt"
    file_path.write_text("x", encoding="utf-8")
    dir_path = tmp_path / "dir"
    dir_path.mkdir()
    assert v.validate_path_text(str(file_path)) == str(file_path)
    with pytest.raises(ValueError, match="invalid characters"):
        v.validate_path_text("bad\x00path")
    with pytest.raises(ValueError, match="too long"):
        v.validate_path_text("x" * (v._MAX_PATH_LENGTH + 1))
    assert v.validate_existing_file(str(file_path)) == str(file_path)
    with pytest.raises(ValueError, match="does not exist"):
        v.validate_existing_file(str(tmp_path / "missing"))
    with pytest.raises(ValueError, match="is a directory"):
        v.validate_existing_file(str(dir_path))

    assert v._path_validator(str(file_path), exists=True, dir_okay=True, file_okay=True) == str(file_path)
    with pytest.raises(ValueError, match="does not exist"):
        v._path_validator(str(tmp_path / "missing"), exists=True, dir_okay=True, file_okay=True)
    with pytest.raises(ValueError, match="is a directory"):
        v._path_validator(str(dir_path), exists=False, dir_okay=False, file_okay=True)
    with pytest.raises(ValueError, match="is a file"):
        v._path_validator(str(file_path), exists=False, dir_okay=True, file_okay=False)


def _param(
    name: str,
    *,
    kind: str = "option",
    type_spec: dict[str, Any] | None = None,
    required: bool = False,
    multiple: bool = False,
    hidden: bool = False,
    default: Any = None,
    help_text: str = "help",
) -> dict[str, Any]:
    """Build one synthetic catalog parameter."""
    return {
        "name": name,
        "kind": kind,
        "required": required,
        "multiple": multiple,
        "hidden": hidden,
        "default": default,
        "nargs": -1 if multiple and kind == "argument" else 1,
        "help": help_text,
        "type": type_spec or {"kind": "str"},
    }


def test_dynamic_model_builder_covers_all_parameter_kinds(tmp_path: Path):
    """Catalog metadata maps to strict Pydantic fields and validators."""
    file_path = tmp_path / "wordlist.txt"
    file_path.write_text("www\n", encoding="utf-8")
    dir_path = tmp_path / "dir"
    dir_path.mkdir()
    entry = {
        "id": "demo cmd",
        "params": [
            _param("output", default="json"),
            _param("hidden_param", hidden=True),
            _param("choice", type_spec={"kind": "choice", "choices": ["a", "b"]}, default="a"),
            _param("free_choice", type_spec={"kind": "choice", "choices": []}),
            _param("count", type_spec={"kind": "int", "min": 1, "max": 5}, default=3),
            _param("ratio", type_spec={"kind": "float", "min": 0.5, "max": 2.0}, default=1.0),
            _param("flag", type_spec={"kind": "bool"}),
            _param(
                "wordlist",
                type_spec={"kind": "path", "exists": True, "dir_okay": False, "file_okay": True},
            ),
            _param(
                "no_files",
                type_spec={"kind": "path", "exists": False, "dir_okay": True, "file_okay": False},
                default=None,
            ),
            _param(
                "strict_path",
                type_spec={"kind": "path", "exists": False, "dir_okay": False, "file_okay": True},
                default=None,
            ),
            _param("required_text", required=True),
            _param("optional_text", default=None),
            _param("default_text", default="x"),
            _param("multi_opt", multiple=True, type_spec={"kind": "int", "min": 1, "max": 5}),
            _param("multi_req", kind="argument", multiple=True, required=True),
            _param("single_arg", kind="argument", default=None),
            _param("long_help", help_text="h" * 500, default="z"),
        ],
    }
    model = v.build_model_from_entry(entry)
    assert "output" not in model.model_fields
    assert "hidden_param" not in model.model_fields
    assert "wordlist" in model.model_fields
    assert model.model_json_schema()["additionalProperties"] is False
    validated = model.model_validate(
        {
            "required_text": "ok",
            "multi_req": ["x"],
            "free_choice": "anything",
            "ratio": 1,
        }
    )
    assert validated.count == 3
    assert validated.flag is False
    assert validated.multi_opt is None
    assert validated.single_arg is None
    assert validated.default_text == "x"
    assert validated.long_help == "z"
    with pytest.raises(ValidationError):
        model.model_validate({})
    with pytest.raises(ValidationError):
        model.model_validate({"required_text": "ok", "multi_req": []})
    with pytest.raises(ValidationError):
        model.model_validate({"required_text": "ok", "multi_req": ["x"], "choice": "c"})
    with pytest.raises(ValidationError):
        model.model_validate({"required_text": "ok", "multi_req": ["x"], "extra": 1})
    with pytest.raises(ValidationError):
        model.model_validate({"required_text": "ok", "multi_req": ["x"], "wordlist": str(dir_path)})
    with pytest.raises(ValidationError):
        model.model_validate({"required_text": "ok", "multi_req": ["x"], "wordlist": str(tmp_path / "nope")})
    with pytest.raises(ValidationError):
        model.model_validate({"required_text": "ok", "multi_req": ["x"], "no_files": str(file_path)})
    with pytest.raises(ValidationError):
        model.model_validate({"required_text": "ok", "multi_req": ["x"], "strict_path": str(dir_path)})
    accepted = model.model_validate(
        {
            "required_text": "ok",
            "multi_req": ["x"],
            "wordlist": str(file_path),
            "no_files": str(dir_path),
            "strict_path": str(file_path),
            "multi_opt": [1, 5],
        }
    )
    assert accepted.multi_opt == [1, 5]


def test_catalog_input_model_cache_and_unknown_command():
    """Catalog models build from live entries and unknown ids fail."""
    first = v.catalog_input_model("crypto encrypt")
    second = v.catalog_input_model("crypto encrypt")
    assert first is second
    with pytest.raises(ValidationError):
        first.model_validate({})
    with pytest.raises(ValueError, match="Unknown command"):
        v.catalog_input_model("no such command")
