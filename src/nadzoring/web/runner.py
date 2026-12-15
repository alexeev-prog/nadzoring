"""Safe subprocess execution and validation of catalogued CLI commands."""

from __future__ import annotations

import asyncio
import json
import math
import os
import re
import signal
import sys
from dataclasses import dataclass, field
from time import perf_counter
from typing import Any

from nadzoring.web.catalog import build_catalog, catalog_index

_MAX_OUTPUT: int = 2_000_000
_MIN_TIMEOUT: float = 1.0
_MAX_TIMEOUT: float = 600.0
_DEFAULT_TIMEOUT: float = 120.0
_CYCLE_SAFE_COMMANDS: frozenset[str] = frozenset({
    "block status",
    "core version",
    "core changelog",
})
_IGNORED_PARAMS: frozenset[str] = frozenset({
    "watch",
    "output",
    "save",
    "no_color",
    "proxy",
    "quiet",
    "verbose",
})
_INT_TEXT = re.compile(r"^[+-]?\d+$")


@dataclass
class CommandResult:
    """Result of one CLI invocation.

    Attributes:
        command: Catalog command id.
        ok: Whether the command completed without a failure exit code.
        exit_code: Process exit code, or ``None`` when it was killed.
        duration_ms: Wall-clock duration in milliseconds.
        stdout: Captured standard output (bounded).
        stderr: Captured standard error (bounded).
        data: Parsed JSON output when available.
        error: Human-readable failure summary.
        timed_out: Whether the process was killed by the timeout.
        values: Normalised form values used for the run.
    """

    command: str
    ok: bool
    exit_code: int | None
    duration_ms: float
    stdout: str = ""
    stderr: str = ""
    data: Any = None
    error: str | None = None
    timed_out: bool = False
    values: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable result.

        Returns:
            Dictionary with every public field.
        """
        return {
            "command": self.command,
            "ok": self.ok,
            "exit_code": self.exit_code,
            "duration_ms": self.duration_ms,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "data": self.data,
            "error": self.error,
            "timed_out": self.timed_out,
            "values": self.values,
        }


def _is_flag_value(value: Any) -> bool:
    """Interpret common truthy form values as an enabled flag."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int | float):
        return value != 0
    return str(value).lower() in {"1", "true", "yes", "on"}


def _items(value: Any) -> list[str]:
    """Normalise an option value into a list of argument strings."""
    if value is None:
        return []
    if isinstance(value, list | tuple):
        return [_text_item(item) for item in value if item is not None and _text_item(item)]
    text = _text_item(value)
    return [text] if text else []


def _text_item(value: Any) -> str:
    """Convert one scalar form value into CLI text."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _append_option(argv: list[str], option: str | None, value: Any) -> None:
    """Append an option and its value when both are present."""
    items = _items(value)
    if not items or option is None:
        return
    for item in items:
        argv.extend([option, item])


def _append_argument(argv: list[str], param: dict[str, Any], value: Any) -> None:
    """Append a positional argument."""
    if param["multiple"]:
        argv.extend(_items(value))
    elif value is not None and str(value):
        argv.append(str(value))


def _append_flag(argv: list[str], param: dict[str, Any], value: Any) -> None:
    """Append a boolean flag."""
    if _is_flag_value(value):
        argv.append(str(param["long_opt"]))


def _append_cycles(argv: list[str], param: dict[str, Any], value: Any, *, safe: bool) -> None:
    """Append a cycle count, forcing at least one cycle for web runs."""
    if not safe:
        _append_option(argv, str(param["long_opt"]), value)
        return
    try:
        cycles = int(value) if value is not None and value else 1
    except (TypeError, ValueError):
        cycles = 1
    _append_option(argv, str(param["long_opt"]), max(1, cycles))


def _validate_choice(param: dict[str, Any], raw: Any) -> str:
    """Validate a Click choice value."""
    choices = [str(choice) for choice in param["type"].get("choices", [])]
    text = str(raw)
    if param["type"].get("case_sensitive", True):
        if text in choices:
            return text
        raise ValueError(f"{param['name']} must be one of: {', '.join(choices)}")
    lowered = text.lower()
    match = next((choice for choice in choices if choice.lower() == lowered), None)
    if match is None:
        raise ValueError(f"{param['name']} must be one of: {', '.join(choices)}")
    return match


def _check_bounds(param: dict[str, Any], value: int | float) -> None:
    """Validate a numeric value against optional Click range bounds."""
    minimum = param["type"].get("min")
    maximum = param["type"].get("max")
    if minimum is not None and value < minimum:
        raise ValueError(f"{param['name']} must be at least {minimum}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{param['name']} must be at most {maximum}")


def _parse_int(param: dict[str, Any], raw: Any) -> int:
    """Validate and coerce one integer value."""
    name = param["name"]
    if isinstance(raw, bool | dict | list):
        raise TypeError(f"{name} must be an integer")
    if isinstance(raw, int):
        value = raw
    elif isinstance(raw, float) and raw.is_integer():
        value = int(raw)
    elif isinstance(raw, str) and _INT_TEXT.fullmatch(raw.strip()):
        value = int(raw.strip())
    else:
        raise ValueError(f"{name} must be an integer")
    _check_bounds(param, value)
    return value


def _parse_float(param: dict[str, Any], raw: Any) -> float:
    """Validate and coerce one float value."""
    name = param["name"]
    if isinstance(raw, bool | dict | list):
        raise TypeError(f"{name} must be a number")
    if isinstance(raw, int | float):
        value = float(raw)
    elif isinstance(raw, str):
        try:
            value = float(raw.strip())
        except ValueError as exc:
            raise ValueError(f"{name} must be a number") from exc
    else:
        raise TypeError(f"{name} must be a number")
    if not math.isfinite(value):
        raise ValueError(f"{name} must be a finite number")
    _check_bounds(param, value)
    return value


def _validate_scalar(param: dict[str, Any], raw: Any) -> Any:
    """Validate and coerce one scalar value for a Click parameter."""
    kind = param["type"]["kind"]
    if kind == "choice":
        return _validate_choice(param, raw)
    if kind == "int":
        return _parse_int(param, raw)
    if kind == "float":
        return _parse_float(param, raw)
    if kind == "bool":
        if isinstance(raw, bool):
            return raw
        text = str(raw).strip().lower()
        if text in {"1", "true", "yes", "on"}:
            return True
        if text in {"0", "false", "no", "off"}:
            return False
        raise ValueError(f"{param['name']} must be a boolean")
    if isinstance(raw, dict | list | tuple):
        raise TypeError(f"{param['name']} must be a string")
    return str(raw).strip()


def _validate_items(param: dict[str, Any], raw: Any) -> list[Any]:
    """Validate a repeated parameter or variadic argument."""
    if isinstance(raw, list | tuple):
        candidates = list(raw)
    elif isinstance(raw, str) and param["kind"] == "argument" and "\n" in raw:
        candidates = raw.splitlines()
    else:
        candidates = [raw]
    parsed: list[Any] = []
    for item in candidates:
        if item is None or (isinstance(item, str) and not item.strip()):
            continue
        value = _validate_scalar(param, item)
        if not (isinstance(value, str) and not value):
            parsed.append(value)
    return parsed


def _normalise_param(param: dict[str, Any], raw: Any) -> tuple[bool, Any]:
    """Validate one parameter and report whether it has a value."""
    name = str(param["name"])
    if param["is_flag"]:
        return True, _is_flag_value(raw)
    if raw is None or (isinstance(raw, str) and not raw.strip()) or (isinstance(raw, list | tuple) and not raw):
        if param["required"]:
            raise ValueError(f"Missing required parameter: {name}")
        return False, None
    if param["multiple"]:
        parsed_items = _validate_items(param, raw)
        if param["required"] and not parsed_items:
            raise ValueError(f"Missing required parameter: {name}")
        return bool(parsed_items), parsed_items or None
    value = _validate_scalar(param, raw)
    if isinstance(value, str) and not value:
        if param["required"]:
            raise ValueError(f"Missing required parameter: {name}")
        return False, None
    return True, value


def validate_values(entry: dict[str, Any], values: dict[str, Any] | None) -> dict[str, Any]:
    """Validate form values against catalog metadata and coerce their types.

    Args:
        entry: Catalog entry for a leaf command.
        values: Raw values keyed by Click parameter name.

    Returns:
        Normalised values containing only visible, validated parameters.

    Raises:
        TypeError: When ``values`` is not a mapping.
        ValueError: When an unknown parameter, missing required value, or
            invalid typed value is supplied.
    """
    if values is None:
        raw_values: dict[str, Any] = {}
    elif isinstance(values, dict):
        raw_values = values
    else:
        raise TypeError("'values' must be an object")
    known = {str(param["name"]): param for param in entry["params"]}
    for key in raw_values:
        if key not in known:
            raise ValueError(f"Unknown parameter for {entry['id']}: {key}")
    normalised: dict[str, Any] = {}
    for param in entry["params"]:
        name = str(param["name"])
        if param.get("hidden") or name in _IGNORED_PARAMS:
            continue
        present, value = _normalise_param(param, raw_values.get(name))
        if present:
            normalised[name] = value
    return normalised


def build_argv(
    entry: dict[str, Any],
    values: dict[str, Any] | None = None,
    *,
    python_executable: str | None = None,
    output: str | None = None,
    save_path: str | None = None,
) -> list[str]:
    """Build a subprocess argument list from catalog metadata and form values.

    Args:
        entry: Catalog entry for a leaf command.
        values: Form values keyed by Click parameter name.
        python_executable: Interpreter override, mainly for tests.
        output: Explicit ``--output`` format; JSON is forced when omitted.
        save_path: Optional destination for the CLI ``--save`` option.

    Returns:
        Argument list safe for ``create_subprocess_exec`` (no shell).

    Raises:
        ValueError: When ``save_path`` is requested for a command without a
            save option.
    """
    form = values or {}
    argv = [python_executable or sys.executable, "-m", "nadzoring", *entry["path"]]

    for param in entry["params"]:
        name = str(param["name"])
        if name in _IGNORED_PARAMS or param.get("hidden"):
            continue
        value = form.get(name)
        if param["kind"] == "argument":
            _append_argument(argv, param, value)
        elif param["is_flag"]:
            _append_flag(argv, param, value)
        elif name == "cycles":
            _append_cycles(argv, param, value, safe=bool(entry["long_running"]))
        else:
            _append_option(argv, str(param["long_opt"]), value)

    if entry["supports_output"]:
        argv.extend(["--output", output or "json"])
    if save_path is not None:
        if not entry.get("supports_save"):
            raise ValueError(f"Command {entry['id']} cannot save output")
        argv.extend(["--save", str(save_path)])
    if any(param["name"] == "no_color" for param in entry["params"]):
        argv.append("--no-color")
    return argv


def _trim(text: str, limit: int = _MAX_OUTPUT) -> str:
    """Bound captured output size."""
    if len(text) <= limit:
        return text
    return text[:limit] + "\n... output truncated ..."


def _parse_json(text: str) -> Any:
    """Parse JSON output, tolerating log lines around the document."""
    stripped = text.strip()
    if not stripped:
        return None
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        pass
    decoder = json.JSONDecoder()
    for index, character in enumerate(text):
        if character not in "[{":
            continue
        if index > 0 and text[index - 1] != "\n":
            continue
        try:
            value, _end = decoder.raw_decode(text[index:])
        except json.JSONDecodeError:
            continue
        return value
    return None


def _is_failure(command_id: str, exit_code: int) -> bool:
    """Decide whether an exit code means failure for a specific command."""
    if command_id == "block status":
        return exit_code >= 4
    if command_id in _CYCLE_SAFE_COMMANDS:
        return exit_code >= 2 and exit_code != 3
    return exit_code != 0


def _timeout_value(value: Any) -> float:
    """Clamp a requested timeout into the supported range."""
    try:
        requested = float(value) if value is not None else _DEFAULT_TIMEOUT
    except (TypeError, ValueError):
        requested = _DEFAULT_TIMEOUT
    return min(_MAX_TIMEOUT, max(_MIN_TIMEOUT, requested))


def _kill_process(process: Any) -> None:
    """Kill a timed-out process and its POSIX process group when possible."""
    pid = getattr(process, "pid", None)
    if os.name == "posix" and isinstance(pid, int):
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            process.kill()
        else:
            return
    else:
        process.kill()


async def run_command(
    command_id: str,
    values: dict[str, Any] | None = None,
    *,
    timeout: float | None = None,
    entries: list[dict[str, Any]] | None = None,
    output: str | None = None,
    save_path: str | None = None,
) -> CommandResult:
    """Execute one catalogued command in an isolated subprocess.

    Args:
        command_id: Catalog id such as ``dns resolve``.
        values: Form values keyed by Click parameter name.
        timeout: Requested timeout in seconds (clamped to 1-600).
        entries: Optional pre-built catalog, mainly for tests.
        output: Explicit output format; JSON is forced when omitted.
        save_path: Optional CLI save destination used for report generation.

    Returns:
        Structured result.  Unknown commands and transport failures never
        raise; invalid form values raise ``ValueError``.

    Raises:
        ValueError: When form values fail catalog validation.
    """
    index = catalog_index(entries if entries is not None else build_catalog())
    entry = index.get(command_id)
    if entry is None:
        return CommandResult(
            command=command_id,
            ok=False,
            exit_code=None,
            duration_ms=0.0,
            error=f"Unknown command: {command_id}",
            values=values or {},
        )

    normalised = validate_values(entry, values)
    argv = build_argv(entry, normalised, output=output, save_path=save_path)
    env = {**os.environ, "PYTHONUNBUFFERED": "1", "NO_COLOR": "1"}
    start = perf_counter()
    try:
        process = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
            start_new_session=os.name == "posix",
        )
    except OSError as exc:
        return CommandResult(
            command=command_id,
            ok=False,
            exit_code=None,
            duration_ms=round((perf_counter() - start) * 1000, 2),
            error=f"Cannot start command: {exc}",
            values=normalised,
        )

    timed_out = False
    try:
        stdout_bytes, stderr_bytes = await asyncio.wait_for(
            process.communicate(),
            timeout=_timeout_value(timeout),
        )
    except TimeoutError:
        timed_out = True
        _kill_process(process)
        stdout_bytes, stderr_bytes = await process.communicate()

    duration = round((perf_counter() - start) * 1000, 2)
    stdout = _trim(stdout_bytes.decode("utf-8", errors="replace"))
    stderr = _trim(stderr_bytes.decode("utf-8", errors="replace"))
    exit_code = process.returncode
    ok = exit_code is not None and not _is_failure(command_id, exit_code)
    error: str | None = None
    if timed_out:
        error = f"Command exceeded the {_timeout_value(timeout):.0f} s timeout"
        ok = False
    elif exit_code is not None and _is_failure(command_id, exit_code):
        error = stderr.strip().splitlines()[-1] if stderr.strip() else f"Exited with code {exit_code}"
        ok = False

    return CommandResult(
        command=command_id,
        ok=ok,
        exit_code=exit_code,
        duration_ms=duration,
        stdout=stdout,
        stderr=stderr,
        data=_parse_json(stdout),
        error=error,
        timed_out=timed_out,
        values=normalised,
    )
