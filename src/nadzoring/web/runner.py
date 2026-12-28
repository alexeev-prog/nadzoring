"""Safe subprocess execution and validation of catalogued CLI commands."""

from __future__ import annotations

import asyncio
import json
import math
import os
import re
import signal
import sys
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
from functools import partial
from time import perf_counter
from typing import Any

from nadzoring._native import RUNTIMES, dispatch, native_available
from nadzoring.web.catalog import catalog_index

_MAX_OUTPUT: int = 2_000_000
_MIN_TIMEOUT: float = 1.0
_MAX_TIMEOUT: float = 600.0
_DEFAULT_TIMEOUT: float = 120.0
_CYCLE_SAFE_COMMANDS: frozenset[str] = frozenset((
    "block status",
    "core version",
    "core changelog",
))
_IGNORED_PARAMS: frozenset[str] = frozenset((
    "watch",
    "output",
    "save",
    "no_color",
    "proxy",
    "quiet",
    "verbose",
))
_INT_TEXT = re.compile(r"^[+-]?\d+$")
_ANSI_ESCAPE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ANSI_SUB: Callable[[str], str] = partial(_ANSI_ESCAPE.sub, "")
_JSON_START = re.compile(r"^[{\[]", re.MULTILINE)
_PROGRESS_MARKERS = ("%|", "it/s", "url/s", "target/s", "domain/s", "query/s", "port/s", "host/s", "ip/s")
_ERROR_SUMMARY_LIMIT: int = 400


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
    runtime: str = "auto"

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable result.

        Returns:
            Dictionary with every public field.
        """
        payload = {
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
        if self.runtime != "auto":
            payload["runtime"] = self.runtime
        return payload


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
        items: list[str] = []
        for item in value:
            if item is None:
                continue
            text = _text_item(item)
            if text:
                items.append(text)
        return items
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
    """Append a boolean flag, using its negative option when disabled."""
    enabled = _is_flag_value(value)
    long_opt = str(param["long_opt"])
    if enabled:
        argv.append(long_opt)
    elif param.get("default"):
        negative = param.get("secondary_long_opt")
        if negative:
            argv.append(str(negative))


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
    name = str(param["name"])
    choices = [str(choice) for choice in param["type"].get("choices", [])]
    options = ", ".join(choices)
    text = str(raw)
    if param["type"].get("case_sensitive", True):
        if text in choices:
            return text
        raise ValueError(f"{name} must be one of: {options}")
    lowered = text.lower()
    match = next((choice for choice in choices if choice.lower() == lowered), None)
    if match is None:
        raise ValueError(f"{name} must be one of: {options}")
    return match


def _parse_int(param: dict[str, Any], raw: Any) -> int:
    """Validate and coerce one integer value."""
    name = str(param["name"])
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
    minimum = param["type"].get("min")
    maximum = param["type"].get("max")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be at least {minimum}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be at most {maximum}")
    return value


def _parse_float(param: dict[str, Any], raw: Any) -> float:
    """Validate and coerce one float value."""
    name = str(param["name"])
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
    minimum = param["type"].get("min")
    maximum = param["type"].get("max")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be at least {minimum}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be at most {maximum}")
    return value


def _validate_scalar(param: dict[str, Any], raw: Any) -> Any:
    """Validate and coerce one scalar value for a Click parameter."""
    name = str(param["name"])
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
        raise ValueError(f"{name} must be a boolean")
    if isinstance(raw, dict | list | tuple):
        raise TypeError(f"{name} must be a string")
    return str(raw).strip()


def _validate_items(param: dict[str, Any], raw: Any) -> list[Any]:
    """Validate a repeated parameter or variadic argument."""
    candidates = list(raw) if isinstance(raw, list | tuple) else [raw]
    if param["kind"] == "argument" and param.get("nargs") == -1:
        expanded: list[Any] = []
        for item in candidates:
            if item is None:
                continue
            if isinstance(item, str):
                expanded.extend(part for part in item.split() if part)
            else:
                expanded.append(item)
        candidates = expanded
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
    is_blank_string = isinstance(raw, str) and not raw.strip()
    is_empty_collection = isinstance(raw, list | tuple) and not raw
    if raw is None or is_blank_string or is_empty_collection:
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
    for name, param in known.items():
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
    params = {str(param["name"]): param for param in entry["params"]}

    for name, param in params.items():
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
    common_flags = (("quiet", "--quiet"), ("no_color", "--no-color"))
    argv.extend(flag for flag_name, flag in common_flags if flag_name in params)
    return argv


def _trim(text: str, limit: int = _MAX_OUTPUT) -> str:
    """Bound captured output size."""
    if len(text) <= limit:
        return text
    truncated = text[:limit]
    return f"{truncated}\n... output truncated ..."


def _strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences using the native helper when available."""
    return dispatch("strip_ansi", _ANSI_SUB, text)


def _error_summary(stderr: str, exit_code: int | None) -> str:
    """Return a concise, progress-free failure summary from stderr."""
    cleaned = _strip_ansi(stderr).replace("\r\n", "\n").replace("\r", "\n")
    lines = [line.strip() for line in cleaned.splitlines() if line.strip()]
    meaningful = [line for line in lines if not any(marker in line for marker in _PROGRESS_MARKERS)]
    if not meaningful:
        return "Command failed" if exit_code is None else f"Exited with code {exit_code}"
    summary = meaningful[-1]
    if len(summary) > _ERROR_SUMMARY_LIMIT:
        trimmed = summary[:_ERROR_SUMMARY_LIMIT].rstrip()
        summary = f"{trimmed}…"
    return summary


def _parse_json(text: str) -> Any:
    """Parse JSON output, tolerating log lines around the document."""
    stripped = text.strip()
    if not stripped:
        return None
    with suppress(json.JSONDecodeError):
        return json.loads(stripped)
    decoder = json.JSONDecoder()
    for match in _JSON_START.finditer(text):
        index = match.start()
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
        requested = _DEFAULT_TIMEOUT if value is None else float(value)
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


async def _wait_process(
    process: Any,
    timeout: float | None,
) -> tuple[str, str, int | None, bool]:
    """Wait for a process, killing it on timeout and returning trimmed output."""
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
    stdout = _trim(stdout_bytes.decode("utf-8", errors="replace"))
    stderr = _trim(stderr_bytes.decode("utf-8", errors="replace"))
    return stdout, stderr, process.returncode, timed_out


async def run_command(
    command_id: str,
    values: dict[str, Any] | None = None,
    *,
    timeout: float | None = None,
    entries: list[dict[str, Any]] | None = None,
    output: str | None = None,
    save_path: str | None = None,
    runtime: str | None = None,
) -> CommandResult:
    """Execute one catalogued command in an isolated subprocess.

    Args:
        command_id: Catalog id such as ``dns resolve``.
        values: Form values keyed by Click parameter name.
        timeout: Requested timeout in seconds (clamped to 1-600).
        entries: Optional pre-built catalog, mainly for tests.
        output: Explicit output format; JSON is forced when omitted.
        save_path: Optional CLI save destination used for report generation.
        runtime: Optional Rust/Python runtime selector (``auto``, ``native``
            or ``python``).

    Returns:
        Structured result.  Unknown commands and transport failures never
        raise; invalid form values raise ``ValueError``.

    Raises:
        ValueError: When form values or the runtime mode are invalid.
    """
    if runtime is not None and runtime not in RUNTIMES:
        raise ValueError("runtime must be one of: {}".format(", ".join(RUNTIMES)))
    selected_runtime = runtime or "auto"
    index = catalog_index(entries)
    entry = index.get(command_id)
    if entry is None:
        return CommandResult(
            command=command_id,
            ok=False,
            exit_code=None,
            duration_ms=float(0),
            error=f"Unknown command: {command_id}",
            values=values or {},
            runtime=selected_runtime,
        )

    normalised = validate_values(entry, values)
    if selected_runtime == "native" and not native_available():
        return CommandResult(
            command=command_id,
            ok=False,
            exit_code=None,
            duration_ms=float(0),
            error=(
                "Rust native acceleration is not installed; install the nadzoring-native "
                "package (or build native/ with maturin) or select the Python runtime"
            ),
            values=normalised,
            runtime=selected_runtime,
        )
    argv = build_argv(entry, normalised, output=output, save_path=save_path)
    env = {**os.environ, "PYTHONUNBUFFERED": "1", "NO_COLOR": "1"}
    if selected_runtime == "native":
        env["NADZORING_RUNTIME"] = "native"
        env.pop("NADZORING_DISABLE_NATIVE", None)
    elif selected_runtime == "python":
        env["NADZORING_RUNTIME"] = "python"
        env["NADZORING_DISABLE_NATIVE"] = "1"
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
            runtime=selected_runtime,
        )

    stdout, stderr, exit_code, timed_out = await _wait_process(process, timeout)
    ok = exit_code is not None and not _is_failure(command_id, exit_code)
    error: str | None = None
    if timed_out:
        error = f"Command exceeded the {_timeout_value(timeout):.0f} s timeout"
        ok = False
    elif exit_code is not None and _is_failure(command_id, exit_code):
        error = _error_summary(stderr, exit_code)
        ok = False

    return CommandResult(
        command=command_id,
        ok=ok,
        exit_code=exit_code,
        duration_ms=round((perf_counter() - start) * 1000, 2),
        stdout=stdout,
        stderr=stderr,
        data=_parse_json(stdout),
        error=error,
        timed_out=timed_out,
        values=normalised,
        runtime=selected_runtime,
    )
