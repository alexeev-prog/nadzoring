"""Safe execution and inspection of configured third-party programs."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from collections.abc import Callable, Sequence
from pathlib import Path
from time import perf_counter
from typing import Any

from nadzoring.thirdparty.models import (
    DEFAULT_THIRD_PARTY_TIMEOUT,
    MAX_ARG_LENGTH,
    MAX_THIRD_PARTY_ARGS,
    MAX_THIRD_PARTY_TIMEOUT,
    ToolDefinition,
)


def executable_path(binary: str, *, which: Callable[[str], str | None] = shutil.which) -> str | None:
    """Resolve an executable name or path to an executable file.

    Args:
        binary: Command name, relative path, absolute path or tilde path.
        which: Lookup function used for bare command names.

    Returns:
        Resolved executable path, or ``None`` when unavailable.
    """
    expanded = Path(binary).expanduser()
    if os.sep in binary or (os.altsep is not None and os.altsep in binary) or binary.startswith("~"):
        if expanded.is_file() and os.access(expanded, os.X_OK):
            return str(expanded)
        return None
    found = which(binary)
    return found if found and Path(found).is_file() and os.access(found, os.X_OK) else None


def _joined(values: Sequence[str]) -> str:
    """Join argument sequences for compact table output."""
    return " ".join(values)


def tool_status(
    tool: ToolDefinition,
    *,
    which: Callable[[str], str | None] = shutil.which,
    default_timeout: float = DEFAULT_THIRD_PARTY_TIMEOUT,
) -> dict[str, Any]:
    """Describe one tool, its availability and effective policy.

    Args:
        tool: Tool definition.
        which: Executable lookup function.
        default_timeout: Timeout used when the tool has no override.

    Returns:
        JSON-friendly status row.
    """
    path = executable_path(tool.binary, which=which)
    return {
        "name": tool.name,
        "description": tool.description,
        "enabled": tool.enabled,
        "binary": tool.binary,
        "path": path or "",
        "available": path is not None,
        "timeout": tool.timeout if tool.timeout is not None else default_timeout,
        "default_args": _joined(tool.default_args),
        "allowed_args": ", ".join(tool.allowed_args),
        "blocked_args": ", ".join(tool.blocked_args),
        "presets": "; ".join(f"{name}: {_joined(args)}".rstrip() for name, args in tool.presets),
    }


def _match_pattern(argument: str, pattern: str) -> bool:
    """Return whether an argument matches an allow/block prefix."""
    return argument == pattern or argument.startswith(pattern)


def validate_arguments(tool: ToolDefinition, arguments: Sequence[str]) -> None:
    """Validate extra arguments against the configured policy.

    Args:
        tool: Tool definition containing allow/block lists.
        arguments: Arguments that will be passed to the program.

    Raises:
        ValueError: When an argument is malformed, blocked or not allowlisted.
    """
    if len(arguments) > MAX_THIRD_PARTY_ARGS:
        raise ValueError(f"{tool.name} accepts at most {MAX_THIRD_PARTY_ARGS} arguments")
    for argument in arguments:
        if not isinstance(argument, str) or not argument:
            raise ValueError(f"{tool.name} arguments must be non-empty strings")
        if "\x00" in argument or len(argument) > MAX_ARG_LENGTH:
            raise ValueError(f"Unsafe argument for {tool.name}")
        if any(_match_pattern(argument, blocked) for blocked in tool.blocked_args):
            raise ValueError(f"Argument is blocked for {tool.name}: {argument}")
        if (
            argument != "--"
            and argument.startswith("-")
            and tool.allowed_args
            and not any(_match_pattern(argument, allowed) for allowed in tool.allowed_args)
        ):
            raise ValueError(f"Argument is not allowed for {tool.name}: {argument}")


def build_command(
    tool: ToolDefinition,
    arguments: Sequence[str] = (),
    *,
    preset: str | None = None,
) -> list[str]:
    """Build a safe argv list for an external tool.

    Args:
        tool: Tool definition.
        arguments: Extra arguments supplied by the user.
        preset: Optional named preset from the tool configuration.

    Returns:
        Argument list suitable for direct execution without a shell.

    Raises:
        ValueError: When the preset or an argument is invalid.
    """
    preset_args: tuple[str, ...] = ()
    if preset is not None:
        presets = tool.preset_map()
        if preset not in presets:
            available = ", ".join(presets) or "none"
            raise ValueError(f"Unknown preset for {tool.name}: {preset} (available: {available})")
        preset_args = presets[preset]
    combined = [*tool.default_args, *preset_args, *arguments]
    validate_arguments(tool, combined)
    return [str(Path(tool.binary).expanduser()), *combined]


def _decode_stream(value: Any) -> str:
    """Decode bytes, text or missing subprocess output."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode(errors="replace")
    return str(value)


def _failure(
    tool: ToolDefinition,
    *,
    command: list[str],
    started: float,
    error: str,
    status: str,
    stdout: str = "",
    stderr: str = "",
    exit_code: int | None = None,
    timed_out: bool = False,
    preset: str | None = None,
) -> dict[str, Any]:
    """Build a structured failure result."""
    return {
        "tool": tool.name,
        "command": shlex.join(command),
        "argv": command,
        "preset": preset,
        "status": status,
        "ok": False,
        "exit_code": exit_code,
        "duration_ms": round((perf_counter() - started) * 1000, 2),
        "stdout": stdout,
        "stderr": stderr,
        "timed_out": timed_out,
        "error": error,
    }


def run_tool(
    tool: ToolDefinition,
    arguments: Sequence[str] = (),
    *,
    preset: str | None = None,
    timeout: float | None = None,
    default_timeout: float = DEFAULT_THIRD_PARTY_TIMEOUT,
    which: Callable[[str], str | None] = shutil.which,
    runner: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Execute a configured tool without a shell and capture structured output.

    Args:
        tool: Tool definition.
        arguments: Extra arguments supplied by the user.
        preset: Optional named preset.
        timeout: Explicit timeout override in seconds.
        default_timeout: Fallback when neither the tool nor caller sets one.
        which: Executable lookup function.
        runner: Subprocess runner override, mainly for tests.

    Returns:
        Structured execution result.  Missing binaries and timeouts are
        represented as error results rather than raised exceptions.

    Raises:
        ValueError: When timeout, preset or arguments violate the policy.
    """
    resolved_timeout = float(timeout) if timeout is not None else (tool.timeout or default_timeout)
    if not 0 < resolved_timeout <= MAX_THIRD_PARTY_TIMEOUT:
        raise ValueError(f"timeout must be between 0 and {MAX_THIRD_PARTY_TIMEOUT:g} seconds")
    command = build_command(tool, arguments, preset=preset)
    started = perf_counter()
    if not tool.enabled:
        return _failure(
            tool,
            command=command,
            started=started,
            error=f"Tool is disabled: {tool.name}",
            status="error",
            preset=preset,
        )
    if executable_path(tool.binary, which=which) is None:
        return _failure(
            tool,
            command=command,
            started=started,
            error=f"Executable not found: {tool.binary}",
            status="error",
            preset=preset,
        )
    execute = runner or subprocess.run
    try:
        completed = execute(
            command,
            capture_output=True,
            timeout=resolved_timeout,
            check=False,
            shell=False,
        )
    except subprocess.TimeoutExpired as exc:
        return _failure(
            tool,
            command=command,
            started=started,
            error=f"Tool exceeded the {resolved_timeout:g} s timeout",
            status="timeout",
            stdout=_decode_stream(exc.stdout),
            stderr=_decode_stream(exc.stderr),
            timed_out=True,
            preset=preset,
        )
    except OSError as exc:
        return _failure(
            tool,
            command=command,
            started=started,
            error=f"Cannot execute {tool.binary}: {exc}",
            status="error",
            preset=preset,
        )
    stdout = _decode_stream(completed.stdout)
    stderr = _decode_stream(completed.stderr)
    exit_code = completed.returncode
    ok = exit_code == 0
    error: str | None = None
    if not ok:
        lines = stderr.strip().splitlines()
        error = lines[-1] if lines else f"Exited with code {exit_code}"
    return {
        "tool": tool.name,
        "command": shlex.join(command),
        "argv": command,
        "preset": preset,
        "status": "ok" if ok else "failed",
        "ok": ok,
        "exit_code": exit_code,
        "duration_ms": round((perf_counter() - started) * 1000, 2),
        "stdout": stdout,
        "stderr": stderr,
        "timed_out": False,
        "error": error,
    }
