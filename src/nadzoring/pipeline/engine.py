"""Pipeline execution engine with stages, conditions, data passing and artifacts."""

from __future__ import annotations

import asyncio
import inspect
import json
import re
import uuid
from collections.abc import Callable
from time import perf_counter
from typing import TYPE_CHECKING, Any

from nadzoring._native import RUNTIMES, native_available, runtime_context
from nadzoring.history import utc_now
from nadzoring.pipeline.conditions import evaluate_condition
from nadzoring.pipeline.schema import matrix_combinations
from nadzoring.pipeline.templates import lookup, render_string, resolve_templates

_matrix_combinations = matrix_combinations

if TYPE_CHECKING:
    from nadzoring.web.runner import CommandResult

MAX_ARTIFACT_BYTES: int = 1_000_000
_PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_SECRET_FIELDS: frozenset[str] = frozenset({"private_key", "private_key_pem", "passphrase", "password"})


def _redact_secrets(value: Any) -> Any:
    """Remove private key material from pipeline logs, results and artifacts."""
    if isinstance(value, str):
        return _PRIVATE_KEY_BLOCK.sub("[redacted private key]", value)
    if isinstance(value, dict):
        return {
            str(key): "[redacted]" if str(key).lower() in _SECRET_FIELDS else _redact_secrets(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_secrets(item) for item in value]
    return value


def _step_runtime(
    pipeline: dict[str, Any],
    step: dict[str, Any],
    override: str | None,
) -> str:
    """Resolve the effective Rust/Python runtime for one step."""
    for candidate in (override, step.get("runtime"), pipeline.get("runtime")):
        if isinstance(candidate, str):
            value = candidate.strip().lower()
            if value in RUNTIMES:
                return value
    return "auto"


def _condition_state(step: dict[str, Any], context: dict[str, Any]) -> tuple[str | None, bool, str | None]:
    """Evaluate a step condition, returning condition, result and error."""
    raw = step.get("condition")
    condition = raw.strip() if isinstance(raw, str) and raw.strip() else None
    if condition is None:
        return None, True, None
    try:
        return condition, evaluate_condition(condition, context), None
    except ValueError as exc:
        return condition, False, str(exc)


def _synthetic_result(command: str, *, ok: bool, error: str | None = None, values: dict[str, Any]) -> dict[str, Any]:
    """Build a CommandResult-shaped record for skipped or invalid steps."""
    return {
        "command": command,
        "ok": ok,
        "exit_code": None,
        "duration_ms": 0.0,
        "stdout": "",
        "stderr": "",
        "data": None,
        "error": error,
        "timed_out": False,
        "values": values,
    }


def _build_context(pipeline: dict[str, Any], inputs: dict[str, Any] | None) -> dict[str, Any]:
    """Create the initial template context and resolve pipeline variables."""
    if inputs is not None and not isinstance(inputs, dict):
        raise TypeError("inputs must be an object")
    defaults = pipeline.get("inputs")
    merged_inputs = dict(defaults) if isinstance(defaults, dict) else {}
    if inputs:
        merged_inputs.update(inputs)
    context: dict[str, Any] = {
        "inputs": merged_inputs,
        "variables": {},
        "steps": {},
        "pipeline": {"id": pipeline.get("id"), "name": pipeline.get("name")},
    }
    raw_variables = pipeline.get("variables")
    resolved_variables: dict[str, Any] = {}
    context["variables"] = resolved_variables
    if isinstance(raw_variables, dict):
        for key, value in raw_variables.items():
            resolved_variables[str(key)] = resolve_templates(value, context)
    return context


def _serialize_artifact(content: Any) -> tuple[str, str, int, bool]:
    """Serialise artifact content and enforce a bounded size."""
    if isinstance(content, str):
        text = content
        content_type = "text/plain; charset=utf-8"
    else:
        text = json.dumps(content, indent=2, ensure_ascii=False, default=str)
        content_type = "application/json"
    encoded = text.encode("utf-8")
    truncated = len(encoded) > MAX_ARTIFACT_BYTES
    if truncated:
        text = encoded[:MAX_ARTIFACT_BYTES].decode("utf-8", errors="ignore") + "\n... truncated ..."
    return text, content_type, len(text.encode("utf-8")), truncated


def _artifact_name(name: str, suffix: str) -> str:
    """Apply an optional suffix before a filename extension."""
    if not suffix:
        return name
    stem, separator, extension = name.rpartition(".")
    return f"{stem}{suffix}.{extension}" if separator else f"{name}{suffix}"


def _collect_artifacts(
    raw_artifacts: Any,
    context: dict[str, Any],
    *,
    step_id: str,
    stage: str,
    collected: list[dict[str, Any]],
    name_suffix: str = "",
) -> list[dict[str, Any]]:
    """Resolve and collect artifacts declared by one step."""
    step_artifacts: list[dict[str, Any]] = []
    if not isinstance(raw_artifacts, list):
        return step_artifacts
    for item in raw_artifacts:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            continue
        content = resolve_templates(item.get("content", ""), context)
        text, content_type, size, truncated = _serialize_artifact(content)
        artifact = {
            "name": _artifact_name(item["name"], name_suffix),
            "step_id": step_id,
            "stage": stage,
            "content": text,
            "content_type": content_type,
            "size": size,
            "truncated": truncated,
        }
        step_artifacts.append(artifact)
        collected.append(artifact)
    return step_artifacts


def _step_logs(
    logs: list[dict[str, Any]],
    *,
    stage: str,
    step_id: str,
    label: str,
    result: CommandResult,
) -> None:
    """Append structured stdout, stderr and summary log records."""
    stdout = _redact_secrets(result.stdout)
    stderr = _redact_secrets(result.stderr)
    if stdout:
        logs.append({
            "stage": stage,
            "step_id": step_id,
            "level": "info",
            "stream": "stdout",
            "text": stdout,
        })
    if stderr:
        logs.append({
            "stage": stage,
            "step_id": step_id,
            "level": "error" if not result.ok else "warning",
            "stream": "stderr",
            "text": stderr,
        })
    message = f"{label} {'passed' if result.ok else 'failed'} in {result.duration_ms:.2f} ms"
    if result.error:
        message = f"{message}: {result.error}"
    logs.append({
        "stage": stage,
        "step_id": step_id,
        "level": "info" if result.ok else "error",
        "stream": "system",
        "message": message,
    })


def _record_context_result(context: dict[str, Any], position: int, step_id: str, result: dict[str, Any]) -> None:
    """Expose a step result both by index and by id in the template context."""
    steps = context.setdefault("steps", {})
    if isinstance(steps, dict):
        steps[str(position)] = result
        steps[step_id] = result


def _base_entry(
    *,
    position: int,
    step_id: str,
    stage: str,
    command: str,
    label: str,
    values: dict[str, Any],
    attempts: int,
    retries: int,
    timeout: Any,
    condition: str | None,
    condition_met: bool,
    skipped: bool,
    status: str,
    result: dict[str, Any],
    artifacts: list[dict[str, Any]],
    runtime: str = "auto",
) -> dict[str, Any]:
    """Build a step result record with a consistent shape."""
    entry = {
        "index": position,
        "id": step_id,
        "stage": stage,
        "command": command,
        "label": label,
        "values": values,
        "attempts": attempts,
        "retries": retries,
        "timeout": timeout,
        "condition": condition,
        "condition_met": condition_met,
        "skipped": skipped,
        "status": status,
        "result": result,
        "artifacts": artifacts,
    }
    if runtime != "auto":
        entry["runtime"] = runtime
    return entry


async def _record_failed_step(
    results: list[dict[str, Any]],
    logs: list[dict[str, Any]],
    context: dict[str, Any],
    *,
    position: int,
    entry_index: int,
    variant_id: str,
    stage: str,
    command: str,
    label: str,
    retries: int,
    timeout: Any,
    condition: str | None,
    combo: dict[str, Any] | None,
    error: str,
    message: str,
    runtime: str,
    on_event: Callable[[dict[str, Any]], Any] | None,
    run_id: str,
    before_logs: int,
) -> None:
    """Append, log and stream one failed step before execution."""
    result_dict = _synthetic_result(command, ok=False, error=error, values={})
    entry = _base_entry(
        position=entry_index,
        step_id=variant_id,
        stage=stage,
        command=command,
        label=label,
        values={},
        attempts=0,
        retries=retries,
        timeout=timeout,
        condition=condition,
        condition_met=False,
        skipped=False,
        status="failed",
        result=result_dict,
        artifacts=[],
        runtime=runtime,
    )
    if combo is not None:
        entry["matrix"] = combo
    results.append(entry)
    _record_context_result(context, position, variant_id, result_dict)
    logs.append({
        "stage": stage,
        "step_id": variant_id,
        "level": "error",
        "stream": "system",
        "message": message,
    })
    await _emit_logs(on_event, run_id, logs[before_logs:])
    await _emit(on_event, _step_finished_event(run_id, entry))


async def _run_with_retries(
    runner_fn: Callable[..., Any],
    step: dict[str, Any],
    values: dict[str, Any],
    *,
    timeout: Any,
    retries: int,
    entries: list[dict[str, Any]] | None,
    runtime: str = "auto",
) -> tuple[CommandResult, int]:
    """Run one step with the existing retry semantics."""
    command = str(step.get("command") or "")
    extra: dict[str, Any] = {"timeout": timeout, "entries": entries}
    if runtime != "auto":
        extra["runtime"] = runtime
    attempt = 1
    result: CommandResult = await runner_fn(command, values, **extra)
    while not result.ok and attempt <= retries:
        attempt += 1
        result = await runner_fn(command, values, **extra)
    return result, attempt


def _stage_summaries(pipeline: dict[str, Any], results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Aggregate step results into ordered stage summaries."""
    stages: list[dict[str, str]] = []
    names: set[str] = set()
    raw_stages = pipeline.get("stages")
    if isinstance(raw_stages, list):
        for item in raw_stages:
            if isinstance(item, dict) and isinstance(item.get("name"), str) and item["name"] not in names:
                stages.append({"name": item["name"], "description": str(item.get("description") or "")})
                names.add(item["name"])
    for result in results:
        stage_name = str(result.get("stage") or "main")
        if stage_name not in names:
            stages.append({"name": stage_name, "description": ""})
            names.add(stage_name)
    summaries: list[dict[str, Any]] = []
    for stage_entry in stages:
        entries = [result for result in results if str(result.get("stage") or "main") == stage_entry["name"]]
        if not entries:
            status = "pending"
        elif all(entry.get("skipped") for entry in entries):
            status = "skipped"
        elif any(entry.get("status") == "failed" for entry in entries):
            status = "failed"
        else:
            status = "passed"
        duration = sum(float(entry["result"].get("duration_ms") or 0.0) for entry in entries)
        summaries.append({
            "name": stage_entry["name"],
            "description": stage_entry["description"],
            "status": status,
            "ok": status != "failed",
            "steps": len(entries),
            "duration_ms": round(duration, 2),
        })
    return summaries


async def _emit(on_event: Callable[[dict[str, Any]], Any] | None, event: dict[str, Any]) -> None:
    """Invoke a streaming event callback, awaiting awaitable results."""
    if on_event is None:
        return
    outcome = on_event(event)
    if inspect.isawaitable(outcome):
        await outcome


def _matrix_suffix(combo: dict[str, Any] | None) -> str:
    """Render a deterministic suffix for one matrix combination."""
    if not combo:
        return ""
    return ",".join(f"{key}={value}" for key, value in combo.items())


async def execute_pipeline(  # ruff: ignore[complex-structure] - orchestration keeps stream/cancel/matrix flow explicit
    pipeline: dict[str, Any],
    *,
    entries: list[dict[str, Any]] | None = None,
    timeout: float | None = None,
    runner: Callable[..., Any] | None = None,
    inputs: dict[str, Any] | None = None,
    on_event: Callable[[dict[str, Any]], Any] | None = None,
    cancel_event: asyncio.Event | None = None,
    run_id: str | None = None,
    runtime: str | None = None,
) -> dict[str, Any]:
    """Execute a pipeline sequentially with stages, conditions, matrices and artifacts.

    Args:
        pipeline: Stored or normalised pipeline dictionary.
        entries: Optional catalog entries passed to the runner.
        timeout: Per-step timeout fallback in seconds.
        runner: Async callable replacing :func:`run_command` in tests.
        inputs: Optional runtime overrides for declared pipeline inputs.
        on_event: Optional callback receiving streaming execution events.
        cancel_event: Optional event checked between steps and matrix variants.
        run_id: Optional externally supplied run identifier.
        runtime: Optional run-wide Rust/Python runtime override.

    Returns:
        Detailed result with ``ok``, ``steps``, ``stages``, ``logs``,
        ``artifacts``, resolved inputs/variables and total ``duration_ms``.

    Raises:
        ValueError: When ``runtime`` is not a supported runtime mode.
    """
    if runtime is not None and runtime not in RUNTIMES:
        raise ValueError(f"runtime must be one of: {', '.join(RUNTIMES)}")
    if runner is None:
        from nadzoring.web.runner import run_command

        runner_fn: Callable[..., Any] = run_command
    else:
        runner_fn = runner
    run_id = run_id or uuid.uuid4().hex[:12]
    started_at = utc_now()
    start = perf_counter()
    context = _build_context(pipeline, inputs)
    raw_steps = pipeline.get("steps")
    steps: list[Any] = raw_steps if isinstance(raw_steps, list) else []
    stop_on_error = bool(pipeline.get("stop_on_error", True))
    results: list[dict[str, Any]] = []
    artifacts: list[dict[str, Any]] = []
    logs: list[dict[str, Any]] = []
    ok = True
    stopped_early = False
    cancelled = False
    pipeline_info = {
        "id": pipeline.get("id"),
        "name": pipeline.get("name"),
        "description": pipeline.get("description", ""),
    }
    await _emit(on_event, {"type": "started", "run_id": run_id, "pipeline": pipeline_info})

    for position, step in enumerate(steps):
        if not isinstance(step, dict):
            raise TypeError(f"Step {position + 1} must be an object")
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            ok = False
            stopped_early = True
            break
        step_id = str(step.get("id") or f"step_{position + 1}")
        stage = str(step.get("stage") or "main")
        command = str(step.get("command") or "")
        base_label = str(step.get("label") or command)
        retries = int(step.get("retries") or 0)
        step_timeout = step.get("timeout") or pipeline.get("timeout") or timeout
        step_runtime = _step_runtime(pipeline, step, runtime)
        for combo_index, combo in enumerate(matrix_combinations(step)):
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                ok = False
                stopped_early = True
                break
            suffix = _matrix_suffix(combo)
            variant_id = f"{step_id}[{suffix}]" if suffix else step_id
            label = f"{base_label} [{suffix}]" if suffix else base_label
            variant_context = {**context, "matrix": combo} if combo is not None else context
            entry_index = len(results) if combo is not None else position
            await _emit(on_event, {
                "type": "step_started",
                "run_id": run_id,
                "index": entry_index,
                "step_id": variant_id,
                "stage": stage,
                "command": command,
                "label": label,
                "matrix": combo,
            })
            before_logs = len(logs)
            if step_runtime == "native" and not native_available():
                error = (
                    "Rust native acceleration is not installed; install the nadzoring-native "
                    "package (or build native/ with maturin) or select the Python runtime"
                )
                await _record_failed_step(
                    results,
                    logs,
                    context,
                    position=position,
                    entry_index=entry_index,
                    variant_id=variant_id,
                    stage=stage,
                    command=command,
                    label=label,
                    retries=retries,
                    timeout=step_timeout,
                    condition=None,
                    combo=combo,
                    error=error,
                    message=f"{label} failed: {error}",
                    runtime=step_runtime,
                    on_event=on_event,
                    run_id=run_id,
                    before_logs=before_logs,
                )
                ok = False
                if stop_on_error and not bool(step.get("continue_on_error")):
                    stopped_early = True
                    break
                continue
            with runtime_context(step_runtime):
                condition, condition_met, condition_error = _condition_state(step, variant_context)
            if condition_error is not None:
                await _record_failed_step(
                    results,
                    logs,
                    context,
                    position=position,
                    entry_index=entry_index,
                    variant_id=variant_id,
                    stage=stage,
                    command=command,
                    label=label,
                    retries=retries,
                    timeout=step_timeout,
                    condition=condition,
                    combo=combo,
                    error=f"Invalid condition: {condition_error}",
                    message=f"{label} failed: invalid condition: {condition_error}",
                    runtime=step_runtime,
                    on_event=on_event,
                    run_id=run_id,
                    before_logs=before_logs,
                )
                ok = False
                if stop_on_error and not bool(step.get("continue_on_error")):
                    stopped_early = True
                    break
                continue
            if not condition_met:
                result_dict = _synthetic_result(command, ok=True, values={})
                entry = _base_entry(
                    position=entry_index,
                    step_id=variant_id,
                    stage=stage,
                    command=command,
                    label=label,
                    values={},
                    attempts=0,
                    retries=retries,
                    timeout=step_timeout,
                    condition=condition,
                    condition_met=False,
                    skipped=True,
                    status="skipped",
                    result=result_dict,
                    artifacts=[],
                    runtime=step_runtime,
                )
                if combo is not None:
                    entry["matrix"] = combo
                results.append(entry)
                _record_context_result(context, position, variant_id, result_dict)
                logs.append({
                    "stage": stage,
                    "step_id": variant_id,
                    "level": "info",
                    "stream": "system",
                    "message": f"{label} skipped: condition not met",
                })
                await _emit_logs(on_event, run_id, logs[before_logs:])
                await _emit(on_event, _step_finished_event(run_id, entry))
                continue
            with runtime_context(step_runtime):
                values = resolve_templates(step.get("values", {}), variant_context)
            result, attempt = await _run_with_retries(
                runner_fn,
                step,
                values,
                timeout=step_timeout,
                retries=retries,
                entries=entries,
                runtime=step_runtime,
            )
            result_dict = _redact_secrets(result.as_dict())
            _record_context_result(context, position, variant_id, result_dict)
            if combo is not None:
                _record_context_result(context, position, step_id, result_dict)
            with runtime_context(step_runtime):
                step_artifacts = _collect_artifacts(
                    step.get("artifacts"),
                    variant_context,
                    step_id=variant_id,
                    stage=stage,
                    collected=artifacts,
                    name_suffix="" if combo is None else f"-{combo_index + 1}",
                )
            status = "passed" if result.ok else "failed"
            entry = _base_entry(
                position=entry_index,
                step_id=variant_id,
                stage=stage,
                command=command,
                label=label,
                values=values if isinstance(values, dict) else {},
                attempts=attempt,
                retries=retries,
                timeout=step_timeout,
                condition=condition,
                condition_met=True,
                skipped=False,
                status=status,
                result=result_dict,
                artifacts=step_artifacts,
                runtime=step_runtime,
            )
            if combo is not None:
                entry["matrix"] = combo
            results.append(entry)
            _step_logs(logs, stage=stage, step_id=variant_id, label=label, result=result)
            await _emit_logs(on_event, run_id, logs[before_logs:])
            await _emit(on_event, _step_finished_event(run_id, entry))
            if not result.ok:
                ok = False
                if stop_on_error and not bool(step.get("continue_on_error")):
                    stopped_early = True
                    break
        if stopped_early:
            break

    if cancelled:
        log = {
            "stage": "",
            "step_id": "",
            "level": "error",
            "stream": "system",
            "message": "Pipeline cancelled",
        }
        logs.append(log)
        await _emit(on_event, {"type": "log", "run_id": run_id, "log": log})
    outcome: dict[str, Any] = {
        "run_id": run_id,
        "pipeline": pipeline_info,
        "status": "passed" if ok else "failed",
        "ok": ok,
        "steps": results,
        "stages": _stage_summaries(pipeline, results),
        "logs": logs,
        "artifacts": artifacts,
        "inputs": context["inputs"],
        "variables": context["variables"],
        "stopped_early": stopped_early,
        "started_at": started_at,
        "finished_at": utc_now(),
        "duration_ms": round((perf_counter() - start) * 1000, 2),
    }
    if cancelled:
        outcome["cancelled"] = True
    await _emit(on_event, {"type": "finished", "run_id": run_id, "result": outcome})
    return outcome


async def _emit_logs(
    on_event: Callable[[dict[str, Any]], Any] | None,
    run_id: str,
    entries: list[dict[str, Any]],
) -> None:
    """Emit each new log record as a streaming event."""
    for entry in entries:
        await _emit(on_event, {"type": "log", "run_id": run_id, "log": entry})


def _step_finished_event(run_id: str, entry: dict[str, Any]) -> dict[str, Any]:
    """Build a compact streaming event for a completed step entry."""
    step_result: dict[str, Any] = entry["result"] if isinstance(entry.get("result"), dict) else {}
    return {
        "type": "step_finished",
        "run_id": run_id,
        "step_id": entry["id"],
        "stage": entry["stage"],
        "status": entry["status"],
        "ok": bool(step_result.get("ok")),
        "duration_ms": step_result.get("duration_ms", 0.0),
        "error": step_result.get("error"),
        "matrix": entry.get("matrix"),
    }


__all__: list[str] = [
    "MAX_ARTIFACT_BYTES",
    "execute_pipeline",
    "lookup",
    "render_string",
    "resolve_templates",
]
