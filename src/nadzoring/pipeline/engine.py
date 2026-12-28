"""Pipeline execution engine with stages, conditions, data passing and artifacts."""

from __future__ import annotations

import asyncio
import inspect
import json
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from time import perf_counter
from typing import TYPE_CHECKING, Any

from nadzoring._native import RUNTIMES, native_available, runtime_context
from nadzoring.history import utc_now
from nadzoring.pipeline.conditions import evaluate_condition
from nadzoring.pipeline.schema import matrix_combinations
from nadzoring.pipeline.templates import lookup, render_string, resolve_templates

_matrix_combinations = matrix_combinations

_NAME_FIELD: str = "name"
_STAGE_FIELD: str = "stage"
_RUN_ID_SHORT_LENGTH: int = 12

if TYPE_CHECKING:
    from nadzoring.web.runner import CommandResult

MAX_ARTIFACT_BYTES: int = 1_000_000
_PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_SECRET_FIELDS: frozenset[str] = frozenset((
    "private_key",
    "private_key_pem",
    "passphrase",
    "password",
))


@dataclass
class _ExecutionState:
    """Mutable state shared across pipeline execution helpers."""

    pipeline: dict[str, Any]
    runner_fn: Callable[..., Any]
    entries: list[dict[str, Any]] | None
    on_event: Callable[[dict[str, Any]], Any] | None
    cancel_event: asyncio.Event | None
    run_id: str
    runtime: str | None
    timeout: float | None
    context: dict[str, Any]
    stop_on_error: bool
    results: list[dict[str, Any]] = field(default_factory=list)
    artifacts: list[dict[str, Any]] = field(default_factory=list)
    logs: list[dict[str, Any]] = field(default_factory=list)
    ok: bool = True
    stopped_early: bool = False
    cancelled: bool = False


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


def _condition_state(
    step: dict[str, Any],
    context: dict[str, Any],
) -> tuple[str | None, bool, str | None]:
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
        "duration_ms": 0,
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
        "pipeline": {"id": pipeline.get("id"), _NAME_FIELD: pipeline.get(_NAME_FIELD)},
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
        clipped = encoded[:MAX_ARTIFACT_BYTES].decode("utf-8", errors="ignore")
        text = f"{clipped}\n... truncated ..."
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
        if not isinstance(item, dict) or not isinstance(item.get(_NAME_FIELD), str):
            continue
        content = resolve_templates(item.get("content", ""), context)
        text, content_type, size, truncated = _serialize_artifact(content)
        artifact = {
            _NAME_FIELD: _artifact_name(item[_NAME_FIELD], name_suffix),
            "step_id": step_id,
            _STAGE_FIELD: stage,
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
            _STAGE_FIELD: stage,
            "step_id": step_id,
            "level": "info",
            "stream": "stdout",
            "text": stdout,
        })
    if stderr:
        logs.append({
            _STAGE_FIELD: stage,
            "step_id": step_id,
            "level": "warning" if result.ok else "error",
            "stream": "stderr",
            "text": stderr,
        })
    outcome = "passed" if result.ok else "failed"
    message = f"{label} {outcome} in {result.duration_ms:.2f} ms"
    if result.error:
        message = f"{message}: {result.error}"
    logs.append({
        _STAGE_FIELD: stage,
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


def _base_entry(**fields: Any) -> dict[str, Any]:
    """Build a step result record with a consistent shape."""
    runtime = fields.get("runtime", "auto")
    entry = {
        "index": fields["position"],
        "id": fields["step_id"],
        _STAGE_FIELD: fields[_STAGE_FIELD],
        "command": fields["command"],
        "label": fields["label"],
        "values": fields["values"],
        "attempts": fields["attempts"],
        "retries": fields["retries"],
        "timeout": fields["timeout"],
        "condition": fields["condition"],
        "condition_met": fields["condition_met"],
        "skipped": fields["skipped"],
        "status": fields["status"],
        "result": fields["result"],
        "artifacts": fields["artifacts"],
    }
    if runtime != "auto":
        entry["runtime"] = runtime
    matrix = fields.get("matrix")
    if matrix is not None:
        entry["matrix"] = matrix
    return entry


async def _record_failed_step(
    state: _ExecutionState,
    meta: dict[str, Any],
    *,
    variant_id: str,
    label: str,
    condition: str | None,
    combo: dict[str, Any] | None,
    error: str,
    message: str,
    before_logs: int,
    entry_index: int,
) -> None:
    """Append, log and stream one failed step before execution."""
    stage = meta[_STAGE_FIELD]
    result_dict = _synthetic_result(meta["command"], ok=False, error=error, values={})
    entry = _base_entry(
        position=entry_index,
        step_id=variant_id,
        stage=stage,
        command=meta["command"],
        label=label,
        values={},
        attempts=0,
        retries=meta["retries"],
        timeout=meta["timeout"],
        condition=condition,
        condition_met=False,
        skipped=False,
        status="failed",
        result=result_dict,
        artifacts=[],
        runtime=meta["runtime"],
        matrix=combo,
    )
    state.results.append(entry)
    _record_context_result(state.context, meta["position"], variant_id, result_dict)
    state.logs.append({
        _STAGE_FIELD: stage,
        "step_id": variant_id,
        "level": "error",
        "stream": "system",
        "message": message,
    })
    await _emit_logs(state.on_event, state.run_id, state.logs[before_logs:])
    await _emit(state.on_event, _step_finished_event(state.run_id, entry))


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


def _stage_summaries(
    pipeline: dict[str, Any],
    results: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Aggregate step results into ordered stage summaries."""
    stages: list[dict[str, str]] = []
    names: set[str] = set()
    raw_stages = pipeline.get("stages")
    if isinstance(raw_stages, list):
        for item in raw_stages:
            if isinstance(item, dict) and isinstance(item.get(_NAME_FIELD), str) and item[_NAME_FIELD] not in names:
                stages.append({_NAME_FIELD: item[_NAME_FIELD], "description": str(item.get("description") or "")})
                names.add(item[_NAME_FIELD])
    for result_item in results:
        stage_name = str(result_item.get(_STAGE_FIELD) or "main")
        if stage_name not in names:
            stages.append({_NAME_FIELD: stage_name, "description": ""})
            names.add(stage_name)
    summaries: list[dict[str, Any]] = []
    for stage_entry in stages:
        entries = [
            entry_result
            for entry_result in results
            if str(entry_result.get(_STAGE_FIELD) or "main") == stage_entry[_NAME_FIELD]
        ]
        status = "pending"
        if entries:
            if all(entry.get("skipped") for entry in entries):
                status = "skipped"
            elif any(entry.get("status") == "failed" for entry in entries):
                status = "failed"
            else:
                status = "passed"
        duration = sum(float(entry["result"].get("duration_ms") or 0) for entry in entries)
        summaries.append({
            _NAME_FIELD: stage_entry[_NAME_FIELD],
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


def _step_config(
    pipeline: dict[str, Any],
    step: dict[str, Any],
    position: int,
    timeout: float | None,
    runtime: str | None,
) -> dict[str, Any]:
    """Resolve per-step execution metadata."""
    step_number = position + 1
    command = str(step.get("command") or "")
    return {
        "position": position,
        "id": str(step.get("id") or f"step_{step_number}"),
        _STAGE_FIELD: str(step.get(_STAGE_FIELD) or "main"),
        "command": command,
        "label": str(step.get("label") or command),
        "retries": int(step.get("retries") or 0),
        "timeout": step.get("timeout") or pipeline.get("timeout") or timeout,
        "runtime": _step_runtime(pipeline, step, runtime),
    }


async def _run_variant(
    state: _ExecutionState,
    meta: dict[str, Any],
    step: dict[str, Any],
    variant_context: dict[str, Any],
    variant_id: str,
    label: str,
    combo: dict[str, Any] | None,
    combo_index: int,
    before_logs: int,
    condition: str | None,
) -> bool:
    """Run one resolvable step variant and return whether execution stops."""
    stage = meta[_STAGE_FIELD]
    with runtime_context(meta["runtime"]):
        values = resolve_templates(step.get("values", {}), variant_context)
    result, attempt = await _run_with_retries(
        state.runner_fn,
        step,
        values,
        timeout=meta["timeout"],
        retries=meta["retries"],
        entries=state.entries,
        runtime=meta["runtime"],
    )
    result_dict = _redact_secrets(result.as_dict())
    _record_context_result(state.context, meta["position"], variant_id, result_dict)
    if combo is not None:
        _record_context_result(state.context, meta["position"], meta["id"], result_dict)
    entry_index = meta["position"] if combo is None else len(state.results)
    matrix_number = combo_index + 1
    with runtime_context(meta["runtime"]):
        step_artifacts = _collect_artifacts(
            step.get("artifacts"),
            variant_context,
            step_id=variant_id,
            stage=stage,
            collected=state.artifacts,
            name_suffix="" if combo is None else f"-{matrix_number}",
        )
    entry = _base_entry(
        position=entry_index,
        step_id=variant_id,
        stage=stage,
        command=meta["command"],
        label=label,
        values=values if isinstance(values, dict) else {},
        attempts=attempt,
        retries=meta["retries"],
        timeout=meta["timeout"],
        condition=condition,
        condition_met=True,
        skipped=False,
        status="passed" if result.ok else "failed",
        result=result_dict,
        artifacts=step_artifacts,
        runtime=meta["runtime"],
        matrix=combo,
    )
    state.results.append(entry)
    _step_logs(state.logs, stage=stage, step_id=variant_id, label=label, result=result)
    await _emit_logs(state.on_event, state.run_id, state.logs[before_logs:])
    await _emit(state.on_event, _step_finished_event(state.run_id, entry))
    if not result.ok:
        state.ok = False
        if state.stop_on_error and not bool(step.get("continue_on_error")):
            state.stopped_early = True
            return True
    return False


async def _execute_variant(
    state: _ExecutionState,
    meta: dict[str, Any],
    step: dict[str, Any],
    combo_index: int,
    combo: dict[str, Any] | None,
) -> bool:
    """Execute one step or matrix variant and return whether execution stops."""
    matrix_suffix = _matrix_suffix(combo)
    variant_id = f"{meta['id']}[{matrix_suffix}]" if matrix_suffix else meta["id"]
    label = f"{meta['label']} [{matrix_suffix}]" if matrix_suffix else meta["label"]
    variant_context = state.context if combo is None else {**state.context, "matrix": combo}
    entry_index = meta["position"] if combo is None else len(state.results)
    stage = meta[_STAGE_FIELD]
    await _emit(state.on_event, {
        "type": "step_started",
        "run_id": state.run_id,
        "index": entry_index,
        "step_id": variant_id,
        _STAGE_FIELD: stage,
        "command": meta["command"],
        "label": label,
        "matrix": combo,
    })
    before_logs = len(state.logs)
    runtime = meta["runtime"]
    if runtime == "native" and not native_available():
        error = (
            "Rust native acceleration is not installed; install the nadzoring-native "
            "package (or build native/ with maturin) or select the Python runtime"
        )
        await _record_failed_step(
            state,
            meta,
            variant_id=variant_id,
            label=label,
            condition=None,
            combo=combo,
            error=error,
            message=f"{label} failed: {error}",
            before_logs=before_logs,
            entry_index=entry_index,
        )
        state.ok = False
        if state.stop_on_error and not bool(step.get("continue_on_error")):
            state.stopped_early = True
            return True
        return False
    with runtime_context(runtime):
        condition, condition_met, condition_error = _condition_state(step, variant_context)
    if condition_error is not None:
        await _record_failed_step(
            state,
            meta,
            variant_id=variant_id,
            label=label,
            condition=condition,
            combo=combo,
            error=f"Invalid condition: {condition_error}",
            message=f"{label} failed: invalid condition: {condition_error}",
            before_logs=before_logs,
            entry_index=entry_index,
        )
        state.ok = False
        if state.stop_on_error and not bool(step.get("continue_on_error")):
            state.stopped_early = True
            return True
        return False
    if not condition_met:
        result_dict = _synthetic_result(meta["command"], ok=True, values={})
        entry = _base_entry(
            position=entry_index,
            step_id=variant_id,
            stage=stage,
            command=meta["command"],
            label=label,
            values={},
            attempts=0,
            retries=meta["retries"],
            timeout=meta["timeout"],
            condition=condition,
            condition_met=False,
            skipped=True,
            status="skipped",
            result=result_dict,
            artifacts=[],
            runtime=runtime,
            matrix=combo,
        )
        state.results.append(entry)
        _record_context_result(state.context, meta["position"], variant_id, result_dict)
        state.logs.append({
            _STAGE_FIELD: stage,
            "step_id": variant_id,
            "level": "info",
            "stream": "system",
            "message": f"{label} skipped: condition not met",
        })
        await _emit_logs(state.on_event, state.run_id, state.logs[before_logs:])
        await _emit(state.on_event, _step_finished_event(state.run_id, entry))
        return False
    return await _run_variant(
        state,
        meta,
        step,
        variant_context,
        variant_id,
        label,
        combo,
        combo_index,
        before_logs,
        condition,
    )


async def _run_steps(state: _ExecutionState) -> None:
    """Execute all pipeline steps and matrix variants sequentially."""
    raw_steps = state.pipeline.get("steps")
    steps: list[Any] = raw_steps if isinstance(raw_steps, list) else []
    position = 0
    while position < len(steps):
        step = steps[position]
        if not isinstance(step, dict):
            step_number = position + 1
            raise TypeError(f"Step {step_number} must be an object")
        if state.cancel_event is not None and state.cancel_event.is_set():
            state.cancelled = True
            state.ok = False
            state.stopped_early = True
            return
        meta = _step_config(state.pipeline, step, position, state.timeout, state.runtime)
        combos = matrix_combinations(step)
        combo_index = 0
        stopped = False
        while combo_index < len(combos):
            combo = combos[combo_index]
            if state.cancel_event is not None and state.cancel_event.is_set():
                state.cancelled = True
                state.ok = False
                state.stopped_early = True
                return
            stopped = await _execute_variant(state, meta, step, combo_index, combo)
            if stopped:
                break
            combo_index += 1
        if stopped:
            return
        position += 1


async def execute_pipeline(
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
        runtimes = ", ".join(RUNTIMES)
        raise ValueError(f"runtime must be one of: {runtimes}")
    if runner is None:
        from nadzoring.web.runner import run_command

        runner_fn: Callable[..., Any] = run_command
    else:
        runner_fn = runner
    run_id = run_id or uuid.uuid4().hex[:_RUN_ID_SHORT_LENGTH]
    started_at = utc_now()
    start = perf_counter()
    context = _build_context(pipeline, inputs)
    state = _ExecutionState(
        pipeline=pipeline,
        runner_fn=runner_fn,
        entries=entries,
        on_event=on_event,
        cancel_event=cancel_event,
        run_id=run_id,
        runtime=runtime,
        timeout=timeout,
        context=context,
        stop_on_error=bool(pipeline.get("stop_on_error", True)),
    )
    pipeline_info = {
        "id": pipeline.get("id"),
        _NAME_FIELD: pipeline.get(_NAME_FIELD),
        "description": pipeline.get("description", ""),
    }
    await _emit(on_event, {"type": "started", "run_id": run_id, "pipeline": pipeline_info})
    await _run_steps(state)
    if state.cancelled:
        log = {
            _STAGE_FIELD: "",
            "step_id": "",
            "level": "error",
            "stream": "system",
            "message": "Pipeline cancelled",
        }
        state.logs.append(log)
        await _emit(on_event, {"type": "log", "run_id": run_id, "log": log})
    outcome: dict[str, Any] = {
        "run_id": run_id,
        "pipeline": pipeline_info,
        "status": "passed" if state.ok else "failed",
        "ok": state.ok,
        "steps": state.results,
        "stages": _stage_summaries(pipeline, state.results),
        "logs": state.logs,
        "artifacts": state.artifacts,
        "inputs": context["inputs"],
        "variables": context["variables"],
        "stopped_early": state.stopped_early,
        "started_at": started_at,
        "finished_at": utc_now(),
        "duration_ms": round((perf_counter() - start) * 1000, 2),
    }
    if state.cancelled:
        outcome["cancelled"] = True
    await _emit(on_event, {"type": "finished", "run_id": run_id, "result": outcome})
    return outcome


async def _emit_logs(
    on_event: Callable[[dict[str, Any]], Any] | None,
    run_id: str,
    entries: list[dict[str, Any]],
) -> None:
    """Emit each new log record as a streaming event."""
    index = 0
    while index < len(entries):
        entry = entries[index]
        await _emit(on_event, {"type": "log", "run_id": run_id, "log": entry})
        index += 1


def _step_finished_event(run_id: str, entry: dict[str, Any]) -> dict[str, Any]:
    """Build a compact streaming event for a completed step entry."""
    step_result: dict[str, Any] = entry["result"] if isinstance(entry.get("result"), dict) else {}
    return {
        "type": "step_finished",
        "run_id": run_id,
        "step_id": entry["id"],
        _STAGE_FIELD: entry[_STAGE_FIELD],
        "status": entry["status"],
        "ok": bool(step_result.get("ok")),
        "duration_ms": step_result.get("duration_ms", 0),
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
