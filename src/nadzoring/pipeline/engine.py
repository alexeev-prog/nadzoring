"""Pipeline execution engine with stages, conditions, data passing and artifacts."""

from __future__ import annotations

import itertools
import json
import uuid
from collections.abc import Callable
from time import perf_counter
from typing import TYPE_CHECKING, Any

from nadzoring.history import utc_now
from nadzoring.pipeline.conditions import evaluate_condition
from nadzoring.pipeline.templates import lookup, render_string, resolve_templates

if TYPE_CHECKING:
    from nadzoring.web.runner import CommandResult

MAX_ARTIFACT_BYTES: int = 1_000_000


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
    encoded_size = len(text.encode("utf-8"))
    truncated = encoded_size > MAX_ARTIFACT_BYTES
    if truncated:
        text = text[:MAX_ARTIFACT_BYTES] + "\n... truncated ..."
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
    if result.stdout:
        logs.append({
            "stage": stage,
            "step_id": step_id,
            "level": "info",
            "stream": "stdout",
            "text": result.stdout,
        })
    if result.stderr:
        logs.append({
            "stage": stage,
            "step_id": step_id,
            "level": "error" if not result.ok else "warning",
            "stream": "stderr",
            "text": result.stderr,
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
) -> dict[str, Any]:
    """Build a step result record with a consistent shape."""
    return {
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


async def _run_with_retries(
    runner_fn: Callable[..., Any],
    step: dict[str, Any],
    values: dict[str, Any],
    *,
    timeout: Any,
    retries: int,
    entries: list[dict[str, Any]] | None,
) -> tuple[CommandResult, int]:
    """Run one step with the existing retry semantics."""
    command = str(step.get("command") or "")
    attempt = 1
    result: CommandResult = await runner_fn(
        command,
        values,
        timeout=timeout,
        entries=entries,
    )
    while not result.ok and attempt <= retries:
        attempt += 1
        result = await runner_fn(
            command,
            values,
            timeout=timeout,
            entries=entries,
        )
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


def _matrix_combinations(matrix: Any) -> list[dict[str, Any] | None]:
    """Return cartesian matrix combinations, or ``[None]`` for a plain step."""
    if not isinstance(matrix, dict) or not matrix:
        return [None]
    keys = list(matrix)
    values = [matrix[key] if isinstance(matrix[key], list) else [] for key in keys]
    return [dict(zip(keys, combination, strict=True)) for combination in itertools.product(*values)]


def _variant_label(label: str, matrix: dict[str, Any] | None) -> str:
    """Append matrix coordinates to a human-readable step label."""
    if matrix is None:
        return label
    summary = ", ".join(f"{key}={value}" for key, value in matrix.items())
    return f"{label} [{summary}]"


def _emit(observer: Callable[[str, dict[str, Any]], None] | None, event: str, payload: dict[str, Any]) -> None:
    """Notify an optional execution observer without changing results."""
    if observer is not None:
        observer(event, payload)


async def execute_pipeline(
    pipeline: dict[str, Any],
    *,
    entries: list[dict[str, Any]] | None = None,
    timeout: float | None = None,
    runner: Callable[..., Any] | None = None,
    inputs: dict[str, Any] | None = None,
    observer: Callable[[str, dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Execute a pipeline sequentially with stages, conditions, matrices and artifacts.

    Args:
        pipeline: Stored or normalised pipeline dictionary.
        entries: Optional catalog entries passed to the runner.
        timeout: Per-step timeout fallback in seconds.
        runner: Async callable replacing :func:`run_command` in tests.
        inputs: Optional runtime overrides for declared pipeline inputs.
        observer: Optional callback receiving ``start``, ``step_start``,
            ``step_complete`` and ``complete`` events.

    Returns:
        Detailed result with ``ok``, ``steps``, ``stages``, ``logs``,
        ``artifacts``, resolved inputs/variables and total ``duration_ms``.
    """
    if runner is None:
        from nadzoring.web.runner import run_command

        runner_fn: Callable[..., Any] = run_command
    else:
        runner_fn = runner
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
    _emit(observer, "start", {
        "pipeline": {
            "id": pipeline.get("id"),
            "name": pipeline.get("name"),
            "description": pipeline.get("description", ""),
        },
        "steps": len(steps),
        "started_at": started_at,
    })

    for position, step in enumerate(steps):
        if not isinstance(step, dict):
            raise TypeError(f"Step {position + 1} must be an object")
        step_id = str(step.get("id") or f"step_{position + 1}")
        stage = str(step.get("stage") or "main")
        command = str(step.get("command") or "")
        label = str(step.get("label") or command)
        retries = int(step.get("retries") or 0)
        step_timeout = step.get("timeout") or pipeline.get("timeout") or timeout
        has_matrix = isinstance(step.get("matrix"), dict) and bool(step["matrix"])
        combinations = _matrix_combinations(step.get("matrix"))
        matrix_results: list[dict[str, Any]] = []
        stop_after_step = False
        for combo_index, combo in enumerate(combinations):
            variant_id = step_id if combo is None else f"{step_id}[{combo_index + 1}]"
            variant_label = _variant_label(label, combo)
            step_context = context if combo is None else {**context, "matrix": combo}
            condition, condition_met, condition_error = _condition_state(step, step_context)
            _emit(observer, "step_start", {
                "index": position + 1,
                "id": variant_id,
                "stage": stage,
                "command": command,
                "label": variant_label,
                "matrix": combo,
            })
            if condition_error is not None:
                result_dict = _synthetic_result(
                    command,
                    ok=False,
                    error=f"Invalid condition: {condition_error}",
                    values={},
                )
                entry = _base_entry(
                    position=position,
                    step_id=variant_id,
                    stage=stage,
                    command=command,
                    label=variant_label,
                    values={},
                    attempts=0,
                    retries=retries,
                    timeout=step_timeout,
                    condition=condition,
                    condition_met=False,
                    skipped=False,
                    status="failed",
                    result=result_dict,
                    artifacts=[],
                )
                results.append(entry)
                matrix_results.append(entry)
                _record_context_result(context, position, variant_id, result_dict)
                logs.append({
                    "stage": stage,
                    "step_id": variant_id,
                    "level": "error",
                    "stream": "system",
                    "message": f"{variant_label} failed: invalid condition: {condition_error}",
                })
                _emit(observer, "step_complete", {"entry": entry})
                ok = False
                if stop_on_error and not bool(step.get("continue_on_error")):
                    stopped_early = True
                    stop_after_step = True
                    break
                continue
            if not condition_met:
                result_dict = _synthetic_result(command, ok=True, values={})
                entry = _base_entry(
                    position=position,
                    step_id=variant_id,
                    stage=stage,
                    command=command,
                    label=variant_label,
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
                )
                results.append(entry)
                matrix_results.append(entry)
                _record_context_result(context, position, variant_id, result_dict)
                logs.append({
                    "stage": stage,
                    "step_id": variant_id,
                    "level": "info",
                    "stream": "system",
                    "message": f"{variant_label} skipped: condition not met",
                })
                _emit(observer, "step_complete", {"entry": entry})
                continue
            values = resolve_templates(step.get("values", {}), step_context)
            result, attempt = await _run_with_retries(
                runner_fn,
                step,
                values,
                timeout=step_timeout,
                retries=retries,
                entries=entries,
            )
            result_dict = result.as_dict()
            _record_context_result(context, position, variant_id, result_dict)
            step_artifacts = _collect_artifacts(
                step.get("artifacts"),
                step_context,
                step_id=variant_id,
                stage=stage,
                collected=artifacts,
                name_suffix="" if combo is None else f"-{combo_index + 1}",
            )
            status = "passed" if result.ok else "failed"
            entry = _base_entry(
                position=position,
                step_id=variant_id,
                stage=stage,
                command=command,
                label=variant_label,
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
            )
            results.append(entry)
            matrix_results.append(entry)
            _step_logs(logs, stage=stage, step_id=variant_id, label=variant_label, result=result)
            _emit(observer, "step_complete", {"entry": entry})
            if not result.ok:
                ok = False
                if stop_on_error and not bool(step.get("continue_on_error")):
                    stopped_early = True
                    stop_after_step = True
                    break
        if has_matrix and matrix_results:
            step_map = context.setdefault("steps", {})
            if isinstance(step_map, dict):
                step_map[step_id] = [entry["result"] for entry in matrix_results]
        if stop_after_step:
            break

    result_payload = {
        "run_id": uuid.uuid4().hex[:12],
        "pipeline": {
            "id": pipeline.get("id"),
            "name": pipeline.get("name"),
            "description": pipeline.get("description", ""),
        },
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
    _emit(observer, "complete", {"result": result_payload})
    return result_payload


__all__: list[str] = [
    "MAX_ARTIFACT_BYTES",
    "execute_pipeline",
    "lookup",
    "render_string",
    "resolve_templates",
]
