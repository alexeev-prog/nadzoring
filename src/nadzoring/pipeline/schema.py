"""Validation and normalisation of pipeline definitions."""

from __future__ import annotations

import itertools
import math
import re
from typing import Any

from nadzoring._native import RUNTIMES
from nadzoring.pipeline.conditions import validate_condition

PIPELINE_VERSION: int = 1
MAX_PIPELINES: int = 100
MAX_STEPS: int = 50
MAX_STAGES: int = 20
MAX_INPUTS: int = 50
MAX_ARTIFACTS_PER_STEP: int = 10
NAME_LIMIT: int = 100
DESCRIPTION_LIMIT: int = 500
STAGE_NAME_LIMIT: int = 64
STEP_LABEL_LIMIT: int = 120
CONDITION_LIMIT: int = 1000
MAX_RETRIES: int = 5
MAX_TIMEOUT: float = 600.0
MAX_MATRIX_AXES: int = 8
MAX_MATRIX_VALUES: int = 50
MAX_MATRIX_EXPANSIONS: int = 100
_JSON_DEPTH_LIMIT: int = 10
_CONTROL_CHAR_LIMIT: int = 32
_NAME_FIELD: str = "name"

_STEP_ID_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,63}$")
_INPUT_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,63}$")
_ARTIFACT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _validate_values(value: Any, field: str) -> dict[str, Any]:
    """Validate a step's values mapping."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise TypeError(f"{field} must be an object")
    return dict(value)


def _pipeline_runtime(raw: Any) -> str:
    """Validate and normalise the optional pipeline-wide runtime."""
    if raw is None:
        return "auto"
    if not isinstance(raw, str):
        raise TypeError("'runtime' must be a string")
    value = raw.strip().lower()
    if not value:
        return "auto"
    if value not in RUNTIMES:
        options = ", ".join(RUNTIMES)
        raise ValueError(f"'runtime' must be one of: {options}")
    return value


def _step_runtime(raw: Any, position: int) -> str | None:
    """Validate an optional per-step runtime override; ``None`` means inherit."""
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise TypeError(f"Step {position} runtime must be a string")
    value = raw.strip().lower()
    if not value:
        return None
    if value not in RUNTIMES:
        options = ", ".join(RUNTIMES)
        raise ValueError(f"Step {position} runtime must be one of: {options}")
    return value


def _validate_step_keys(entry: dict[str, Any], values: dict[str, Any], position: int) -> None:
    """Reject step values that do not name a visible command parameter."""
    allowed = {str(param[_NAME_FIELD]) for param in entry["params"] if not param["hidden"]}
    for key in values:
        if key not in allowed:
            raise ValueError(f"Step {position} has an unknown parameter: {key}")


def _step_retries(raw: dict[str, Any], position: int) -> int:
    """Validate the optional retry count for one step."""
    value = raw.get("retries", 0)
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_RETRIES:
        raise ValueError(f"Step {position} retries must be an integer from 0 to {MAX_RETRIES}")
    return value


def _optional_timeout(raw: dict[str, Any], label: str) -> float | None:
    """Validate an optional timeout field in seconds."""
    value = raw.get("timeout")
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int | float) or not 0 < float(value) <= MAX_TIMEOUT:
        raise ValueError(f"{label} timeout must be a number from 0 to {MAX_TIMEOUT:g} seconds")
    return float(value)


def _json_value(value: Any, field: str, *, depth: int = 0) -> Any:
    """Validate and copy a JSON-compatible value."""
    if depth > _JSON_DEPTH_LIMIT:
        raise ValueError(f"{field} exceeds the maximum nesting depth")
    if value is None or isinstance(value, str | int | bool):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{field} must contain finite numbers")
        return value
    if isinstance(value, list | tuple):
        return [_json_value(item, field, depth=depth + 1) for item in value]
    if isinstance(value, dict):
        copied: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"{field} keys must be strings")
            copied[key] = _json_value(item, field, depth=depth + 1)
        return copied
    raise TypeError(f"{field} must contain JSON-compatible values")


def _normalise_mapping(value: Any, label: str) -> dict[str, Any]:
    """Validate inputs or variables mappings."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise TypeError(f"{label} must be an object")
    if len(value) > MAX_INPUTS:
        raise ValueError(f"{label} supports at most {MAX_INPUTS} entries")
    result: dict[str, Any] = {}
    for key, item in value.items():
        if not isinstance(key, str) or not _INPUT_KEY_RE.fullmatch(key):
            raise ValueError(f"Invalid {label} key: {key}")
        result[key] = _json_value(item, f"{label}.{key}")
    return result


def _normalise_stage(raw: Any, position: int) -> dict[str, str]:
    """Validate a stage metadata entry."""
    if not isinstance(raw, dict):
        raise TypeError(f"Stage {position} must be an object")
    name = raw.get(_NAME_FIELD)
    if not isinstance(name, str) or not name.strip():
        raise ValueError(f"Stage {position} name is required")
    name = name.strip()
    if len(name) > STAGE_NAME_LIMIT:
        raise ValueError(f"Stage {position} name exceeds {STAGE_NAME_LIMIT} characters")
    if any(ord(character) < _CONTROL_CHAR_LIMIT for character in name):
        raise ValueError(f"Stage {position} name contains control characters")
    description = raw.get("description")
    if description is None:
        description = ""
    if not isinstance(description, str):
        raise TypeError(f"Stage {position} description must be a string")
    description = description.strip()
    if len(description) > DESCRIPTION_LIMIT:
        raise ValueError(f"Stage {position} description exceeds {DESCRIPTION_LIMIT} characters")
    return {_NAME_FIELD: name, "description": description}


def _stage_metadata(raw_stages: Any) -> list[dict[str, str]]:
    """Validate metadata-only stage entries, preserving order."""
    if not isinstance(raw_stages, list):
        raise TypeError("'stages' must be a list")
    if len(raw_stages) > MAX_STAGES:
        raise ValueError(f"Pipeline supports at most {MAX_STAGES} stages")
    stages: list[dict[str, str]] = []
    seen: set[str] = set()
    for position, raw in enumerate(raw_stages, start=1):
        stage = _normalise_stage(raw, position)
        stage_name = stage[_NAME_FIELD]
        if stage_name in seen:
            raise ValueError(f"Duplicate stage name: {stage_name}")
        seen.add(stage_name)
        stages.append(stage)
    return stages


def _flatten_nested_stages(
    raw_stages: list[Any],
    raw_steps: Any,
) -> tuple[list[dict[str, str]], list[Any]]:
    """Flatten nested stages into stage metadata and step payloads."""
    if raw_steps not in (None, []):
        raise ValueError("Provide either 'steps' or nested 'stages', not both")
    stages: list[dict[str, str]] = []
    flattened: list[Any] = []
    seen: set[str] = set()
    for position, raw_stage in enumerate(raw_stages, start=1):
        if not isinstance(raw_stage, dict):
            raise TypeError(f"Stage {position} must be an object")
        stage = _normalise_stage(raw_stage, position)
        stage_name = stage[_NAME_FIELD]
        if stage_name in seen:
            raise ValueError(f"Duplicate stage name: {stage_name}")
        seen.add(stage_name)
        stages.append(stage)
        stage_steps = raw_stage.get("steps")
        if not isinstance(stage_steps, list) or not stage_steps:
            raise ValueError(f"Stage '{stage_name}' requires a non-empty 'steps' list")
        for raw_step in stage_steps:
            if isinstance(raw_step, dict):
                declared = raw_step.get("stage")
                if declared not in {None, "", stage_name}:
                    raise ValueError(f"Step stage '{declared}' conflicts with enclosing stage '{stage_name}'")
                flattened.append({**raw_step, "stage": stage_name})
            else:
                flattened.append(raw_step)
    return stages, flattened


def _derived_stages(raw_steps: list[Any], default_stage: str) -> list[dict[str, str]]:
    """Derive stage metadata in first-appearance order from flat steps."""
    stages: list[dict[str, str]] = []
    seen: set[str] = set()
    for raw in raw_steps:
        raw_stage = raw.get("stage") if isinstance(raw, dict) else None
        stage_name = raw_stage or default_stage
        if not isinstance(stage_name, str):
            raise TypeError("Step stage must be a string")
        stripped = stage_name.strip()
        if not stripped:
            stripped = default_stage
        stage = _normalise_stage({_NAME_FIELD: stripped}, len(stages) + 1)
        stage_name = stage[_NAME_FIELD]
        if stage_name not in seen:
            stages.append(stage)
            seen.add(stage_name)
    if len(stages) > MAX_STAGES:
        raise ValueError(f"Pipeline supports at most {MAX_STAGES} stages")
    return stages


def _normalise_artifacts(raw_artifacts: Any, position: int, seen_names: set[str]) -> list[dict[str, Any]]:
    """Validate artifact capture declarations for one step."""
    if raw_artifacts is None:
        return []
    if not isinstance(raw_artifacts, list):
        raise TypeError(f"Step {position} artifacts must be a list")
    if len(raw_artifacts) > MAX_ARTIFACTS_PER_STEP:
        raise ValueError(f"Step {position} supports at most {MAX_ARTIFACTS_PER_STEP} artifacts")
    artifacts: list[dict[str, Any]] = []
    for item in raw_artifacts:
        if not isinstance(item, dict):
            raise TypeError(f"Step {position} artifact must be an object")
        name = item.get(_NAME_FIELD)
        if not isinstance(name, str) or not _ARTIFACT_NAME_RE.fullmatch(name) or ".." in name:
            raise ValueError(f"Step {position} has an invalid artifact name: {name}")
        if name in seen_names:
            raise ValueError(f"Duplicate artifact name: {name}")
        seen_names.add(name)
        content = _json_value(item.get("content", ""), f"Step {position} artifact {name}")
        artifacts.append({_NAME_FIELD: name, "content": content})
    return artifacts


def _step_id(raw: dict[str, Any], position: int, seen: set[str]) -> str:
    """Validate or generate a unique step identifier."""
    value = raw.get("id")
    if not value:
        result = f"step_{position}"
    elif not isinstance(value, str):
        raise TypeError(f"Step {position} id must be a string")
    else:
        result = value.strip()
        if not _STEP_ID_RE.fullmatch(result):
            raise ValueError(f"Step {position} has an invalid id: {value}")
    if result in seen:
        raise ValueError(f"Duplicate step id: {result}")
    seen.add(result)
    return result


def _step_condition(raw: dict[str, Any], position: int) -> str | None:
    """Validate an optional step condition expression."""
    value = raw.get("condition")
    if value is None:
        return None
    if not isinstance(value, str):
        raise TypeError(f"Step {position} condition must be a string")
    condition = value.strip()
    if not condition:
        return None
    if len(condition) > CONDITION_LIMIT:
        raise ValueError(f"Step {position} condition exceeds {CONDITION_LIMIT} characters")
    try:
        validate_condition(condition)
    except ValueError as exc:
        raise ValueError(f"Step {position} condition is invalid: {exc}") from exc
    return condition


def _step_stage(
    raw: dict[str, Any],
    position: int,
    stages: list[dict[str, str]],
    default_stage: str,
) -> str:
    """Resolve and validate a step's stage name."""
    value = raw.get("stage")
    if not value:
        return default_stage
    if not isinstance(value, str):
        raise TypeError(f"Step {position} stage must be a string")
    stage = value.strip()
    if not stage:
        return default_stage
    _normalise_stage({_NAME_FIELD: stage}, position)
    if stage not in {item[_NAME_FIELD] for item in stages}:
        raise ValueError(f"Step {position} references an unknown stage: {stage}")
    return stage


def _matrix_axis_values(key: Any, values: Any, position: int) -> list[Any]:
    """Validate one matrix axis and its scalar values."""
    if not isinstance(key, str) or not _INPUT_KEY_RE.fullmatch(key):
        raise ValueError(f"Step {position} matrix has an invalid axis: {key}")
    if not isinstance(values, list):
        raise TypeError(f"Step {position} matrix axis {key} must be a list")
    if not values:
        raise ValueError(f"Step {position} matrix axis {key} must not be empty")
    if len(values) > MAX_MATRIX_VALUES:
        raise ValueError(f"Step {position} matrix axis {key} supports at most {MAX_MATRIX_VALUES} values")
    cleaned: list[Any] = []
    for item in values:
        if _is_matrix_scalar(item):
            cleaned.append(item)
        else:
            raise TypeError(f"Step {position} matrix axis {key} values must be scalar")
    return cleaned


def _is_matrix_scalar(item: Any) -> bool:
    """Return whether a matrix value is a finite scalar."""
    if item is None or isinstance(item, str | int | bool):
        return True
    return isinstance(item, float) and math.isfinite(item)


def matrix_combinations(step: dict[str, Any]) -> list[dict[str, Any] | None]:
    """Return expanded matrix combinations for a step, or ``[None]`` without one."""
    raw = step.get("matrix")
    if not isinstance(raw, dict) or not raw:
        return [None]
    axes: list[str] = []
    values: list[list[Any]] = []
    for key, items in raw.items():
        if not isinstance(items, list) or not items:
            return [None]
        axes.append(str(key))
        values.append(items)
    return [dict(zip(axes, combo, strict=True)) for combo in itertools.product(*values)]


def _normalise_matrix(raw: Any, position: int) -> dict[str, list[Any]]:
    """Validate a step matrix mapping axes to scalar value lists."""
    if raw is None or (isinstance(raw, dict) and not raw):
        return {}
    if not isinstance(raw, dict):
        raise TypeError(f"Step {position} matrix must be an object")
    if len(raw) > MAX_MATRIX_AXES:
        raise ValueError(f"Step {position} matrix supports at most {MAX_MATRIX_AXES} axes")
    result: dict[str, list[Any]] = {}
    expansions = 1
    for key, values in raw.items():
        cleaned = _matrix_axis_values(key, values, position)
        result[key] = cleaned
        expansions *= len(cleaned)
        if expansions > MAX_MATRIX_EXPANSIONS:
            raise ValueError(f"Step {position} matrix expands to more than {MAX_MATRIX_EXPANSIONS} combinations")
    return result


def _normalise_step(
    raw: Any,
    position: int,
    index: dict[str, dict[str, Any]],
    stages: list[dict[str, str]],
    default_stage: str,
    *,
    seen_ids: set[str],
    seen_artifacts: set[str],
) -> dict[str, Any]:
    """Validate and normalise one pipeline step."""
    if not isinstance(raw, dict):
        raise TypeError(f"Step {position} must be an object")
    command = raw.get("command")
    if not isinstance(command, str) or command not in index:
        raise ValueError(f"Step {position} references an unknown command: {command}")
    values = _validate_values(raw.get("values"), f"Step {position} values")
    values = _json_value(values, f"Step {position} values")
    _validate_step_keys(index[command], values, position)
    continue_on_error = raw.get("continue_on_error")
    if continue_on_error is None:
        continue_on_error = False
    if not isinstance(continue_on_error, bool):
        raise TypeError(f"Step {position} continue_on_error must be a boolean")
    step: dict[str, Any] = {
        "id": _step_id(raw, position, seen_ids),
        "stage": _step_stage(raw, position, stages, default_stage),
        "command": command,
        "values": values,
        "label": str(raw.get("label") or "").strip()[:STEP_LABEL_LIMIT],
        "retries": _step_retries(raw, position),
        "timeout": _optional_timeout(raw, f"Step {position}"),
        "condition": _step_condition(raw, position),
        "continue_on_error": continue_on_error,
        "artifacts": _normalise_artifacts(raw.get("artifacts"), position, seen_artifacts),
    }
    runtime = _step_runtime(raw.get("runtime"), position)
    if runtime is not None:
        step["runtime"] = runtime
    matrix = _normalise_matrix(raw.get("matrix"), position)
    if matrix:
        step["matrix"] = matrix
    return step


def _normalise_stages_and_steps(
    payload: dict[str, Any],
    index: dict[str, dict[str, Any]],
    *,
    max_steps: int,
) -> tuple[list[dict[str, str]], list[dict[str, Any]]]:
    """Normalise stage metadata and flat step definitions."""
    raw_stages = payload.get("stages")
    raw_steps = payload.get("steps")
    stages: list[dict[str, str]] = []
    if raw_stages is not None:
        if not isinstance(raw_stages, list):
            raise TypeError("'stages' must be a list")
        if len(raw_stages) > MAX_STAGES:
            raise ValueError(f"Pipeline supports at most {MAX_STAGES} stages")
        nested = any(isinstance(item, dict) and "steps" in item for item in raw_stages)
        if nested:
            stages, raw_steps = _flatten_nested_stages(raw_stages, raw_steps)
        elif raw_stages:
            stages = _stage_metadata(raw_stages)

    if not isinstance(raw_steps, list) or not raw_steps:
        raise ValueError("Pipeline requires a non-empty 'steps' list")
    if len(raw_steps) > max_steps:
        raise ValueError(f"Pipeline supports at most {max_steps} steps")
    if not stages:
        stages = _derived_stages(raw_steps, "main")
    default_stage = stages[0][_NAME_FIELD]

    seen_ids: set[str] = set()
    seen_artifacts: set[str] = set()
    steps = [
        _normalise_step(
            raw,
            position,
            index,
            stages,
            default_stage,
            seen_ids=seen_ids,
            seen_artifacts=seen_artifacts,
        )
        for position, raw in enumerate(raw_steps, start=1)
    ]
    return stages, steps


def normalise_pipeline(
    payload: dict[str, Any],
    index: dict[str, dict[str, Any]],
    *,
    max_steps: int = MAX_STEPS,
) -> dict[str, Any]:
    """Validate user-supplied pipeline fields.

    Args:
        payload: User-supplied pipeline mapping, either flat ``steps`` or nested
            ``stages`` with ``steps``.
        index: Catalog entries keyed by command id.
        max_steps: Maximum permitted step count.

    Returns:
        Normalised pipeline fields ready for storage.

    Raises:
        TypeError: When a field has an invalid container or scalar type.
        ValueError: When validation fails.
    """
    if not isinstance(payload, dict):
        raise TypeError("Pipeline payload must be an object")
    version = payload.get("version", PIPELINE_VERSION)
    if isinstance(version, bool) or version not in {PIPELINE_VERSION, str(PIPELINE_VERSION)}:
        raise ValueError(f"Unsupported pipeline version: {version!r}")
    name = str(payload.get(_NAME_FIELD) or "").strip()
    if not name:
        raise ValueError("Pipeline name is required")
    if len(name) > NAME_LIMIT:
        raise ValueError(f"Pipeline name exceeds {NAME_LIMIT} characters")
    description = str(payload.get("description") or "").strip()
    if len(description) > DESCRIPTION_LIMIT:
        raise ValueError(f"Pipeline description exceeds {DESCRIPTION_LIMIT} characters")
    timeout = _optional_timeout(payload, "Pipeline")
    stop_on_error = payload.get("stop_on_error", True)
    if not isinstance(stop_on_error, bool):
        raise TypeError("'stop_on_error' must be a boolean")
    stages, steps = _normalise_stages_and_steps(payload, index, max_steps=max_steps)
    runtime = _pipeline_runtime(payload.get("runtime"))
    normalised: dict[str, Any] = {
        "version": PIPELINE_VERSION,
        _NAME_FIELD: name,
        "description": description,
        "stop_on_error": stop_on_error,
        "timeout": timeout,
        "inputs": _normalise_mapping(payload.get("inputs"), "inputs"),
        "variables": _normalise_mapping(payload.get("variables"), "variables"),
        "stages": stages,
        "steps": steps,
    }
    if runtime != "auto":
        normalised["runtime"] = runtime
    return normalised


def _export_step(step: dict[str, Any]) -> dict[str, Any]:
    """Convert a stored step into a clean config-file step."""
    result: dict[str, Any] = {
        "id": step.get("id", ""),
        "label": step.get("label", ""),
        "command": step.get("command", ""),
        "values": step.get("values", {}),
        "retries": step.get("retries", 0),
        "timeout": step.get("timeout"),
        "continue_on_error": bool(step.get("continue_on_error")),
    }
    if step.get("condition"):
        result["condition"] = step["condition"]
    if step.get("artifacts"):
        result["artifacts"] = step["artifacts"]
    if step.get("matrix"):
        result["matrix"] = step["matrix"]
    if step.get("runtime") in RUNTIMES:
        result["runtime"] = step["runtime"]
    return result


def export_pipeline_document(pipeline: dict[str, Any]) -> dict[str, Any]:
    """Build a portable configuration document from a stored pipeline.

    Args:
        pipeline: Stored or normalised pipeline mapping.

    Returns:
        Versioned configuration document with nested ``stages``.
    """
    steps = list(pipeline.get("steps") or [])
    stages_raw = pipeline.get("stages")
    stage_meta: list[dict[str, str]] = []
    if isinstance(stages_raw, list):
        stage_meta.extend({
            _NAME_FIELD: item[_NAME_FIELD],
            "description": str(item.get("description") or ""),
        } for item in stages_raw if isinstance(item, dict) and isinstance(item.get(_NAME_FIELD), str))
    known = {item[_NAME_FIELD] for item in stage_meta}
    for step in steps:
        if not isinstance(step, dict):
            continue
        stage_name = str(step.get("stage") or "main")
        if stage_name not in known:
            stage_meta.append({_NAME_FIELD: stage_name, "description": ""})
            known.add(stage_name)
    steps_by_stage: dict[str, list[dict[str, Any]]] = {}
    for step in steps:
        if not isinstance(step, dict):
            continue
        stage_name = str(step.get("stage") or "main")
        steps_by_stage.setdefault(stage_name, []).append(_export_step(step))
    grouped: list[dict[str, Any]] = [
        {
            _NAME_FIELD: stage[_NAME_FIELD],
            "description": stage["description"],
            "steps": steps_by_stage.get(stage[_NAME_FIELD], []),
        }
        for stage in stage_meta
    ]
    document: dict[str, Any] = {
        "version": PIPELINE_VERSION,
        _NAME_FIELD: pipeline.get(_NAME_FIELD, ""),
        "description": pipeline.get("description", ""),
        "stop_on_error": bool(pipeline.get("stop_on_error", True)),
        "timeout": pipeline.get("timeout"),
        "inputs": pipeline.get("inputs", {}),
        "variables": pipeline.get("variables", {}),
        "stages": grouped,
    }
    stored_runtime = pipeline.get("runtime")
    if isinstance(stored_runtime, str) and stored_runtime in RUNTIMES and stored_runtime != "auto":
        document["runtime"] = stored_runtime
    return document
