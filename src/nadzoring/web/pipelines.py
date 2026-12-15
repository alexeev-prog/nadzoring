"""Persistent pipelines and sequential command chains."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable
from pathlib import Path
from time import perf_counter
from typing import Any

from nadzoring.config import default_history_path
from nadzoring.history import utc_now
from nadzoring.logger import get_logger
from nadzoring.web.catalog import catalog_index
from nadzoring.web.runner import CommandResult, run_command
from nadzoring.web.storage import atomic_write_json

logger = get_logger(__name__)

_MAX_PIPELINES: int = 100
_MAX_STEPS: int = 50
_NAME_LIMIT: int = 100
_DESCRIPTION_LIMIT: int = 500
_MAX_RETRIES: int = 5
_MAX_TIMEOUT: float = 600.0
_TEMPLATE = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")


def pipelines_path(path: str | Path | None = None) -> Path:
    """Resolve the pipelines store path.

    Args:
        path: Explicit path or ``None`` for the default state directory.

    Returns:
        Path to ``pipelines.json``.
    """
    if path is not None:
        return Path(path).expanduser()
    return default_history_path().parent / "pipelines.json"


def _load_json(path: Path) -> list[dict[str, Any]]:
    """Read pipelines, returning an empty list for missing or invalid files."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        logger.warning("Cannot read pipelines %s: %s", path, exc)
        return []
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, dict) and isinstance(item.get("id"), str)]


def load_pipelines(path: str | Path | None = None) -> list[dict[str, Any]]:
    """Load all pipelines.

    Args:
        path: Explicit store path or ``None``.

    Returns:
        List of pipeline dictionaries.
    """
    return _load_json(pipelines_path(path))


def save_pipelines(pipelines: list[dict[str, Any]], path: str | Path | None = None) -> Path:
    """Persist the pipeline list.

    Args:
        pipelines: Pipelines to write.
        path: Explicit store path or ``None``.

    Returns:
        Path that was written.
    """
    return atomic_write_json(pipelines_path(path), pipelines)


def _validate_values(value: Any, field: str) -> dict[str, Any]:
    """Validate a step's values mapping."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise TypeError(f"{field} must be an object")
    return dict(value)


def _validate_step_keys(entry: dict[str, Any], values: dict[str, Any], position: int) -> None:
    """Reject step values that do not name a visible command parameter."""
    allowed = {str(param["name"]) for param in entry["params"] if not param["hidden"]}
    for key in values:
        if key not in allowed:
            raise ValueError(f"Step {position} has an unknown parameter: {key}")


def _step_retries(raw: dict[str, Any], position: int) -> int:
    """Validate the optional retry count for one step."""
    value = raw.get("retries", 0)
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _MAX_RETRIES:
        raise ValueError(f"Step {position} retries must be an integer from 0 to {_MAX_RETRIES}")
    return value


def _optional_timeout(raw: dict[str, Any], label: str) -> float | None:
    """Validate an optional timeout field in seconds."""
    value = raw.get("timeout")
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int | float) or not 0 < float(value) <= _MAX_TIMEOUT:
        raise ValueError(f"{label} timeout must be a number from 0 to {_MAX_TIMEOUT:g} seconds")
    return float(value)


def _normalise_steps(raw_steps: Any, index: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Validate and normalise pipeline steps against the catalog."""
    if not isinstance(raw_steps, list) or not raw_steps:
        raise ValueError("Pipeline requires a non-empty 'steps' list")
    if len(raw_steps) > _MAX_STEPS:
        raise ValueError(f"Pipeline supports at most {_MAX_STEPS} steps")
    steps: list[dict[str, Any]] = []
    for position, raw in enumerate(raw_steps, start=1):
        if not isinstance(raw, dict):
            raise TypeError(f"Step {position} must be an object")
        command = raw.get("command")
        if not isinstance(command, str) or command not in index:
            raise ValueError(f"Step {position} references an unknown command: {command}")
        values = _validate_values(raw.get("values"), f"Step {position} values")
        _validate_step_keys(index[command], values, position)
        steps.append({
            "command": command,
            "values": values,
            "label": str(raw.get("label") or "").strip()[:120],
            "retries": _step_retries(raw, position),
            "timeout": _optional_timeout(raw, f"Step {position}"),
        })
    return steps


def _normalise_pipeline(
    payload: dict[str, Any],
    index: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Validate user-supplied pipeline fields."""
    name = str(payload.get("name") or "").strip()
    if not name:
        raise ValueError("Pipeline name is required")
    if len(name) > _NAME_LIMIT:
        raise ValueError(f"Pipeline name exceeds {_NAME_LIMIT} characters")
    description = str(payload.get("description") or "").strip()
    if len(description) > _DESCRIPTION_LIMIT:
        raise ValueError(f"Pipeline description exceeds {_DESCRIPTION_LIMIT} characters")
    timeout = _optional_timeout(payload, "Pipeline")
    return {
        "name": name,
        "description": description,
        "stop_on_error": bool(payload.get("stop_on_error", True)),
        "timeout": timeout,
        "steps": _normalise_steps(payload.get("steps"), index),
    }


def create_pipeline(
    payload: dict[str, Any],
    *,
    entries: list[dict[str, Any]] | None = None,
    path: str | Path | None = None,
) -> dict[str, Any]:
    """Create and persist a pipeline.

    Args:
        payload: User-supplied ``name``, ``description``, ``stop_on_error`` and
            ``steps``.
        entries: Optional catalog entries for step validation.
        path: Optional store path.

    Returns:
        The stored pipeline.

    Raises:
        ValueError: When validation fails or the store is full.
    """
    if not isinstance(payload, dict):
        raise TypeError("Pipeline payload must be an object")
    pipelines = load_pipelines(path)
    if len(pipelines) >= _MAX_PIPELINES:
        raise ValueError(f"Pipeline limit of {_MAX_PIPELINES} reached")
    index = catalog_index(entries)
    normalised = _normalise_pipeline(payload, index)
    now = utc_now()
    pipeline = {
        "id": uuid.uuid4().hex[:12],
        "name": normalised["name"],
        "description": normalised["description"],
        "stop_on_error": normalised["stop_on_error"],
        "timeout": normalised["timeout"],
        "steps": normalised["steps"],
        "created": now,
        "updated": now,
    }
    pipelines.append(pipeline)
    save_pipelines(pipelines, path)
    return pipeline


def update_pipeline(
    pipeline_id: str,
    payload: dict[str, Any],
    *,
    entries: list[dict[str, Any]] | None = None,
    path: str | Path | None = None,
) -> dict[str, Any] | None:
    """Update an existing pipeline.

    Args:
        pipeline_id: Pipeline identifier.
        payload: Replacement fields.
        entries: Optional catalog entries for validation.
        path: Optional store path.

    Returns:
        Updated pipeline, or ``None`` when not found.

    Raises:
        ValueError: When validation fails.
    """
    if not isinstance(payload, dict):
        raise TypeError("Pipeline payload must be an object")
    pipelines = load_pipelines(path)
    target = next((item for item in pipelines if item.get("id") == pipeline_id), None)
    if target is None:
        return None
    normalised = _normalise_pipeline(payload, catalog_index(entries))
    target.update(normalised)
    target["updated"] = utc_now()
    save_pipelines(pipelines, path)
    return target


def delete_pipeline(pipeline_id: str, *, path: str | Path | None = None) -> bool:
    """Delete a pipeline by id.

    Args:
        pipeline_id: Pipeline identifier.
        path: Optional store path.

    Returns:
        ``True`` when a record was removed.
    """
    pipelines = load_pipelines(path)
    remaining = [item for item in pipelines if item.get("id") != pipeline_id]
    if len(remaining) == len(pipelines):
        return False
    save_pipelines(remaining, path)
    return True


def _lookup(context: Any, raw_path: str) -> Any:
    """Resolve a dotted/indexed path inside a template context."""
    parts = [part for part in raw_path.replace("[", ".").replace("]", "").split(".") if part]
    current = context
    for part in parts:
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            return None
    return current


def _render_string(text: str, context: dict[str, Any]) -> str:
    """Replace ``{{path}}`` placeholders in one string."""

    def replacement(match: re.Match[str]) -> str:
        value = _lookup(context, match.group(1))
        return "" if value is None else str(value)

    return _TEMPLATE.sub(replacement, text)


def resolve_templates(value: Any, context: dict[str, Any]) -> Any:
    """Resolve template placeholders recursively in step values.

    Templates use ``{{steps.0.data.0.hostname}}`` syntax, where ``steps`` is
    the list of previous step results (each with ``data``, ``stdout``,
    ``stderr`` and ``exit_code``).

    Args:
        value: String, list, dict or scalar form value.
        context: Template context containing previous step results.

    Returns:
        Value with placeholders replaced by string representations.
    """
    if isinstance(value, str):
        return _render_string(value, context)
    if isinstance(value, list):
        return [resolve_templates(item, context) for item in value]
    if isinstance(value, dict):
        return {key: resolve_templates(item, context) for key, item in value.items()}
    return value


async def execute_pipeline(
    pipeline: dict[str, Any],
    *,
    entries: list[dict[str, Any]] | None = None,
    timeout: float | None = None,
    runner: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Execute a pipeline sequentially with optional template chaining.

    Args:
        pipeline: Stored pipeline dictionary.
        entries: Optional catalog entries passed to the runner.
        timeout: Per-step timeout in seconds.
        runner: Async callable replacing :func:`run_command` in tests.

    Returns:
        Result with ``ok``, ``steps`` and total ``duration_ms``.
    """
    runner_fn = runner or run_command
    start = perf_counter()
    results: list[dict[str, Any]] = []
    context: dict[str, Any] = {"steps": []}
    ok = True
    steps = pipeline.get("steps", [])
    stop_on_error = bool(pipeline.get("stop_on_error", True))

    stopped_early = False
    for position, step in enumerate(steps):
        values = resolve_templates(step.get("values", {}), context)
        retries = int(step.get("retries") or 0)
        step_timeout = step.get("timeout") or pipeline.get("timeout") or timeout
        attempt = 1
        result: CommandResult = await runner_fn(
            step["command"],
            values,
            timeout=step_timeout,
            entries=entries,
        )
        while not result.ok and attempt <= retries:
            attempt += 1
            result = await runner_fn(
                step["command"],
                values,
                timeout=step_timeout,
                entries=entries,
            )
        step_result = {
            "index": position,
            "command": step["command"],
            "label": step.get("label") or step["command"],
            "values": values,
            "attempts": attempt,
            "retries": retries,
            "timeout": step_timeout,
            "result": result.as_dict(),
        }
        results.append(step_result)
        context["steps"].append(result.as_dict())
        if not result.ok:
            ok = False
            if stop_on_error:
                stopped_early = True
                break

    return {
        "pipeline": {"id": pipeline.get("id"), "name": pipeline.get("name")},
        "ok": ok,
        "steps": results,
        "stopped_early": stopped_early,
        "duration_ms": round((perf_counter() - start) * 1000, 2),
    }
