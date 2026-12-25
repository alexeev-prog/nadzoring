"""Convert portable Nadzoring pipelines to GitHub Actions and GitLab CI/CD."""

from __future__ import annotations

import json
import math
import re
import shlex
from typing import Any

from nadzoring._native import RUNTIMES, dispatch
from nadzoring.pipeline.schema import matrix_combinations as _matrix_combinations
from nadzoring.utils.yaml_compat import safe_dump

SUPPORTED_CI_TARGETS: tuple[str, ...] = ("github", "gitlab")
_IGNORED_PARAMS: frozenset[str] = frozenset({
    "watch",
    "output",
    "save",
    "no_color",
    "proxy",
    "quiet",
    "verbose",
})
_SLUG_RE = re.compile(r"[^a-zA-Z0-9_-]+")
_ENV_RE = re.compile(r"[^A-Za-z0-9_]+")
_MATRIX_RE = re.compile(r"\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}")
_TEMPLATE_RE = re.compile(r"\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}")
_SHELL_VAR_RE = re.compile(r"\$\{NADZORING_[A-Z0-9_]+\}")


def _slug_python(value: str, fallback: str = "stage") -> str:
    """Return a safe identifier with the pure-Python fallback."""
    cleaned = _SLUG_RE.sub("-", value.strip().lower()).strip("-_")
    if cleaned and cleaned[0].isdigit():
        cleaned = f"stage-{cleaned}"
    return cleaned[:48] or fallback


def _slug(value: str, fallback: str = "stage") -> str:
    """Return a lowercase identifier safe for YAML job keys and filenames."""
    return dispatch("slugify", _slug_python, value, fallback)


def _env_key_python(prefix: str, key: str) -> str:
    """Return an environment variable name with the pure-Python fallback."""
    cleaned = _ENV_RE.sub("_", key.strip()).strip("_").upper()
    return f"{prefix}_{cleaned or 'VALUE'}"


def _env_key(prefix: str, key: str) -> str:
    """Return a stable environment variable name for an input or variable."""
    return dispatch("env_key", _env_key_python, prefix, key)


def _cli_text(value: Any) -> str:
    """Render a pipeline value as a CLI or environment string."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, int | float):
        return str(value)
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def _apply_matrix(value: Any, combo: dict[str, Any] | None) -> Any:
    """Substitute ``{{matrix.<axis>}}`` placeholders recursively."""
    if combo is None:
        return value
    if isinstance(value, str):
        return _MATRIX_RE.sub(lambda match: str(combo.get(match.group(1), "")), value)
    if isinstance(value, list):
        return [_apply_matrix(item, combo) for item in value]
    if isinstance(value, dict):
        return {key: _apply_matrix(item, combo) for key, item in value.items()}
    return value


def _replace_templates(value: Any, warnings: set[str]) -> Any:
    """Convert input/variable templates to shell variables and record others."""
    if isinstance(value, str):
        def replace(match: re.Match[str]) -> str:
            expression = match.group(1)
            namespace, _, name = expression.partition(".")
            if name and namespace == "inputs":
                return "${" + _env_key("NADZORING_INPUT", name) + "}"
            if name and namespace == "variables":
                return "${" + _env_key("NADZORING_VAR", name) + "}"
            warnings.add(expression)
            return ""
        return _TEMPLATE_RE.sub(replace, value)
    if isinstance(value, list):
        return [_replace_templates(item, warnings) for item in value]
    if isinstance(value, dict):
        return {key: _replace_templates(item, warnings) for key, item in value.items()}
    return value


def _shlex_quote_python(value: str) -> str:
    """Quote a shell token with the pure-Python fallback."""
    return shlex.quote(value)


def _quote(value: str) -> str:
    """Quote a shell token using the native helper when available."""
    return dispatch("shlex_quote", _shlex_quote_python, value)


def _shell_value(value: Any) -> str:
    """Quote one argv element while keeping generated shell variables active."""
    text = _cli_text(value)
    if not _SHELL_VAR_RE.search(text):
        return _quote(text)
    pieces: list[str] = []
    position = 0
    for match in _SHELL_VAR_RE.finditer(text):
        if match.start() > position:
            pieces.append(_quote(text[position:match.start()]))
        pieces.append(f'"{match.group(0)}"')
        position = match.end()
    if position < len(text):
        pieces.append(_quote(text[position:]))
    return "".join(pieces)


def _pipeline_runtime(pipeline: dict[str, Any]) -> str:
    """Resolve the default Rust/Python runtime for a pipeline document."""
    raw = pipeline.get("runtime")
    candidate = raw.strip().lower() if isinstance(raw, str) and raw.strip() else "auto"
    return candidate if candidate in RUNTIMES else "auto"


def _step_runtime(step: dict[str, Any], default_runtime: str) -> str:
    """Resolve the Rust/Python runtime for one pipeline step."""
    raw = step.get("runtime")
    candidate = raw.strip().lower() if isinstance(raw, str) and raw.strip() else default_runtime
    return candidate if candidate in RUNTIMES else "auto"


def _flag_enabled(value: Any) -> bool:
    """Interpret a form value as an enabled CLI flag."""
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return _cli_text(value).strip().lower() not in {"", "0", "false", "off", "no"}


def _param_items(value: Any) -> list[Any]:
    """Return a pipeline parameter value as a list of items."""
    return value if isinstance(value, list) else [value]


def _append_param(argv: list[str], param: dict[str, Any], value: Any) -> None:
    """Append one Click parameter's converted tokens to an argv list."""
    name = str(param.get("name") or "")
    if param.get("kind") == "argument":
        for item in _param_items(value):
            if item is None or (isinstance(item, str) and not item):
                continue
            argv.append(_cli_text(item))
    elif param.get("is_flag"):
        if _flag_enabled(value):
            argv.append(str(param.get("long_opt") or f"--{name}"))
    else:
        for item in _param_items(value):
            if item is None or (isinstance(item, str) and not item):
                continue
            argv.extend([str(param.get("long_opt") or f"--{name}"), _cli_text(item)])


def _command_argv(
    step: dict[str, Any],
    values: dict[str, Any],
    index: dict[str, dict[str, Any]],
) -> list[str]:
    """Build safe argv tokens for a pipeline step using catalog metadata."""
    command_id = str(step.get("command") or "").strip()
    entry = index.get(command_id)
    if entry is None:
        raise ValueError(f"Unknown pipeline command: {command_id or '<empty>'}")
    argv = ["python", "-m", "nadzoring", *(str(part) for part in entry.get("path") or command_id.split())]
    for param in entry.get("params") or []:
        name = str(param.get("name") or "")
        if not name or param.get("hidden") or name in _IGNORED_PARAMS:
            continue
        _append_param(argv, param, values.get(name))
    if entry.get("supports_output"):
        argv.extend(["--output", "json"])
    if any(str(param.get("name")) == "no_color" for param in entry.get("params") or []):
        argv.append("--no-color")
    return argv


def _step_script(
    step: dict[str, Any],
    combo: dict[str, Any] | None,
    index: dict[str, dict[str, Any]],
    warnings: set[str],
    *,
    target: str,
    default_runtime: str = "auto",
) -> str:
    """Build one shell command (with optional retries and timeout) for a step."""
    raw_values = step.get("values") if isinstance(step.get("values"), dict) else {}
    values = _replace_templates(_apply_matrix(raw_values, combo), warnings)
    argv = _command_argv(step, values, index)
    runtime = _step_runtime(step, default_runtime)
    if runtime != "auto":
        argv = ["env", f"NADZORING_RUNTIME={runtime}", *argv]
    command = " ".join(_shell_value(token) for token in argv)
    timeout = step.get("timeout")
    if isinstance(timeout, int | float) and not isinstance(timeout, bool) and timeout > 0:
        command = f"timeout {timeout:g}s {command}"
    retries = step.get("retries")
    if isinstance(retries, int) and not isinstance(retries, bool) and retries > 0:
        command = (
            "attempt=0\n"
            f"until {command}; do\n"
            "  attempt=$((attempt + 1))\n"
            f'  if [ "$attempt" -gt {retries} ]; then\n'
            "    exit 1\n"
            "  fi\n"
            "  sleep 1\n"
            "done"
        )
    if step.get("continue_on_error") and target == "gitlab":
        command = f"(\n{command}\n) || true"
    if step.get("condition"):
        warnings.add(f"condition on step {step.get('id') or '?'} was not translated")
    return command


def _collect_stage_metadata(raw_stages: Any) -> list[dict[str, str]]:
    """Collect unique named stages from stored pipeline metadata."""
    metadata: list[dict[str, str]] = []
    seen: set[str] = set()
    if not isinstance(raw_stages, list):
        return metadata
    for item in raw_stages:
        if not (isinstance(item, dict) and isinstance(item.get("name"), str) and item["name"].strip()):
            continue
        name = item["name"].strip()
        if name in seen:
            continue
        seen.add(name)
        metadata.append({"name": name, "description": str(item.get("description") or "")})
    return metadata


def _stage_plan(pipeline: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract ordered stage metadata with their flat step mappings."""
    raw_stages = pipeline.get("stages")
    raw_steps = pipeline.get("steps")
    if isinstance(raw_stages, list) and any(
        isinstance(item, dict) and isinstance(item.get("steps"), list) for item in raw_stages
    ):
        plan: list[dict[str, Any]] = []
        for position, stage in enumerate(raw_stages, start=1):
            if not isinstance(stage, dict):
                continue
            name = str(stage.get("name") or f"Stage {position}").strip() or f"Stage {position}"
            steps = [item for item in stage.get("steps") or [] if isinstance(item, dict)]
            plan.append({
                "name": name,
                "description": str(stage.get("description") or ""),
                "steps": steps,
            })
        return plan
    metadata = _collect_stage_metadata(raw_stages)
    flat = [item for item in raw_steps or [] if isinstance(item, dict)] if isinstance(raw_steps, list) else []
    default_stage = metadata[0]["name"] if metadata else "main"
    known = {item["name"] for item in metadata}
    for step in flat:
        stage_name = str(step.get("stage") or default_stage)
        if stage_name not in known:
            metadata.append({"name": stage_name, "description": ""})
            known.add(stage_name)
    if not metadata:
        metadata.append({"name": "main", "description": ""})
    valid_steps = [step for step in flat if step.get("values") is None or isinstance(step.get("values"), dict)]
    return [
        {
            "name": item["name"],
            "description": item["description"],
            "steps": [step for step in valid_steps if str(step.get("stage") or default_stage) == item["name"]],
        }
        for item in metadata
    ]


def _unique_id(candidate: str, used: set[str], fallback: str) -> str:
    """Return a unique identifier within one workflow document."""
    base = candidate or fallback
    result = base
    counter = 2
    while result in used:
        result = f"{base}-{counter}"
        counter += 1
    used.add(result)
    return result


def _job_steps(
    stage: dict[str, Any],
    index: dict[str, dict[str, Any]],
    warnings: set[str],
    *,
    target: str,
    default_runtime: str = "auto",
) -> list[dict[str, Any]]:
    """Expand one stage into step records with matrix variants."""
    records: list[dict[str, Any]] = []
    for step in stage["steps"]:
        label = str(step.get("label") or step.get("id") or step.get("command") or "step")
        for combo in _matrix_combinations(step):
            suffix = ""
            if combo:
                suffix = " [" + ", ".join(f"{key}={value}" for key, value in combo.items()) + "]"
            script = _step_script(
                step,
                combo,
                index,
                warnings,
                target=target,
                default_runtime=default_runtime,
            )
            timeout = step.get("timeout")
            records.append({
                "name": f"{label}{suffix}",
                "script": script,
                "continue_on_error": bool(step.get("continue_on_error")),
                "timeout_minutes": (
                    max(1, math.ceil(float(timeout) / 60))
                    if isinstance(timeout, int | float) and not isinstance(timeout, bool) and timeout > 0
                    else None
                ),
            })
    return records


def _github_env(
    inputs: dict[str, Any],
    variables: dict[str, Any],
) -> tuple[dict[str, str], dict[str, Any]]:
    """Build workflow environment variables and workflow_dispatch metadata."""
    env: dict[str, str] = {}
    for key in inputs:
        env[_env_key("NADZORING_INPUT", str(key))] = "${{ inputs." + str(key) + " }}"
    for key, value in variables.items():
        env[_env_key("NADZORING_VAR", str(key))] = _cli_text(value)
    dispatch: dict[str, Any] = {}
    if inputs:
        dispatch["inputs"] = {
            str(key): {
                "description": f"Pipeline input {key}",
                "required": False,
                "default": _cli_text(value),
                "type": "string",
            }
            for key, value in inputs.items()
        }
    return env, dispatch


def _github_stage_job(
    stage: dict[str, Any],
    position: int,
    used_jobs: set[str],
    index: dict[str, dict[str, Any]],
    warnings: set[str],
    *,
    previous_job: str | None,
    timeout_minutes: int | None,
    default_runtime: str = "auto",
) -> tuple[str, dict[str, Any]]:
    """Build one GitHub Actions job for a pipeline stage."""
    job_id = _unique_id(_slug(stage["name"]), used_jobs, f"stage-{position}")
    steps: list[dict[str, Any]] = [
        {"uses": "actions/checkout@v4"},
        {"uses": "actions/setup-python@v5", "with": {"python-version": "3.12"}},
        {"name": "Install Nadzoring", "run": "python -m pip install --upgrade pip nadzoring"},
    ]
    for record in _job_steps(
        stage,
        index,
        warnings,
        target="github",
        default_runtime=default_runtime,
    ):
        step: dict[str, Any] = {"name": record["name"], "run": record["script"]}
        if record["continue_on_error"]:
            step["continue-on-error"] = True
        if record["timeout_minutes"]:
            step["timeout-minutes"] = record["timeout_minutes"]
        steps.append(step)
    job: dict[str, Any] = {
        "name": stage["name"],
        "runs-on": "ubuntu-latest",
        "steps": steps,
    }
    if previous_job is not None:
        job["needs"] = [previous_job]
    if timeout_minutes is not None:
        job["timeout-minutes"] = timeout_minutes
    return job_id, job


def _github_content(
    pipeline: dict[str, Any],
    plan: list[dict[str, Any]],
    index: dict[str, dict[str, Any]],
    warnings: set[str],
) -> str:
    """Render a GitHub Actions workflow document."""
    name = str(pipeline.get("name") or "pipeline").strip() or "pipeline"
    raw_inputs = pipeline.get("inputs")
    raw_variables = pipeline.get("variables")
    inputs: dict[str, Any] = raw_inputs if isinstance(raw_inputs, dict) else {}
    variables: dict[str, Any] = raw_variables if isinstance(raw_variables, dict) else {}
    env, dispatch = _github_env(inputs, variables)
    workflow: dict[str, Any] = {
        "name": name,
        "on": {"workflow_dispatch": dispatch},
        "permissions": {"contents": "read"},
    }
    if env:
        workflow["env"] = env
    jobs: dict[str, Any] = {}
    used_jobs: set[str] = set()
    previous_job: str | None = None
    default_runtime = _pipeline_runtime(pipeline)
    pipeline_timeout = pipeline.get("timeout")
    timeout_minutes = (
        max(1, math.ceil(float(pipeline_timeout) / 60))
        if isinstance(pipeline_timeout, int | float)
        and not isinstance(pipeline_timeout, bool)
        and pipeline_timeout > 0
        else None
    )
    for position, stage in enumerate(plan, start=1):
        job_id, job = _github_stage_job(
            stage,
            position,
            used_jobs,
            index,
            warnings,
            previous_job=previous_job,
            timeout_minutes=timeout_minutes,
            default_runtime=default_runtime,
        )
        jobs[job_id] = job
        previous_job = job_id
    workflow["jobs"] = jobs
    text = safe_dump(workflow)
    return "# Generated by Nadzoring pipeline converter\n" + text


def _gitlab_content(
    pipeline: dict[str, Any],
    plan: list[dict[str, Any]],
    index: dict[str, dict[str, Any]],
    warnings: set[str],
) -> str:
    """Render a GitLab CI/CD pipeline document."""
    raw_inputs = pipeline.get("inputs")
    raw_variables = pipeline.get("variables")
    inputs: dict[str, Any] = raw_inputs if isinstance(raw_inputs, dict) else {}
    variables: dict[str, Any] = raw_variables if isinstance(raw_variables, dict) else {}
    env: dict[str, str] = {}
    for key, value in inputs.items():
        env[_env_key("NADZORING_INPUT", str(key))] = _cli_text(value)
    for key, value in variables.items():
        env[_env_key("NADZORING_VAR", str(key))] = _cli_text(value)
    used_stages: set[str] = set()
    used_jobs: set[str] = set()
    stage_ids: list[str] = []
    jobs: dict[str, Any] = {}
    previous_job: str | None = None
    default_runtime = _pipeline_runtime(pipeline)
    for position, stage in enumerate(plan, start=1):
        stage_id = _unique_id(_slug(stage["name"]), used_stages, f"stage-{position}")
        stage_ids.append(stage_id)
        job_id = _unique_id(f"nadzoring-{stage_id}", used_jobs, f"job-{position}")
        records = _job_steps(
            stage,
            index,
            warnings,
            target="gitlab",
            default_runtime=default_runtime,
        )
        scripts = [record["script"] for record in records] or ["echo 'No steps in this stage'"]
        job: dict[str, Any] = {
            "stage": stage_id,
            "image": "python:3.12-slim",
            "before_script": ["python -m pip install --upgrade pip nadzoring"],
            "script": scripts,
        }
        if previous_job is not None:
            job["needs"] = [previous_job]
        timeout = pipeline.get("timeout")
        if isinstance(timeout, int | float) and not isinstance(timeout, bool) and timeout > 0:
            job["timeout"] = f"{max(1, math.ceil(float(timeout) / 60))}m"
        jobs[job_id] = job
        previous_job = job_id
    document: dict[str, Any] = {"stages": stage_ids}
    if env:
        document["variables"] = env
    document.update(jobs)
    text = safe_dump(document)
    return "# Generated by Nadzoring pipeline converter\n" + text


def convert_pipeline(
    pipeline: dict[str, Any],
    target: str,
    *,
    index: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Convert a pipeline to a GitHub Actions or GitLab CI/CD configuration.

    Args:
        pipeline: Stored pipeline or exported pipeline document.
        target: ``github`` or ``gitlab``.
        index: Optional command catalog index; built lazily when omitted.

    Returns:
        Dictionary with ``target``, ``filename``, ``name``, ``content`` and
        ``warnings`` describing templates or conditions that need manual work.

    Raises:
        TypeError: When ``pipeline`` is not a mapping.
        ValueError: When the target or a pipeline command is unsupported.
    """
    if not isinstance(pipeline, dict):
        raise TypeError("Pipeline must be an object")
    selected = str(target or "").strip().lower()
    if selected not in SUPPORTED_CI_TARGETS:
        raise ValueError(f"Unsupported CI target: {target}")
    if index is None:
        from nadzoring.web.catalog import catalog_index  # ruff: ignore[import-outside-top-level]

        index = catalog_index()
    name = str(pipeline.get("name") or "").strip() or "pipeline"
    plan = _stage_plan(pipeline)
    warnings: set[str] = set()
    if selected == "github":
        content = _github_content(pipeline, plan, index, warnings)
        filename = f".github/workflows/{_slug(name, 'pipeline')}.yml"
    else:
        content = _gitlab_content(pipeline, plan, index, warnings)
        filename = ".gitlab-ci.yml"
    return {
        "target": selected,
        "filename": filename,
        "name": name,
        "content": content,
        "warnings": sorted(warnings),
    }


def pipeline_to_github_actions(
    pipeline: dict[str, Any],
    *,
    index: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Convert a pipeline to GitHub Actions YAML."""
    return convert_pipeline(pipeline, "github", index=index)


def pipeline_to_gitlab_ci(
    pipeline: dict[str, Any],
    *,
    index: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Convert a pipeline to GitLab CI/CD YAML."""
    return convert_pipeline(pipeline, "gitlab", index=index)
