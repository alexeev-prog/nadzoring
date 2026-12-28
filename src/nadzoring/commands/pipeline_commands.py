"""CLI commands for portable pipelines and dashboard import/export."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import click

from nadzoring.pipeline.converters import SUPPORTED_CI_TARGETS, convert_pipeline
from nadzoring.pipeline.engine import execute_pipeline
from nadzoring.pipeline.files import (
    load_pipeline_file,
    pipeline_document_format,
    pipeline_template,
    write_pipeline_file,
)
from nadzoring.pipeline.library import get_template, list_templates
from nadzoring.pipeline.schema import MAX_TIMEOUT, export_pipeline_document, normalise_pipeline
from nadzoring.pipeline.store import (
    create_pipeline,
    find_pipeline,
    load_pipelines,
    pipelines_path,
    update_pipeline,
)
from nadzoring.pipeline.versions import (
    diff_documents,
    get_version,
    list_versions,
)
from nadzoring.utils.decorators import common_cli_options
from nadzoring.utils.storage import atomic_write_text

_DEFAULT_DURATION_MS: float = float(0)


@click.group(name="pipeline")
def pipeline_group() -> None:
    """Create, validate, run and import portable pipelines."""


@pipeline_group.result_callback()
@click.pass_context
def _finish_pipeline(ctx: click.Context, rows: list[dict[str, Any]] | None) -> None:
    """Propagate a failed pipeline run to the CLI exit code."""
    if ctx.invoked_subcommand == "run" and rows and any(not row.get("pipeline_ok", True) for row in rows):
        ctx.exit(1)


def _catalog_index() -> dict[str, dict[str, Any]]:
    """Build the CLI command catalog index lazily to avoid import cycles."""
    from nadzoring.web.catalog import catalog_index

    return catalog_index()


def _parse_inputs(values: tuple[str, ...]) -> dict[str, Any]:
    """Parse repeated ``KEY=VALUE`` input overrides."""
    parsed: dict[str, Any] = {}
    for item in values:
        if "=" not in item:
            raise click.ClickException(f"Input must use KEY=VALUE syntax: {item}")
        key, raw_value = item.split("=", 1)
        key = key.strip()
        if not key or not key.replace("_", "").replace("-", "").isalnum():
            raise click.ClickException(f"Invalid input name: {key!r}")
        try:
            value: Any = json.loads(raw_value)
        except json.JSONDecodeError:
            value = raw_value
        parsed[key] = value
    return parsed


def _run_pipeline_sync(
    pipeline: dict[str, Any],
    *,
    inputs: dict[str, Any] | None = None,
    timeout: float | None = None,
) -> dict[str, Any]:
    """Execute an async pipeline from synchronous CLI code."""
    return asyncio.run(execute_pipeline(pipeline, inputs=inputs, timeout=timeout))


def _step_rows(result: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten a pipeline result into table-friendly step rows."""
    pipeline_name = (result.get("pipeline") or {}).get("name") or ""
    pipeline_ok = bool(result.get("ok"))
    rows: list[dict[str, Any]] = []
    for step in result.get("steps", []):
        step_result = step.get("result") or {}
        artifacts = step.get("artifacts") or []
        rows.append({
            "pipeline": pipeline_name,
            "run_id": result.get("run_id", ""),
            "pipeline_ok": pipeline_ok,
            "stage": step.get("stage", ""),
            "step_id": step.get("id", ""),
            "label": step.get("label", ""),
            "command": step.get("command", ""),
            "status": step.get("status", ""),
            "attempts": step.get("attempts", 0),
            "duration_ms": step_result.get("duration_ms", _DEFAULT_DURATION_MS),
            "condition_met": step.get("condition_met", True),
            "artifacts": ", ".join(str(item.get("name", "")) for item in artifacts),
            "error": step_result.get("error") or "",
        })
    if not rows:
        rows.append({
            "pipeline": pipeline_name,
            "run_id": result.get("run_id", ""),
            "pipeline_ok": pipeline_ok,
            "stage": "",
            "step_id": "",
            "label": "",
            "command": "",
            "status": result.get("status", "passed" if pipeline_ok else "failed"),
            "attempts": 0,
            "duration_ms": result.get("duration_ms", _DEFAULT_DURATION_MS),
            "condition_met": True,
            "artifacts": "",
            "error": "",
        })
    return rows


def _summary(record: dict[str, Any]) -> dict[str, Any]:
    """Build a compact summary row for a stored pipeline."""
    return {
        "id": record.get("id", ""),
        "name": record.get("name", ""),
        "description": record.get("description", ""),
        "stages": len(record.get("stages") or []),
        "steps": len(record.get("steps") or []),
        "updated": record.get("updated", ""),
    }


@pipeline_group.command(name="list")
@common_cli_options()
@click.option("--store", type=click.Path(dir_okay=False), default=None, help="Pipelines store path.")
def list_pipelines_command(store: str | None) -> list[dict[str, Any]]:
    """List pipelines saved in the dashboard store."""
    return [_summary(item) for item in load_pipelines(store)]


@pipeline_group.command(name="init")
@common_cli_options()
@click.option("--name", default="example-pipeline", show_default=True, help="Pipeline name in the template.")
@click.option("--template", "template_id", default=None, help="Built-in template id (see `pipeline templates`).")
@click.option("--force", is_flag=True, help="Overwrite an existing file.")
@click.argument("file", type=click.Path(dir_okay=False))
def init_pipeline(file: str, name: str, template_id: str | None, *, force: bool) -> list[dict[str, Any]]:
    """Write a sample portable pipeline configuration file."""
    try:
        document = get_template(template_id, name=name) if template_id else pipeline_template(name)
        written = write_pipeline_file(file, document, overwrite=force)
    except FileExistsError as exc:
        raise click.ClickException(f"Pipeline file already exists: {exc}") from exc
    except (OSError, ValueError) as exc:
        raise click.ClickException(f"Cannot write pipeline file: {exc}") from exc
    return [{"file": str(written), "name": name, "status": "written", "format": pipeline_document_format(written)}]


@pipeline_group.command(name="validate")
@common_cli_options()
@click.argument("file", type=click.Path(dir_okay=False))
def validate_pipeline_command(file: str) -> list[dict[str, Any]]:
    """Validate a pipeline configuration file against the CLI catalog."""
    try:
        document = load_pipeline_file(file)
        pipeline = normalise_pipeline(document, _catalog_index())
    except (TypeError, ValueError) as exc:
        raise click.ClickException(f"Invalid pipeline: {exc}") from exc
    return [{
        "file": str(Path(file).expanduser()),
        "valid": True,
        "name": pipeline["name"],
        "stages": len(pipeline["stages"]),
        "steps": len(pipeline["steps"]),
        "inputs": len(pipeline["inputs"]),
    }]


def _load_target(target: str, store: str | None) -> tuple[dict[str, Any], str]:
    """Load a target either from a file or the dashboard store."""
    candidate = Path(target).expanduser()
    if candidate.is_file():
        return load_pipeline_file(candidate), str(candidate)
    records = load_pipelines(store)
    stored = find_pipeline(records, target)
    if stored is not None:
        return export_pipeline_document(stored), f"store:{stored['id']}"
    if candidate.suffix.lower() in {".yaml", ".yml", ".json"} or "/" in target or "\\" in target:
        raise click.ClickException(f"Pipeline file not found: {candidate}")
    raise click.ClickException(f"Unknown pipeline: {target}")


@pipeline_group.command(name="show")
@common_cli_options()
@click.option("--store", type=click.Path(dir_okay=False), default=None, help="Pipelines store path.")
@click.argument("target")
def show_pipeline_command(target: str, store: str | None) -> list[dict[str, Any]]:
    """Show a pipeline configuration file or stored dashboard pipeline."""
    try:
        document, source = _load_target(target, store)
        pipeline = normalise_pipeline(document, _catalog_index())
    except (TypeError, ValueError) as exc:
        raise click.ClickException(f"Invalid pipeline: {exc}") from exc
    exported = export_pipeline_document(pipeline)
    exported["source"] = source
    return [exported]


@pipeline_group.command(name="run")
@common_cli_options()
@click.option("--input", "input_values", multiple=True, help="Input override as KEY=VALUE (repeatable).")
@click.option(
    "--timeout",
    type=click.FloatRange(0.1, MAX_TIMEOUT),
    default=None,
    help=f"Fallback step timeout in seconds (max {MAX_TIMEOUT:g}).",
)
@click.argument("file", type=click.Path(dir_okay=False))
def run_pipeline_command(file: str, input_values: tuple[str, ...], timeout: float | None) -> list[dict[str, Any]]:
    """Execute a pipeline configuration file."""
    try:
        document = load_pipeline_file(file)
        pipeline = normalise_pipeline(document, _catalog_index())
    except (TypeError, ValueError) as exc:
        raise click.ClickException(f"Invalid pipeline: {exc}") from exc
    inputs = _parse_inputs(input_values)
    try:
        result = _run_pipeline_sync(pipeline, inputs=inputs, timeout=timeout)
    except (TypeError, ValueError) as exc:
        raise click.ClickException(f"Cannot run pipeline: {exc}") from exc
    return _step_rows(result)


@pipeline_group.command(name="import")
@common_cli_options()
@click.option("--store", type=click.Path(dir_okay=False), default=None, help="Pipelines store path.")
@click.option("--name", "override_name", default=None, help="Override the pipeline name on import.")
@click.argument("file", type=click.Path(dir_okay=False))
def import_pipeline_command(file: str, store: str | None, override_name: str | None) -> list[dict[str, Any]]:
    """Import a portable pipeline file into the dashboard store."""
    try:
        document = load_pipeline_file(file)
        if override_name:
            document["name"] = override_name
        record = create_pipeline(document, index=_catalog_index(), path=store)
    except (TypeError, ValueError) as exc:
        raise click.ClickException(f"Cannot import pipeline: {exc}") from exc
    row = _summary(record)
    row["status"] = "imported"
    row["store"] = str(pipelines_path(store))
    return [row]


@pipeline_group.command(name="export")
@common_cli_options()
@click.option("--store", type=click.Path(dir_okay=False), default=None, help="Pipelines store path.")
@click.option("--format", "fmt", type=click.Choice(["yaml", "json"]), default=None, help="Output format.")
@click.option("--force", is_flag=True, help="Overwrite an existing file.")
@click.option("--file", "destination", type=click.Path(dir_okay=False), required=True, help="Destination file.")
@click.argument("target")
def export_pipeline_command(
    target: str,
    destination: str,
    store: str | None,
    fmt: str | None,
    *,
    force: bool,
) -> list[dict[str, Any]]:
    """Export a stored pipeline (or file) to a portable configuration file."""
    try:
        document, source = _load_target(target, store)
        pipeline = normalise_pipeline(document, _catalog_index())
        written = write_pipeline_file(
            destination,
            export_pipeline_document(pipeline),
            fmt=fmt,
            overwrite=force,
        )
    except FileExistsError as exc:
        raise click.ClickException(f"Destination file already exists: {exc}") from exc
    except (OSError, TypeError, ValueError) as exc:
        raise click.ClickException(f"Cannot export pipeline: {exc}") from exc
    return [{
        "file": str(written),
        "format": pipeline_document_format(written, fmt),
        "name": pipeline["name"],
        "source": source,
        "status": "exported",
    }]


def _conversion_row(
    pipeline: dict[str, Any],
    converted: dict[str, Any],
    source: str,
    destination: str | None,
    *,
    force: bool,
) -> dict[str, Any]:
    """Build a conversion result row and optionally write the generated YAML."""
    row: dict[str, Any] = {
        "target": converted["target"],
        "filename": converted["filename"],
        "name": pipeline["name"],
        "source": source,
        "warnings": len(converted["warnings"]),
        "status": "converted",
    }
    if destination is None:
        row["file"] = ""
        row["content"] = converted["content"]
        return row
    path = Path(destination).expanduser()
    if path.exists() and not force:
        raise FileExistsError(str(path))
    row["file"] = str(atomic_write_text(path, converted["content"]))
    return row


@pipeline_group.command(name="convert")
@common_cli_options()
@click.option("--store", type=click.Path(dir_okay=False), default=None, help="Pipelines store path.")
@click.option(
    "--target",
    "ci_target",
    type=click.Choice(SUPPORTED_CI_TARGETS),
    required=True,
    help="CI system to generate configuration for.",
)
@click.option("--file", "destination", type=click.Path(dir_okay=False), default=None, help="Destination YAML file.")
@click.option("--force", is_flag=True, help="Overwrite an existing destination file.")
@click.argument("target")
def convert_pipeline_command(
    target: str,
    ci_target: str,
    destination: str | None,
    store: str | None,
    *,
    force: bool,
) -> list[dict[str, Any]]:
    """Convert a pipeline to GitHub Actions or GitLab CI/CD YAML."""
    try:
        document, source = _load_target(target, store)
        pipeline = normalise_pipeline(document, _catalog_index())
        converted = convert_pipeline(pipeline, ci_target)
        row = _conversion_row(pipeline, converted, source, destination, force=force)
    except FileExistsError as exc:
        raise click.ClickException(f"Destination file already exists: {exc}") from exc
    except (OSError, TypeError, ValueError) as exc:
        raise click.ClickException(f"Cannot convert pipeline: {exc}") from exc
    return [row]


@pipeline_group.command(name="templates")
@common_cli_options()
def templates_command() -> list[dict[str, Any]]:
    """List built-in pipeline templates."""
    return list_templates()


@pipeline_group.command(name="versions")
@common_cli_options()
@click.option("--store", type=click.Path(dir_okay=False), default=None, help="Pipelines store path.")
@click.argument("pipeline_id")
def versions_command(pipeline_id: str, store: str | None) -> list[dict[str, Any]]:
    """List recorded versions for a stored pipeline."""
    return list_versions(pipeline_id, store)


@pipeline_group.command(name="diff")
@common_cli_options()
@click.option("--store", type=click.Path(dir_okay=False), default=None, help="Pipelines store path.")
@click.argument("pipeline_id")
@click.argument("from_version", type=int)
@click.argument("to_version", type=int)
def diff_versions_command(
    pipeline_id: str,
    from_version: int,
    to_version: int,
    store: str | None,
) -> list[dict[str, Any]]:
    """Compare two stored versions of a pipeline."""
    left = get_version(pipeline_id, from_version, store)
    right = get_version(pipeline_id, to_version, store)
    if left is None or right is None:
        raise click.ClickException("Pipeline version not found")
    diff = diff_documents(left["document"], right["document"])
    rows = [
        {
            "from": from_version,
            "to": to_version,
            "path": change["path"],
            "kind": change.get("kind", "changed"),
            "before": json.dumps(change.get("before"), ensure_ascii=False),
            "after": json.dumps(change.get("after"), ensure_ascii=False),
            "unified": diff["unified"] if index == 0 else "",
        }
        for index, change in enumerate(diff["changes"])
    ]
    return rows or [{
        "from": from_version,
        "to": to_version,
        "path": "",
        "kind": "unchanged",
        "before": "",
        "after": "",
        "unified": diff["unified"],
    }]


@pipeline_group.command(name="restore")
@common_cli_options()
@click.option("--store", type=click.Path(dir_okay=False), default=None, help="Pipelines store path.")
@click.argument("pipeline_id")
@click.argument("version", type=int)
def restore_version_command(pipeline_id: str, version: int, store: str | None) -> list[dict[str, Any]]:
    """Restore a stored pipeline from one of its version snapshots."""
    record = get_version(pipeline_id, version, store)
    if record is None:
        raise click.ClickException("Pipeline version not found")
    updated = update_pipeline(pipeline_id, record["document"], index=_catalog_index(), path=store)
    if updated is None:
        raise click.ClickException("Pipeline not found")
    versions_after = list_versions(pipeline_id, store)
    new_version = versions_after[-1]["version"] if versions_after else version
    return [{
        "id": updated["id"],
        "name": updated["name"],
        "restored_version": version,
        "new_version": new_version,
        "status": "restored",
    }]
