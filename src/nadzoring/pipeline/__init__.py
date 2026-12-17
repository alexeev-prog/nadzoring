"""Portable, stage-aware pipelines with conditions, data passing and artifacts."""

from nadzoring.pipeline.conditions import evaluate_condition, validate_condition
from nadzoring.pipeline.engine import MAX_ARTIFACT_BYTES, execute_pipeline
from nadzoring.pipeline.files import (
    dump_pipeline_document,
    load_pipeline_file,
    parse_pipeline_text,
    pipeline_document_format,
    pipeline_template,
    write_pipeline_file,
)
from nadzoring.pipeline.schema import (
    MAX_PIPELINES,
    MAX_STEPS,
    PIPELINE_VERSION,
    export_pipeline_document,
    normalise_pipeline,
)
from nadzoring.pipeline.store import (
    append_run,
    artifact_path,
    artifacts_dir,
    create_pipeline,
    delete_pipeline,
    export_pipeline_text,
    find_pipeline,
    load_pipelines,
    load_runs,
    pipelines_path,
    runs_path,
    save_pipelines,
    save_run_artifacts,
    update_pipeline,
)
from nadzoring.pipeline.templates import lookup, render_string, resolve_templates

__all__: list[str] = [
    "MAX_ARTIFACT_BYTES",
    "MAX_PIPELINES",
    "MAX_STEPS",
    "PIPELINE_VERSION",
    "append_run",
    "artifact_path",
    "artifacts_dir",
    "create_pipeline",
    "delete_pipeline",
    "dump_pipeline_document",
    "evaluate_condition",
    "execute_pipeline",
    "export_pipeline_document",
    "export_pipeline_text",
    "find_pipeline",
    "load_pipeline_file",
    "load_pipelines",
    "load_runs",
    "lookup",
    "normalise_pipeline",
    "parse_pipeline_text",
    "pipeline_document_format",
    "pipeline_template",
    "pipelines_path",
    "render_string",
    "resolve_templates",
    "runs_path",
    "save_pipelines",
    "save_run_artifacts",
    "update_pipeline",
    "validate_condition",
    "write_pipeline_file",
]
