"""Tests for portable pipelines: conditions, schema, files, store, engine and CLI."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from click.testing import CliRunner

from nadzoring import config as config_module
from nadzoring.commands import pipeline_commands
from nadzoring.pipeline import (
    conditions,
    engine,
    files,
    schema,
    store,
    templates,
)
from nadzoring.web import runner
from nadzoring.web.catalog import catalog_index
from nadzoring.web.runner import CommandResult


def _run(coro):
    """Run an async pipeline helper in tests."""
    return asyncio.run(coro)


def _valid_payload(**overrides: Any) -> dict[str, Any]:
    """Build a minimal valid flat pipeline payload."""
    payload: dict[str, Any] = {"name": "chain", "steps": [{"command": "dns idn"}]}
    payload.update(overrides)
    return payload


def test_condition_expressions_and_validation():
    """Safe condition parser supports operators, precedence and validation errors."""
    context = {
        "steps": {
            "idn": {"ok": True, "stdout": "Example.COM", "count": 3, "name": "example.com"},
            "items": {"list": ["a", "b"], "empty": None},
        },
        "inputs": {"enabled": False},
    }
    assert conditions.evaluate_condition(None, context) is True
    assert conditions.evaluate_condition("   ", context) is True
    assert conditions.evaluate_condition("{{steps.idn.ok}}", context) is True
    assert conditions.evaluate_condition("steps.idn.ok == true", context) is True
    assert conditions.evaluate_condition("{{steps.idn.ok}} == false", context) is False
    assert conditions.evaluate_condition("{{steps.idn.count}} != 4", context) is True
    assert conditions.evaluate_condition("{{steps.idn.count}} > 2", context) is True
    assert conditions.evaluate_condition("{{steps.idn.count}} >= 3", context) is True
    assert conditions.evaluate_condition("{{steps.idn.count}} < 4", context) is True
    assert conditions.evaluate_condition("{{steps.idn.count}} <= 3", context) is True
    assert conditions.evaluate_condition("'a' in {{steps.idn.name}}", context) is True
    assert conditions.evaluate_condition("'example' in {{steps.idn.name}}", context) is True
    assert conditions.evaluate_condition("'zzz' in {{steps.idn.name}}", context) is False
    assert conditions.evaluate_condition("'q' not in {{steps.idn.name}}", context) is True
    assert conditions.evaluate_condition("{{steps.idn.name}} contains 'example'", context) is True
    assert conditions.evaluate_condition("{{steps.idn.stdout}} startswith 'Example'", context) is True
    assert conditions.evaluate_condition("{{steps.idn.stdout}} endswith 'COM'", context) is True
    assert conditions.evaluate_condition("not {{inputs.enabled}}", context) is True
    assert conditions.evaluate_condition(
        "{{steps.idn.ok}} and ({{steps.idn.count}} >= 3 or false)",
        context,
    ) is True
    assert conditions.evaluate_condition("({{steps.idn.count}} == 3) and not false", context) is True
    assert conditions.evaluate_condition("{{steps.idn.count}} > 'text'", context) is False
    assert conditions.evaluate_condition("1 in 5", context) is False
    assert conditions.evaluate_condition("'x' in null", context) is False
    assert conditions.evaluate_condition("1 startswith 'x'", context) is False
    assert conditions.evaluate_condition("'a' in {{steps.items.list}}", context) is True
    assert conditions.evaluate_condition("'q' in {{steps.items.list}}", context) is False
    assert conditions.evaluate_condition('"quoted" == "quoted"', context) is True
    assert conditions.evaluate_condition("1.5 > 1", context) is True
    assert conditions.evaluate_condition("missing.path == null", context) is True

    with pytest.raises(ValueError, match="empty"):
        conditions.validate_condition("   ")
    with pytest.raises(TypeError, match="string"):
        conditions.validate_condition(123)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="Unexpected character"):
        conditions.validate_condition("true $")
    with pytest.raises(ValueError, match="Invalid string literal"):
        conditions.validate_condition('"\\x" == 1')
    with pytest.raises(ValueError, match="Unexpected token"):
        conditions.validate_condition("true false")
    with pytest.raises(ValueError, match="end of condition"):
        conditions.validate_condition("true ==")
    with pytest.raises(ValueError, match="Unclosed parenthesis"):
        conditions.validate_condition("(true")
    with pytest.raises(ValueError, match="Unexpected token"):
        conditions.validate_condition("and")
    with pytest.raises(ValueError, match="Unexpected token"):
        conditions.validate_condition(")")
    assert conditions._compare(1, "unknown", 2) is False
    assert conditions._contains(None, "x") is False


def test_schema_normalise_nested_metadata_and_export():
    """Schema normalises flat/nested stages, metadata, artifacts and exports."""
    index = catalog_index()
    minimal = schema.normalise_pipeline(_valid_payload(), index)
    assert minimal["version"] == 1
    assert minimal["stages"] == [{"name": "main", "description": ""}]
    assert minimal["steps"][0]["id"] == "step_1"
    assert minimal["steps"][0]["stage"] == "main"
    assert minimal["steps"][0]["label"] == ""
    assert minimal["steps"][0]["condition"] is None
    assert minimal["steps"][0]["continue_on_error"] is False
    assert minimal["steps"][0]["artifacts"] == []
    assert minimal["inputs"] == {} and minimal["variables"] == {}

    rich = {
        "version": "1",
        "name": " rich ",
        "description": " desc ",
        "stop_on_error": False,
        "timeout": 12,
        "inputs": {"host": "example.com", "count": 2, "ratio": 1.5, "flags": [True, None]},
        "variables": {"url": "https://{{inputs.host}}"},
        "stages": [
            {
                "name": "Recon",
                "description": " discover ",
                "steps": [
                    {
                        "id": "idn",
                        "label": "x" * 150,
                        "command": "dns idn",
                        "values": {"names": ["{{inputs.host}}"]},
                        "retries": 2,
                        "timeout": 3,
                        "condition": "{{inputs.count}} > 1",
                        "continue_on_error": True,
                        "artifacts": [
                            {"name": "result.json", "content": {"host": "{{inputs.host}}"}},
                            {"name": "empty.txt"},
                        ],
                    },
                ],
            },
            {
                "name": "Verify",
                "steps": [{"command": "dns idn", "values": {"names": ["example.org"]}}],
            },
        ],
    }
    normalised = schema.normalise_pipeline(rich, index)
    assert normalised["name"] == "rich"
    assert normalised["description"] == "desc"
    assert normalised["stop_on_error"] is False
    assert normalised["timeout"] == 12.0
    assert normalised["stages"] == [
        {"name": "Recon", "description": "discover"},
        {"name": "Verify", "description": ""},
    ]
    first = normalised["steps"][0]
    assert first["stage"] == "Recon"
    assert first["id"] == "idn"
    assert len(first["label"]) == schema.STEP_LABEL_LIMIT
    assert first["retries"] == 2
    assert first["timeout"] == 3.0
    assert first["condition"] == "{{inputs.count}} > 1"
    assert first["continue_on_error"] is True
    assert first["artifacts"] == [
        {"name": "result.json", "content": {"host": "{{inputs.host}}"}},
        {"name": "empty.txt", "content": ""},
    ]
    second = normalised["steps"][1]
    assert second["id"] == "step_2"
    assert second["stage"] == "Verify"
    assert second["timeout"] is None

    metadata = schema.normalise_pipeline({
        "name": "meta",
        "stages": [{"name": "First", "description": None}, {"name": "Second"}],
        "steps": [
            {"command": "dns idn", "stage": "Second"},
            {"command": "dns idn", "stage": "   "},
            {"command": "dns idn", "continue_on_error": None},
        ],
    }, index)
    assert [stage["name"] for stage in metadata["stages"]] == ["First", "Second"]
    assert metadata["stages"][0]["description"] == ""
    assert metadata["steps"][0]["stage"] == "Second"
    assert metadata["steps"][1]["stage"] == "First"
    assert metadata["steps"][2]["continue_on_error"] is False

    derived = schema.normalise_pipeline({
        "name": "derived",
        "stages": [],
        "steps": [
            {"command": "dns idn", "stage": "Beta"},
            {"command": "dns idn", "stage": "Alpha"},
            {"command": "dns idn", "stage": "Beta"},
            {"command": "dns idn", "stage": "   "},
        ],
    }, index)
    assert [stage["name"] for stage in derived["stages"]] == ["Beta", "Alpha", "main"]

    exported = schema.export_pipeline_document(normalised)
    assert exported["version"] == 1
    assert exported["name"] == "rich"
    assert exported["timeout"] == 12.0
    assert exported["stages"][0]["name"] == "Recon"
    assert exported["stages"][0]["steps"][0]["condition"] == "{{inputs.count}} > 1"
    assert exported["stages"][0]["steps"][0]["artifacts"][0]["name"] == "result.json"
    assert "id" not in exported
    fallback = schema.export_pipeline_document({
        "name": "legacy",
        "stages": [{"name": "A"}, "bad", {"bad": 1}],
        "steps": [{"command": "dns idn", "stage": "B"}, "bad"],
    })
    assert [stage["name"] for stage in fallback["stages"]] == ["A", "B"]
    assert fallback["stages"][0]["steps"] == []
    assert fallback["stages"][1]["steps"][0]["command"] == "dns idn"


def test_schema_validation_errors():
    """Schema rejects malformed payloads, stages, steps, conditions and artifacts."""
    index = catalog_index()
    with pytest.raises(TypeError, match="payload"):
        schema.normalise_pipeline([], index)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="version"):
        schema.normalise_pipeline(_valid_payload(version=2), index)
    with pytest.raises(ValueError, match="version"):
        schema.normalise_pipeline(_valid_payload(version=True), index)
    with pytest.raises(ValueError, match="name"):
        schema.normalise_pipeline(_valid_payload(name=" "), index)
    with pytest.raises(ValueError, match="exceeds"):
        schema.normalise_pipeline(_valid_payload(name="x" * 101), index)
    with pytest.raises(ValueError, match="description"):
        schema.normalise_pipeline(_valid_payload(description="x" * 501), index)
    with pytest.raises(ValueError, match="timeout"):
        schema.normalise_pipeline(_valid_payload(timeout=0), index)

    with pytest.raises(TypeError, match="stages"):
        schema.normalise_pipeline(_valid_payload(stages="bad"), index)
    with pytest.raises(ValueError, match="at most"):
        schema.normalise_pipeline(_valid_payload(stages=[{"name": f"s{i}"} for i in range(21)]), index)
    with pytest.raises(ValueError, match="either"):
        schema.normalise_pipeline({
            "name": "x",
            "stages": [{"name": "S", "steps": [{"command": "dns idn"}]}],
            "steps": [{"command": "dns idn"}],
        }, index)
    with pytest.raises(TypeError, match="Stage 1"):
        schema.normalise_pipeline({"name": "x", "stages": ["bad"]}, index)
    with pytest.raises(ValueError, match="requires a non-empty"):
        schema.normalise_pipeline({"name": "x", "stages": [{"name": "S", "steps": []}]}, index)
    with pytest.raises(ValueError, match="conflicts"):
        schema.normalise_pipeline({
            "name": "x",
            "stages": [{"name": "S", "steps": [{"command": "dns idn", "stage": "Other"}]}],
        }, index)
    with pytest.raises(ValueError, match="Duplicate stage"):
        schema.normalise_pipeline({
            "name": "x",
            "stages": [
                {"name": "S", "steps": [{"command": "dns idn"}]},
                {"name": "S", "steps": [{"command": "dns idn"}]},
            ],
        }, index)
    with pytest.raises(ValueError, match="Duplicate stage"):
        schema.normalise_pipeline({
            "name": "x",
            "stages": [{"name": "S"}, {"name": "S"}],
            "steps": [{"command": "dns idn"}],
        }, index)
    with pytest.raises(ValueError, match="name is required"):
        schema.normalise_pipeline(_valid_payload(stages=[{"name": ""}]), index)
    with pytest.raises(ValueError, match="exceeds"):
        schema.normalise_pipeline(_valid_payload(stages=[{"name": "x" * 65}]), index)
    with pytest.raises(ValueError, match="control"):
        schema.normalise_pipeline(_valid_payload(stages=[{"name": "a\tb"}]), index)
    with pytest.raises(TypeError, match="description"):
        schema.normalise_pipeline(_valid_payload(stages=[{"name": "S", "description": 1}]), index)
    with pytest.raises(ValueError, match="description"):
        schema.normalise_pipeline(_valid_payload(stages=[{"name": "S", "description": "x" * 501}]), index)

    with pytest.raises(ValueError, match="non-empty"):
        schema.normalise_pipeline({"name": "x", "steps": []}, index)
    with pytest.raises(ValueError, match="at most"):
        schema.normalise_pipeline(
            {"name": "x", "steps": [{"command": "dns idn"}] * 2},
            index,
            max_steps=1,
        )
    with pytest.raises(ValueError, match="unknown command"):
        schema.normalise_pipeline({"name": "x", "steps": [{"command": "nope"}]}, index)
    with pytest.raises(ValueError, match="unknown parameter"):
        schema.normalise_pipeline({"name": "x", "steps": [{"command": "dns idn", "values": {"bad": 1}}]}, index)
    with pytest.raises(TypeError, match="values"):
        schema.normalise_pipeline({"name": "x", "steps": [{"command": "dns idn", "values": []}]}, index)
    with pytest.raises(TypeError, match="Step 1"):
        schema.normalise_pipeline({"name": "x", "steps": ["bad"]}, index)
    with pytest.raises(ValueError, match="retries"):
        schema.normalise_pipeline(_valid_payload(steps=[{"command": "dns idn", "retries": 6}]), index)
    with pytest.raises(ValueError, match="timeout"):
        schema.normalise_pipeline(_valid_payload(steps=[{"command": "dns idn", "timeout": 0}]), index)
    with pytest.raises(TypeError, match="condition"):
        schema.normalise_pipeline(_valid_payload(steps=[{"command": "dns idn", "condition": 1}]), index)
    with pytest.raises(ValueError, match="condition is invalid"):
        schema.normalise_pipeline(_valid_payload(steps=[{"command": "dns idn", "condition": "true $"}]), index)
    with pytest.raises(ValueError, match="condition exceeds"):
        schema.normalise_pipeline(_valid_payload(steps=[{"command": "dns idn", "condition": "true" + "x" * 1000}]), index)
    blank_condition = schema.normalise_pipeline(
        _valid_payload(steps=[{"command": "dns idn", "condition": "  "}]),
        index,
    )
    assert blank_condition["steps"][0]["condition"] is None
    with pytest.raises(TypeError, match="continue_on_error"):
        schema.normalise_pipeline(_valid_payload(steps=[{"command": "dns idn", "continue_on_error": "yes"}]), index)
    with pytest.raises(TypeError, match="id"):
        schema.normalise_pipeline(_valid_payload(steps=[{"command": "dns idn", "id": 1}]), index)
    with pytest.raises(ValueError, match="invalid id"):
        schema.normalise_pipeline(_valid_payload(steps=[{"command": "dns idn", "id": "bad id"}]), index)
    with pytest.raises(ValueError, match="Duplicate step id"):
        schema.normalise_pipeline(
            _valid_payload(steps=[
                {"command": "dns idn", "id": "same"},
                {"command": "dns idn", "id": "same"},
            ]),
            index,
        )
    with pytest.raises(TypeError, match="stage"):
        schema.normalise_pipeline(
            _valid_payload(stages=[{"name": "S"}], steps=[{"command": "dns idn", "stage": 1}]),
            index,
        )
    with pytest.raises(TypeError, match="Step stage"):
        schema.normalise_pipeline(_valid_payload(steps=[{"command": "dns idn", "stage": 1}]), index)
    with pytest.raises(TypeError, match="Stage 2"):
        schema.normalise_pipeline({
            "name": "x",
            "stages": [{"name": "S", "steps": [{"command": "dns idn"}]}, "bad"],
        }, index)
    with pytest.raises(TypeError, match="Step 2"):
        schema.normalise_pipeline({
            "name": "x",
            "stages": [{"name": "S", "steps": [{"command": "dns idn"}, "bad"]}],
        }, index)
    with pytest.raises(TypeError, match="'stages' must be a list"):
        schema._stage_metadata("bad")
    with pytest.raises(ValueError, match="at most"):
        schema._stage_metadata([{"name": f"s{i}"} for i in range(21)])
    with pytest.raises(ValueError, match="unknown stage"):
        schema.normalise_pipeline(
            _valid_payload(stages=[{"name": "S"}], steps=[{"command": "dns idn", "stage": "Other"}]),
            index,
        )

    with pytest.raises(TypeError, match="artifacts"):
        schema.normalise_pipeline(_valid_payload(steps=[{"command": "dns idn", "artifacts": "bad"}]), index)
    with pytest.raises(ValueError, match="at most"):
        schema.normalise_pipeline(
            _valid_payload(steps=[{"command": "dns idn", "artifacts": [{"name": f"a{i}"} for i in range(11)]}]),
            index,
        )
    with pytest.raises(TypeError, match="artifact"):
        schema.normalise_pipeline(_valid_payload(steps=[{"command": "dns idn", "artifacts": ["bad"]}]), index)
    for bad_name in (None, "bad name", "../x", "a" * 65, ""):
        with pytest.raises(ValueError, match="artifact name"):
            schema.normalise_pipeline(
                _valid_payload(steps=[{"command": "dns idn", "artifacts": [{"name": bad_name}]}]),
                index,
            )
    with pytest.raises(ValueError, match="Duplicate artifact"):
        schema.normalise_pipeline(
            _valid_payload(steps=[
                {"command": "dns idn", "artifacts": [{"name": "same.txt"}]},
                {"command": "dns idn", "artifacts": [{"name": "same.txt"}]},
            ]),
            index,
        )
    with pytest.raises(TypeError, match="JSON-compatible"):
        schema.normalise_pipeline(
            _valid_payload(steps=[{"command": "dns idn", "artifacts": [{"name": "a.txt", "content": object()}]}]),
            index,
        )

    with pytest.raises(TypeError, match="inputs"):
        schema.normalise_pipeline(_valid_payload(inputs=[]), index)
    with pytest.raises(ValueError, match="at most"):
        schema.normalise_pipeline(_valid_payload(inputs={f"k{i}": i for i in range(51)}), index)
    with pytest.raises(ValueError, match="Invalid inputs key"):
        schema.normalise_pipeline(_valid_payload(inputs={"bad key": 1}), index)
    with pytest.raises(ValueError, match="finite"):
        schema.normalise_pipeline(_valid_payload(inputs={"x": float("nan")}), index)
    with pytest.raises(TypeError, match="keys"):
        schema.normalise_pipeline(_valid_payload(inputs={"x": {1: "a"}}), index)
    nested_values: Any = "x"
    for _ in range(12):
        nested_values = [nested_values]
    with pytest.raises(ValueError, match="nesting"):
        schema.normalise_pipeline(_valid_payload(inputs={"deep": nested_values}), index)
    with pytest.raises(TypeError, match="JSON-compatible"):
        schema.normalise_pipeline(_valid_payload(variables={"x": object()}), index)

    with pytest.raises(ValueError, match="at most"):
        schema._derived_stages([{"command": "dns idn", "stage": f"s{i}"} for i in range(21)], "main")


def test_pipeline_files_and_template(tmp_path):
    """YAML/JSON parsing, writing and templates round-trip safely."""
    template = files.pipeline_template("sample")
    text = files.dump_pipeline_document(template, fmt="yaml")
    parsed = files.parse_pipeline_text(text)
    assert parsed["name"] == "sample"
    normalised = schema.normalise_pipeline(parsed, catalog_index())
    assert normalised["name"] == "sample"
    assert len(normalised["stages"]) == 2

    json_text = files.dump_pipeline_document(template, fmt="json")
    assert json.loads(json_text)["name"] == "sample"
    assert files.parse_pipeline_text(json_text)["version"] == 1
    assert files.pipeline_document_format("x.json") == "json"
    assert files.pipeline_document_format("x.yaml") == "yaml"
    assert files.pipeline_document_format("x.txt", "yml") == "yaml"
    assert files.pipeline_document_format("x.txt", "json") == "json"
    with pytest.raises(ValueError, match="Unsupported pipeline format"):
        files.pipeline_document_format("x.yaml", "toml")
    with pytest.raises(ValueError, match="Unsupported pipeline format"):
        files.dump_pipeline_document({}, fmt="toml")

    for empty in ("", "   "):
        with pytest.raises(ValueError, match="empty"):
            files.parse_pipeline_text(empty)
    with pytest.raises(ValueError, match="empty"):
        files.parse_pipeline_text(None)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="Invalid pipeline configuration"):
        files.parse_pipeline_text("a: [")
    with pytest.raises(TypeError, match="object"):
        files.parse_pipeline_text("- one\n- two\n")

    missing = tmp_path / "missing.yaml"
    with pytest.raises(ValueError, match="Cannot read"):
        files.load_pipeline_file(missing)
    source = tmp_path / "source.yaml"
    source.write_text(text, encoding="utf-8")
    assert files.load_pipeline_file(source)["name"] == "sample"

    destination = tmp_path / "nested" / "pipeline.json"
    written = files.write_pipeline_file(destination, template, fmt="json")
    assert written == destination
    assert json.loads(destination.read_text(encoding="utf-8"))["name"] == "sample"
    with pytest.raises(FileExistsError):
        files.write_pipeline_file(destination, template)
    overwritten = files.write_pipeline_file(destination, template, overwrite=True)
    assert overwritten == destination
    yaml_destination = tmp_path / "pipeline.yml"
    files.write_pipeline_file(yaml_destination, template)
    assert yaml.safe_load(yaml_destination.read_text(encoding="utf-8"))["name"] == "sample"


def test_pipeline_store_crud_export_and_defaults(tmp_path, monkeypatch):
    """Store CRUD, limits, export text and default paths behave correctly."""
    store_path = tmp_path / "pipelines.json"
    index = catalog_index()
    assert store.load_pipelines(store_path) == []
    assert store.delete_pipeline("missing", path=store_path) is False

    created = store.create_pipeline(_valid_payload(name="First"), index=index, path=store_path)
    assert created["id"]
    assert created["name"] == "First"
    assert len(store.load_pipelines(store_path)) == 1
    assert store.find_pipeline(store.load_pipelines(store_path), created["id"])["id"] == created["id"]
    assert store.find_pipeline(store.load_pipelines(store_path), "First")["id"] == created["id"]
    assert store.find_pipeline(store.load_pipelines(store_path), "missing") is None

    updated = store.update_pipeline(created["id"], _valid_payload(name="Renamed"), index=index, path=store_path)
    assert updated is not None
    assert updated["name"] == "Renamed"
    assert store.update_pipeline("missing", _valid_payload(), index=index, path=store_path) is None
    assert store.delete_pipeline(created["id"], path=store_path) is True
    assert store.load_pipelines(store_path) == []

    with pytest.raises(TypeError, match="payload"):
        store.create_pipeline([], index=index, path=store_path)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="payload"):
        store.update_pipeline("id", [], index=index, path=store_path)  # type: ignore[arg-type]
    store.create_pipeline(_valid_payload(name="one"), index=index, path=store_path)
    with pytest.raises(ValueError, match="limit"):
        store.create_pipeline(_valid_payload(name="two"), index=index, path=store_path, max_pipelines=1)
    with pytest.raises(ValueError, match="at most"):
        store.create_pipeline(
            {"name": "many", "steps": [{"command": "dns idn"}, {"command": "dns idn"}]},
            index=index,
            path=tmp_path / "many.json",
            max_steps=1,
        )

    record = store.create_pipeline(
        {
            "name": "export",
            "stages": [{"name": "S", "steps": [{"id": "a", "command": "dns idn"}]}],
        },
        index=index,
        path=store_path,
    )
    assert "name: export" in store.export_pipeline_text(record, fmt="yaml")
    as_json = json.loads(store.export_pipeline_text(record, fmt="json"))
    assert as_json["stages"][0]["steps"][0]["id"] == "a"

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    assert store.pipelines_path() == tmp_path / "state" / "nadzoring" / "pipelines.json"
    assert store.runs_path() == tmp_path / "state" / "nadzoring" / "pipeline-runs.json"
    assert store.artifacts_dir() == tmp_path / "state" / "nadzoring" / "pipeline-artifacts"

    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{bad", encoding="utf-8")
    assert store.load_pipelines(corrupt) == []
    corrupt.write_text("{}", encoding="utf-8")
    assert store.load_pipelines(corrupt) == []
    corrupt.write_text('[{"name": "no id"}, {"id": 1}, {"id": "ok"}]', encoding="utf-8")
    assert store.load_pipelines(corrupt) == [{"id": "ok"}]


def test_pipeline_runs_and_artifacts_store(tmp_path):
    """Run history and artifacts persist safely with bounded history and validation."""
    store_path = tmp_path / "pipelines.json"
    assert store.load_runs(store_path) == []
    run_one = {"id": "run1", "run_id": "run1", "ok": True}
    run_two = {"run_id": "run2", "ok": False}
    store.append_run(store_path, run_one, limit=2)
    store.append_run(store_path, run_two, limit=2)
    store.append_run(store_path, {"id": "run3", "run_id": "run3"}, limit=2)
    loaded = store.load_runs(store_path)
    assert [run.get("run_id") or run.get("id") for run in loaded] == ["run3", "run2"]
    assert [item["id"] for item in store.load_runs(store_path, limit=1)] == ["run3"]
    runs_store = tmp_path / "pipeline-runs.json"
    runs_store.write_text("{bad", encoding="utf-8")
    assert store.load_runs(store_path) == []

    artifacts = [
        {
            "name": "first.txt",
            "step_id": "step",
            "stage": "Stage",
            "content": "hello",
            "content_type": "text/plain; charset=utf-8",
        },
        {
            "name": "data.json",
            "content": '{"a":1}',
            "content_type": "application/json",
            "truncated": True,
        },
        "ignored",
    ]
    metadata = store.save_run_artifacts(store_path, "run1", artifacts)
    assert len(metadata) == 2
    assert "content" not in metadata[0]
    assert metadata[0]["size"] == 5
    assert metadata[1]["truncated"] is True
    first_path = store.artifact_path(store_path, "run1", "first.txt")
    assert first_path.read_text(encoding="utf-8") == "hello"
    assert first_path.stat().st_mode & 0o777 == 0o600
    with pytest.raises(ValueError, match="Invalid pipeline run id"):
        store.save_run_artifacts(store_path, "../bad", [{"name": "a"}])
    with pytest.raises(ValueError, match="Invalid artifact name"):
        store.save_run_artifacts(store_path, "run1", [{"name": "../escape"}])
    with pytest.raises(ValueError, match="Invalid artifact name"):
        store.save_run_artifacts(store_path, "run1", [{"name": ""}])
    with pytest.raises(ValueError, match="Invalid pipeline run id"):
        store.artifact_path(store_path, "bad/id", "a.txt")
    with pytest.raises(ValueError, match="Invalid artifact name"):
        store.artifact_path(store_path, "run1", "a..b")
    assert store.save_run_artifacts(store_path, "run-empty", []) == []


def test_engine_conditions_data_artifacts_logs_and_stages(monkeypatch):
    """Engine resolves inputs/variables, conditions, artifacts, logs and stage summaries."""
    calls: list[tuple[str, dict[str, Any], Any]] = []

    async def fake_runner(command: str, values: dict[str, Any], **kwargs: Any) -> CommandResult:
        calls.append((command, values, kwargs.get("timeout")))
        if command == "failer":
            return CommandResult(command, False, 2, 4.0, stdout="failed out", stderr="boom\nlast", error="boom", values=values)
        if command == "noisy":
            return CommandResult(command, True, 0, 2.0, stdout="hello stdout", stderr="warn stderr", values=values)
        return CommandResult(command, True, 0, 1.5, stdout="ok", data=[{"name": "resolved"}], values=values)

    pipeline = {
        "id": "p1",
        "name": "demo",
        "description": "desc",
        "stop_on_error": True,
        "timeout": 20,
        "inputs": {"host": "example.com", "enabled": True},
        "variables": {"url": "https://{{inputs.host}}", "nested": {"name": "{{inputs.host}}"}},
        "stages": [
            {"name": "Recon", "description": "discover"},
            {"name": "Gated", "description": "condition"},
            {"name": "Final", "description": "finish"},
        ],
        "steps": [
            {
                "id": "resolve",
                "stage": "Recon",
                "command": "resolve",
                "values": {"target": "{{inputs.host}}", "url": "{{variables.url}}"},
                "retries": 1,
                "timeout": 5,
                "artifacts": [
                    {"name": "result.json", "content": {"host": "{{inputs.host}}", "name": "{{steps.resolve.data.0.name}}"}},
                    {"name": "result.txt", "content": "{{steps.resolve.stdout}}"},
                    "bad",
                    {"content": "missing name"},
                ],
            },
            {
                "id": "noisy",
                "stage": "Recon",
                "command": "noisy",
                "condition": "{{steps.resolve.ok}} == true",
                "artifacts": [
                    {"name": "big.txt", "content": "x" * 1000},
                ],
            },
            {
                "id": "skipped",
                "stage": "Gated",
                "command": "skipped",
                "condition": "{{inputs.enabled}} == false",
            },
            {
                "id": "bad-condition",
                "stage": "Gated",
                "command": "never",
                "condition": "true $",
                "continue_on_error": True,
            },
            {
                "id": "uses-named",
                "stage": "Final",
                "command": "final",
                "values": {"name": "{{steps.resolve.data.0.name}}", "var": "{{variables.nested.name}}"},
            },
        ],
    }
    monkeypatch.setattr(engine, "MAX_ARTIFACT_BYTES", 30)
    result = _run(engine.execute_pipeline(pipeline, runner=fake_runner, inputs={"host": "override.example"}))
    assert result["ok"] is False
    assert result["status"] == "failed"
    assert result["run_id"]
    assert result["inputs"]["host"] == "override.example"
    assert result["variables"]["url"] == "https://override.example"
    assert result["variables"]["nested"] == {"name": "override.example"}
    assert [step["id"] for step in result["steps"]] == ["resolve", "noisy", "skipped", "bad-condition", "uses-named"]
    assert result["steps"][0]["status"] == "passed"
    assert result["steps"][0]["artifacts"][0]["name"] == "result.json"
    assert result["steps"][0]["artifacts"][0]["content_type"] == "application/json"
    assert result["steps"][0]["artifacts"][0]["truncated"] is True
    assert result["steps"][0]["artifacts"][1]["content"] == "ok"
    assert result["steps"][1]["attempts"] == 1
    assert result["steps"][1]["condition"] == "{{steps.resolve.ok}} == true"
    assert result["steps"][1]["condition_met"] is True
    assert result["steps"][2]["skipped"] is True
    assert result["steps"][2]["status"] == "skipped"
    assert result["steps"][3]["status"] == "failed"
    assert "Invalid condition" in result["steps"][3]["result"]["error"]
    assert result["steps"][4]["values"]["name"] == "resolved"
    assert result["steps"][4]["values"]["var"] == "override.example"
    assert result["stages"][0]["status"] == "passed"
    assert result["stages"][1]["status"] == "failed"
    assert result["stages"][2]["status"] == "passed"
    assert result["stopped_early"] is False
    assert result["steps"][0]["retries"] == 1
    assert result["steps"][1]["timeout"] == 20
    assert calls[0][1] == {"target": "override.example", "url": "https://override.example"}
    assert calls[0][2] == 5
    assert calls[1][2] == 20
    assert any(log["stream"] == "stdout" and log["text"] == "hello stdout" for log in result["logs"])
    assert any(log["stream"] == "stderr" and log["level"] == "warning" for log in result["logs"])
    assert any(log["level"] == "error" and "invalid condition" in log["message"] for log in result["logs"])
    assert any(log["stream"] == "system" and "skipped" in log["message"] for log in result["logs"])
    assert len(result["artifacts"]) >= 3

    calls.clear()

    async def stop_runner(command: str, values: dict[str, Any], **kwargs: Any) -> CommandResult:
        calls.append((command, values, kwargs.get("timeout")))
        return CommandResult(command, False, 3, 1.0, stderr="err", values=values)

    stopped = _run(engine.execute_pipeline({
        "name": "stop",
        "stop_on_error": True,
        "stages": [{"name": "A"}, {"name": "B"}],
        "steps": [
            {"id": "a", "stage": "A", "command": "fail"},
            {"id": "b", "stage": "B", "command": "never"},
        ],
    }, runner=stop_runner))
    assert stopped["stopped_early"] is True
    invalid_stop = _run(engine.execute_pipeline({
        "name": "invalid-stop",
        "stop_on_error": True,
        "stages": [{"name": "A"}, {"name": "B"}],
        "steps": [
            {"id": "a", "stage": "A", "command": "never", "condition": "true $"},
            {"id": "b", "stage": "B", "command": "never"},
        ],
    }, runner=stop_runner))
    assert invalid_stop["ok"] is False
    assert invalid_stop["stopped_early"] is True
    assert len(invalid_stop["steps"]) == 1
    assert invalid_stop["stages"][1]["status"] == "pending"
    assert stopped["ok"] is False
    assert stopped["stopped_early"] is True
    assert len(stopped["steps"]) == 1
    assert stopped["stages"][0]["status"] == "failed"
    assert stopped["stages"][1]["status"] == "pending"
    assert any(log["stream"] == "stderr" and log["level"] == "error" for log in stopped["logs"])
    assert any("failed in" in log.get("message", "") and "err" not in log["message"] for log in stopped["logs"])


def test_engine_edge_cases_and_default_runner(monkeypatch):
    """Engine handles invalid inputs, empty/skipped stages and the default runner."""
    async def all_skip(command: str, values: dict[str, Any], **kwargs: Any) -> CommandResult:
        return CommandResult(command, True, 0, 1.0, values=values)

    skipped = _run(engine.execute_pipeline({
        "name": "skip",
        "steps": [{"command": "dns idn", "condition": "false", "stage": "S"}],
    }, runner=all_skip))
    assert skipped["ok"] is True
    assert skipped["steps"][0]["status"] == "skipped"
    assert skipped["stages"][0]["status"] == "skipped"

    no_steps = _run(engine.execute_pipeline({
        "name": "empty",
        "stages": [{"name": "A"}, {"name": "B"}],
        "steps": [],
    }, runner=all_skip))
    assert no_steps["steps"] == []
    assert [stage["status"] for stage in no_steps["stages"]] == ["pending", "pending"]
    assert no_steps["ok"] is True

    with pytest.raises(TypeError, match="inputs"):
        _run(engine.execute_pipeline({"name": "x", "steps": []}, inputs=[], runner=all_skip))
    with pytest.raises(TypeError, match="Step 1"):
        _run(engine.execute_pipeline({"name": "x", "steps": ["bad"]}, runner=all_skip))

    default_calls: list[str] = []

    async def fake_default(command: str, values: dict[str, Any], **kwargs: Any) -> CommandResult:
        default_calls.append(command)
        return CommandResult(command, True, 0, 1.0, values=values)

    monkeypatch.setattr("nadzoring.web.runner.run_command", fake_default)
    default_result = _run(engine.execute_pipeline({"name": "default", "steps": [{"command": "dns idn"}]}))
    assert default_result["ok"] is True
    assert default_calls == ["dns idn"]

    monkeypatch.setattr(engine, "_serialize_artifact", lambda content: ("cut", "text/plain; charset=utf-8", 3, True))
    assert engine._serialize_artifact("ignored")[0] == "cut"

    assert templates.lookup({"steps": [{"a": 1}]}, "steps[0].a") == 1
    assert templates.lookup({"steps": {"0": {"a": 1}}}, "steps.0.a") == 1
    assert templates.lookup({"steps": {"id": {"a": 1}}}, "steps.id.a") == 1
    assert templates.render_string("{{missing}}x", {}) == "x"


def test_pipeline_cli_helpers_and_commands(tmp_path, monkeypatch):
    """Pipeline CLI validates, imports, exports, lists, shows and runs files."""
    runner_cli = CliRunner()
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    source = tmp_path / "pipeline.yaml"
    template = files.pipeline_template("cli-demo")
    files.write_pipeline_file(source, files.pipeline_template("cli-demo"))

    parsed = pipeline_commands._parse_inputs(('host="example.org"', "count=2", "flag=true", "raw=hello"))
    assert parsed == {"host": "example.org", "count": 2, "flag": True, "raw": "hello"}
    with pytest.raises(Exception, match="KEY=VALUE"):
        pipeline_commands._parse_inputs(("broken",))
    with pytest.raises(Exception, match="Invalid input name"):
        pipeline_commands._parse_inputs(("bad key=1",))

    created = runner_cli.invoke(pipeline_commands.pipeline_group, ["init", str(source), "--name", "cli-demo", "-o", "json"])
    assert created.exit_code == 1  # file already exists without --force
    assert "already exists" in created.output
    forced = runner_cli.invoke(
        pipeline_commands.pipeline_group,
        ["init", str(source), "--name", "cli-demo", "--force", "-o", "json"],
    )
    assert forced.exit_code == 0, forced.output
    assert json.loads(forced.output)[0]["format"] == "yaml"

    validated = runner_cli.invoke(pipeline_commands.pipeline_group, ["validate", str(source), "-o", "json"])
    assert validated.exit_code == 0, validated.output
    assert json.loads(validated.output)[0]["valid"] is True

    bad_file = tmp_path / "bad.yaml"
    bad_file.write_text("name: bad\nsteps: []\n", encoding="utf-8")
    invalid = runner_cli.invoke(pipeline_commands.pipeline_group, ["validate", str(bad_file)])
    assert invalid.exit_code != 0 and "Invalid pipeline" in invalid.output
    invalid_show = runner_cli.invoke(pipeline_commands.pipeline_group, ["show", str(bad_file)])
    assert invalid_show.exit_code != 0 and "Invalid pipeline" in invalid_show.output

    shown = runner_cli.invoke(pipeline_commands.pipeline_group, ["show", str(source), "-o", "json"])
    assert shown.exit_code == 0, shown.output
    shown_data = json.loads(shown.output)[0]
    assert shown_data["name"] == "cli-demo"
    assert shown_data["source"] == str(source)

    missing_path = runner_cli.invoke(pipeline_commands.pipeline_group, ["show", str(tmp_path / "missing.yaml")])
    assert missing_path.exit_code != 0 and "not found" in missing_path.output
    unknown_name = runner_cli.invoke(pipeline_commands.pipeline_group, ["show", "unknown-name"])
    assert unknown_name.exit_code != 0 and "Unknown pipeline" in unknown_name.output

    imported = runner_cli.invoke(
        pipeline_commands.pipeline_group,
        ["import", str(source), "--name", "imported-name", "-o", "json"],
    )
    assert imported.exit_code == 0, imported.output
    imported_data = json.loads(imported.output)[0]
    assert imported_data["name"] == "imported-name"
    assert imported_data["status"] == "imported"
    store_file = tmp_path / "state" / "nadzoring" / "pipelines.json"
    assert store_file.is_file()

    listed = runner_cli.invoke(pipeline_commands.pipeline_group, ["list", "-o", "json"])
    assert listed.exit_code == 0, listed.output
    assert json.loads(listed.output)[0]["name"] == "imported-name"

    shown_stored = runner_cli.invoke(
        pipeline_commands.pipeline_group,
        ["show", "imported-name", "-o", "json"],
    )
    assert shown_stored.exit_code == 0
    assert json.loads(shown_stored.output)[0]["source"].startswith("store:")

    destination = tmp_path / "exported.json"
    exported = runner_cli.invoke(
        pipeline_commands.pipeline_group,
        ["export", "imported-name", "--file", str(destination), "--format", "json", "-o", "json"],
    )
    assert exported.exit_code == 0, exported.output
    assert json.loads(exported.output)[0]["format"] == "json"
    assert json.loads(destination.read_text(encoding="utf-8"))["name"] == "imported-name"
    duplicate = runner_cli.invoke(
        pipeline_commands.pipeline_group,
        ["export", "imported-name", "--file", str(destination)],
    )
    assert duplicate.exit_code != 0 and "already exists" in duplicate.output
    forced_export = runner_cli.invoke(
        pipeline_commands.pipeline_group,
        ["export", "imported-name", "--file", str(destination), "--force", "-o", "json"],
    )
    assert forced_export.exit_code == 0

    invalid_import = runner_cli.invoke(pipeline_commands.pipeline_group, ["import", str(bad_file)])
    assert invalid_import.exit_code != 0

    calls: list[dict[str, Any]] = []

    async def fake_execute(pipeline: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        calls.append({"pipeline": pipeline, **kwargs})
        if kwargs.get("inputs", {}).get("fail"):
            return {
                "run_id": "r1",
                "pipeline": {"id": None, "name": pipeline["name"]},
                "ok": False,
                "status": "failed",
                "steps": [
                    {
                        "id": "step_1",
                        "stage": "main",
                        "label": "fail",
                        "command": "dns idn",
                        "status": "failed",
                        "attempts": 1,
                        "condition_met": True,
                        "result": {"duration_ms": 2.0, "error": "boom"},
                        "artifacts": [{"name": "a.txt"}],
                    },
                ],
                "duration_ms": 2.0,
            }
        return {"run_id": "r0", "pipeline": {"name": pipeline["name"]}, "ok": True, "status": "passed", "steps": [], "duration_ms": 0.5}

    monkeypatch.setattr(pipeline_commands, "execute_pipeline", fake_execute)
    tried = tmp_path / "run.yaml"
    files.write_pipeline_file(tried, {
        "version": 1,
        "name": "run-demo",
        "inputs": {"host": "example.com"},
        "steps": [{"command": "dns idn", "values": {"names": ["{{inputs.host}}"]}}],
    })
    executed = runner_cli.invoke(
        pipeline_commands.pipeline_group,
        ["run", "-o", "json", str(tried), "--input", "host=example.org", "--timeout", "12"],
    )
    assert executed.exit_code == 0, executed.output
    executed_rows = json.loads(executed.output)
    assert executed_rows[0]["pipeline"] == "run-demo"
    assert executed_rows[0]["status"] == "passed"
    assert calls[-1]["inputs"] == {"host": "example.org"}
    assert calls[-1]["timeout"] == 12.0

    failed = runner_cli.invoke(
        pipeline_commands.pipeline_group,
        ["run", "-o", "json", str(tried), "--input", "fail=true"],
    )
    assert failed.exit_code == 1
    failed_rows = json.loads(failed.output)
    assert failed_rows[0]["status"] == "failed"
    assert failed_rows[0]["artifacts"] == "a.txt"

    bad_input = runner_cli.invoke(
        pipeline_commands.pipeline_group,
        ["run", str(tried), "--input", "broken"],
    )
    assert bad_input.exit_code != 0
    invalid_run = runner_cli.invoke(pipeline_commands.pipeline_group, ["run", str(bad_file)])
    assert invalid_run.exit_code != 0 and "Invalid pipeline" in invalid_run.output

    async def raising_execute(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise ValueError("runner exploded")

    monkeypatch.setattr(pipeline_commands, "execute_pipeline", raising_execute)
    raised = runner_cli.invoke(pipeline_commands.pipeline_group, ["run", str(tried)])
    assert raised.exit_code != 0 and "runner exploded" in raised.output

    monkeypatch.setattr(pipeline_commands, "write_pipeline_file", lambda *_a, **_k: (_ for _ in ()).throw(OSError("disk")))
    write_error = runner_cli.invoke(pipeline_commands.pipeline_group, ["init", str(tmp_path / "new.yaml")])
    assert write_error.exit_code != 0 and "disk" in write_error.output
    monkeypatch.setattr(pipeline_commands, "write_pipeline_file", lambda *_a, **_k: (_ for _ in ()).throw(ValueError("bad fmt")))
    export_error = runner_cli.invoke(
        pipeline_commands.pipeline_group,
        ["export", str(source), "--file", str(tmp_path / "out.yaml")],
    )
    assert export_error.exit_code != 0 and "bad fmt" in export_error.output


def test_pipeline_exact_template_files_and_cli_row_contracts(tmp_path):
    """Portable template, serialisers and CLI row builders are exact contracts."""
    expected_template = {
        "version": 1,
        "name": "example-pipeline",
        "description": "Example pipeline generated by nadzoring pipeline init",
        "stop_on_error": True,
        "timeout": 60.0,
        "inputs": {"domain": "example.com"},
        "variables": {"source": "pipeline-template"},
        "stages": [
            {
                "name": "Inspect",
                "description": "Check internationalized domain names",
                "steps": [
                    {
                        "id": "idn",
                        "label": "Check IDN domains",
                        "command": "dns idn",
                        "values": {"names": ["{{inputs.domain}}"]},
                        "retries": 0,
                        "timeout": None,
                        "continue_on_error": False,
                        "artifacts": [
                            {
                                "name": "idn-summary.json",
                                "content": {
                                    "domain": "{{inputs.domain}}",
                                    "source": "{{variables.source}}",
                                    "result": "{{steps.idn.data}}",
                                },
                            },
                        ],
                    },
                ],
            },
            {
                "name": "Verify",
                "description": "Repeat the check only when the first step passed",
                "steps": [
                    {
                        "id": "verify",
                        "label": "Repeat IDN check",
                        "command": "dns idn",
                        "values": {"names": ["{{inputs.domain}}"]},
                        "condition": "{{steps.idn.ok}} == true",
                        "retries": 0,
                        "timeout": None,
                        "continue_on_error": False,
                    },
                ],
            },
        ],
    }
    assert files.pipeline_template() == expected_template
    custom = files.pipeline_template("custom")
    assert custom["name"] == "custom"
    assert {key: value for key, value in custom.items() if key != "name"} == {
        key: value for key, value in expected_template.items() if key != "name"
    }

    assert files.dump_pipeline_document({"name": "тест"}, fmt="json") == '{\n  "name": "тест"\n}\n'
    assert files.dump_pipeline_document({"z": 1, "a": {"b": True}}, fmt="yaml") == "z: 1\na:\n  b: true\n"
    assert files.dump_pipeline_document({"name": "тест"}) == "name: тест\n"

    rows = pipeline_commands._step_rows({
        "run_id": "run1",
        "ok": False,
        "pipeline": {"name": "pipe"},
        "steps": [
            {
                "stage": "S",
                "id": "s1",
                "label": "L",
                "command": "dns idn",
                "status": "failed",
                "attempts": 2,
                "condition_met": False,
                "result": {"duration_ms": 3.5, "error": "boom"},
                "artifacts": [{"name": "a.txt"}, {"name": "b.json"}],
            },
            {"stage": "T", "id": "s2", "command": "cmd"},
            {"id": "s3", "result": {"duration_ms": None}, "artifacts": [{}]},
        ],
    })
    assert rows == [
        {
            "pipeline": "pipe",
            "run_id": "run1",
            "pipeline_ok": False,
            "stage": "S",
            "step_id": "s1",
            "label": "L",
            "command": "dns idn",
            "status": "failed",
            "attempts": 2,
            "duration_ms": 3.5,
            "condition_met": False,
            "artifacts": "a.txt, b.json",
            "error": "boom",
        },
        {
            "pipeline": "pipe",
            "run_id": "run1",
            "pipeline_ok": False,
            "stage": "T",
            "step_id": "s2",
            "label": "",
            "command": "cmd",
            "status": "",
            "attempts": 0,
            "duration_ms": 0.0,
            "condition_met": True,
            "artifacts": "",
            "error": "",
        },
        {
            "pipeline": "pipe",
            "run_id": "run1",
            "pipeline_ok": False,
            "stage": "",
            "step_id": "s3",
            "label": "",
            "command": "",
            "status": "",
            "attempts": 0,
            "duration_ms": None,
            "condition_met": True,
            "artifacts": "",
            "error": "",
        },
    ]
    assert pipeline_commands._step_rows({"ok": True}) == [{
        "pipeline": "",
        "run_id": "",
        "pipeline_ok": True,
        "stage": "",
        "step_id": "",
        "label": "",
        "command": "",
        "status": "passed",
        "attempts": 0,
        "duration_ms": 0.0,
        "condition_met": True,
        "artifacts": "",
        "error": "",
    }]
    assert pipeline_commands._step_rows({"ok": False, "duration_ms": 1.25})[0]["status"] == "failed"
    assert pipeline_commands._step_rows({"ok": False, "duration_ms": 1.25})[0]["duration_ms"] == 1.25
    assert pipeline_commands._summary({
        "id": "i",
        "name": "n",
        "description": "d",
        "stages": [{}, {}],
        "steps": [{}, {}, {}],
        "updated": "u",
    }) == {"id": "i", "name": "n", "description": "d", "stages": 2, "steps": 3, "updated": "u"}
    assert pipeline_commands._summary({}) == {
        "id": "",
        "name": "",
        "description": "",
        "stages": 0,
        "steps": 0,
        "updated": "",
    }


def test_export_document_exact_shape_and_fallback():
    """Exported documents have exact keys and defaults."""
    normalised = schema.normalise_pipeline({
        "version": 1,
        "name": "rich",
        "description": "desc",
        "stop_on_error": False,
        "timeout": 12,
        "inputs": {"host": "example.com"},
        "variables": {"url": "https://{{inputs.host}}"},
        "stages": [
            {
                "name": "Recon",
                "description": "discover",
                "steps": [
                    {
                        "id": "idn",
                        "label": "Check",
                        "command": "dns idn",
                        "values": {"names": ["{{inputs.host}}"]},
                        "retries": 2,
                        "timeout": 3,
                        "condition": "{{inputs.host}} != ''",
                        "continue_on_error": True,
                        "artifacts": [{"name": "a.txt", "content": "x"}],
                    },
                ],
            },
            {
                "name": "Verify",
                "steps": [{"command": "dns idn", "values": {"names": ["example.org"]}}],
            },
        ],
    }, catalog_index())
    assert schema.export_pipeline_document(normalised) == {
        "version": 1,
        "name": "rich",
        "description": "desc",
        "stop_on_error": False,
        "timeout": 12.0,
        "inputs": {"host": "example.com"},
        "variables": {"url": "https://{{inputs.host}}"},
        "stages": [
            {
                "name": "Recon",
                "description": "discover",
                "steps": [
                    {
                        "id": "idn",
                        "label": "Check",
                        "command": "dns idn",
                        "values": {"names": ["{{inputs.host}}"]},
                        "retries": 2,
                        "timeout": 3.0,
                        "continue_on_error": True,
                        "condition": "{{inputs.host}} != ''",
                        "artifacts": [{"name": "a.txt", "content": "x"}],
                    },
                ],
            },
            {
                "name": "Verify",
                "description": "",
                "steps": [
                    {
                        "id": "step_2",
                        "label": "",
                        "command": "dns idn",
                        "values": {"names": ["example.org"]},
                        "retries": 0,
                        "timeout": None,
                        "continue_on_error": False,
                    },
                ],
            },
        ],
    }
    assert schema.export_pipeline_document({
        "name": "legacy",
        "stages": [{"name": "A"}, "bad", {"bad": 1}],
        "steps": [{"command": "dns idn", "stage": "B"}, "bad"],
    }) == {
        "version": 1,
        "name": "legacy",
        "description": "",
        "stop_on_error": True,
        "timeout": None,
        "inputs": {},
        "variables": {},
        "stages": [
            {"name": "A", "description": "", "steps": []},
            {
                "name": "B",
                "description": "",
                "steps": [
                    {
                        "id": "",
                        "label": "",
                        "command": "dns idn",
                        "values": {},
                        "retries": 0,
                        "timeout": None,
                        "continue_on_error": False,
                    },
                ],
            },
        ],
    }


def test_engine_exact_helpers_and_full_result(monkeypatch):
    """Engine internal helpers and full result are exact contracts."""
    assert engine._synthetic_result("cmd", ok=True, values={"a": 1}) == {
        "command": "cmd",
        "ok": True,
        "exit_code": None,
        "duration_ms": 0.0,
        "stdout": "",
        "stderr": "",
        "data": None,
        "error": None,
        "timed_out": False,
        "values": {"a": 1},
    }
    assert engine._synthetic_result("cmd", ok=False, error="bad", values={})["error"] == "bad"

    context = engine._build_context({
        "id": "p1",
        "name": "pipe",
        "inputs": {"a": "1", "b": "2"},
        "variables": {"u": "{{inputs.a}}", "nested": ["{{inputs.b}}"]},
    }, {"b": "override"})
    assert context == {
        "inputs": {"a": "1", "b": "override"},
        "variables": {"u": "1", "nested": ["override"]},
        "steps": {},
        "pipeline": {"id": "p1", "name": "pipe"},
    }
    assert engine._build_context({"name": "plain", "inputs": "bad", "variables": []}, None) == {
        "inputs": {},
        "variables": {},
        "steps": {},
        "pipeline": {"id": None, "name": "plain"},
    }

    assert engine._base_entry(
        position=1,
        step_id="s",
        stage="S",
        command="cmd",
        label="L",
        values={"a": 1},
        attempts=2,
        retries=1,
        timeout=5.0,
        condition="true",
        condition_met=True,
        skipped=False,
        status="passed",
        result={"ok": True},
        artifacts=[{"name": "a"}],
    ) == {
        "index": 1,
        "id": "s",
        "stage": "S",
        "command": "cmd",
        "label": "L",
        "values": {"a": 1},
        "attempts": 2,
        "retries": 1,
        "timeout": 5.0,
        "condition": "true",
        "condition_met": True,
        "skipped": False,
        "status": "passed",
        "result": {"ok": True},
        "artifacts": [{"name": "a"}],
    }

    assert engine._serialize_artifact("hello") == ("hello", "text/plain; charset=utf-8", 5, False)
    assert engine._serialize_artifact({"a": 1}) == (
        '{\n  "a": 1\n}',
        "application/json",
        12,
        False,
    )
    monkeypatch.setattr(engine, "MAX_ARTIFACT_BYTES", 4)
    assert engine._serialize_artifact("abcdef") == ("abcd\n... truncated ...", "text/plain; charset=utf-8", 22, True)
    monkeypatch.undo()

    collected: list[dict[str, Any]] = []
    artifacts = engine._collect_artifacts(
        [
            {"name": "data.json", "content": {"value": "{{inputs.v}}"}},
            {"name": "text.txt", "content": "{{inputs.v}}"},
            "bad",
            {"content": "missing"},
        ],
        {"inputs": {"v": "x"}},
        step_id="s",
        stage="S",
        collected=collected,
    )
    assert artifacts == [
        {
            "name": "data.json",
            "step_id": "s",
            "stage": "S",
            "content": '{\n  "value": "x"\n}',
            "content_type": "application/json",
            "size": 18,
            "truncated": False,
        },
        {
            "name": "text.txt",
            "step_id": "s",
            "stage": "S",
            "content": "x",
            "content_type": "text/plain; charset=utf-8",
            "size": 1,
            "truncated": False,
        },
    ]
    assert collected == artifacts
    assert engine._collect_artifacts("bad", {}, step_id="s", stage="S", collected=[]) == []

    logs: list[dict[str, Any]] = []
    engine._step_logs(
        logs,
        stage="S",
        step_id="s",
        label="L",
        result=CommandResult("cmd", True, 0, 2.5, stdout="out", stderr="warn", error=None),
    )
    engine._step_logs(
        logs,
        stage="S",
        step_id="f",
        label="F",
        result=CommandResult("cmd", False, 2, 4.0, stdout="", stderr="err", error="boom"),
    )
    assert logs == [
        {"stage": "S", "step_id": "s", "level": "info", "stream": "stdout", "text": "out"},
        {"stage": "S", "step_id": "s", "level": "warning", "stream": "stderr", "text": "warn"},
        {"stage": "S", "step_id": "s", "level": "info", "stream": "system", "message": "L passed in 2.50 ms"},
        {"stage": "S", "step_id": "f", "level": "error", "stream": "stderr", "text": "err"},
        {"stage": "S", "step_id": "f", "level": "error", "stream": "system", "message": "F failed in 4.00 ms: boom"},
    ]

    stage_results = [
        {"stage": "A", "skipped": False, "status": "passed", "result": {"duration_ms": 1.5}},
        {"stage": "A", "skipped": True, "status": "skipped", "result": {"duration_ms": 0.5}},
        {"stage": "B", "skipped": False, "status": "failed", "result": {"duration_ms": 2.0}},
        {"stage": "C", "skipped": True, "status": "skipped", "result": {"duration_ms": 0.0}},
        {"stage": "D", "skipped": False, "status": "passed", "result": {"duration_ms": 3.0}},
    ]
    pipeline_stages = [
        {"name": "A", "description": "alpha"},
        {"name": "B"},
        {"name": "C"},
        {"name": "Pending"},
        "bad",
        {"name": "A"},
    ]
    assert engine._stage_summaries({"stages": pipeline_stages}, stage_results) == [
        {"name": "A", "description": "alpha", "status": "passed", "ok": True, "steps": 2, "duration_ms": 2.0},
        {"name": "B", "description": "", "status": "failed", "ok": False, "steps": 1, "duration_ms": 2.0},
        {"name": "C", "description": "", "status": "skipped", "ok": True, "steps": 1, "duration_ms": 0.0},
        {"name": "Pending", "description": "", "status": "pending", "ok": True, "steps": 0, "duration_ms": 0.0},
        {"name": "D", "description": "", "status": "passed", "ok": True, "steps": 1, "duration_ms": 3.0},
    ]

    async def exact_runner(command: str, values: dict[str, Any], **kwargs: Any) -> CommandResult:
        return CommandResult(command, True, 0, 1.0, stdout="out", values=values)

    times = iter([10.0, 10.123456])
    stamps = iter(["t0", "t1"])
    monkeypatch.setattr(engine, "perf_counter", lambda: next(times))
    monkeypatch.setattr(engine, "utc_now", lambda: next(stamps))
    result = _run(engine.execute_pipeline({
        "id": "p1",
        "name": "exact",
        "description": "desc",
        "inputs": {"v": "default"},
        "variables": {},
        "stages": [{"name": "S", "description": "stage"}],
        "steps": [
            {
                "id": "a",
                "stage": "S",
                "command": "cmd",
                "label": "L",
                "values": {"x": "{{inputs.v}}"},
                "timeout": 5,
                "retries": 2,
                "artifacts": [{"name": "f.txt", "content": "{{steps.0.stdout}}-{{steps.a.stdout}}"}],
            },
        ],
    }, runner=exact_runner, inputs={"v": "value"}, timeout=9))
    assert set(result) == {
        "run_id",
        "pipeline",
        "status",
        "ok",
        "steps",
        "stages",
        "logs",
        "artifacts",
        "inputs",
        "variables",
        "stopped_early",
        "started_at",
        "finished_at",
        "duration_ms",
    }
    assert len(result["run_id"]) == 12
    result.pop("run_id")
    artifact = {
        "name": "f.txt",
        "step_id": "a",
        "stage": "S",
        "content": "out-out",
        "content_type": "text/plain; charset=utf-8",
        "size": 7,
        "truncated": False,
    }
    assert result == {
        "pipeline": {"id": "p1", "name": "exact", "description": "desc"},
        "status": "passed",
        "ok": True,
        "steps": [
            {
                "index": 0,
                "id": "a",
                "stage": "S",
                "command": "cmd",
                "label": "L",
                "values": {"x": "value"},
                "attempts": 1,
                "retries": 2,
                "timeout": 5,
                "condition": None,
                "condition_met": True,
                "skipped": False,
                "status": "passed",
                "result": {
                    "command": "cmd",
                    "ok": True,
                    "exit_code": 0,
                    "duration_ms": 1.0,
                    "stdout": "out",
                    "stderr": "",
                    "data": None,
                    "error": None,
                    "timed_out": False,
                    "values": {"x": "value"},
                },
                "artifacts": [artifact],
            },
        ],
        "stages": [{"name": "S", "description": "stage", "status": "passed", "ok": True, "steps": 1, "duration_ms": 1.0}],
        "logs": [
            {"stage": "S", "step_id": "a", "level": "info", "stream": "stdout", "text": "out"},
            {"stage": "S", "step_id": "a", "level": "info", "stream": "system", "message": "L passed in 1.00 ms"},
        ],
        "artifacts": [artifact],
        "inputs": {"v": "value"},
        "variables": {},
        "stopped_early": False,
        "started_at": "t0",
        "finished_at": "t1",
        "duration_ms": 123.46,
    }

    minimal_times = iter([1.0, 2.0])
    minimal_stamps = iter(["m0", "m1"])
    monkeypatch.setattr(engine, "perf_counter", lambda: next(minimal_times))
    monkeypatch.setattr(engine, "utc_now", lambda: next(minimal_stamps))
    minimal = _run(engine.execute_pipeline({"name": "minimal"}, runner=exact_runner))
    assert minimal["pipeline"] == {"id": None, "name": "minimal", "description": ""}
    assert minimal["steps"] == []
    assert minimal["stages"] == []
    assert minimal["logs"] == []
    assert minimal["artifacts"] == []
    assert minimal["status"] == "passed"
    assert minimal["ok"] is True


def test_engine_exact_defaults_and_branches(monkeypatch):
    """Engine defaults, skipped/invalid branches and stop/continue rules are exact."""
    calls: list[dict[str, Any]] = []

    async def capture_runner(command: str, values: Any, **kwargs: Any) -> CommandResult:
        calls.append({"command": command, "values": values, **kwargs})
        if command == "fail":
            return CommandResult(command, False, 2, 1.0, stderr="err", error="bad", values=values if isinstance(values, dict) else {})
        return CommandResult(command, True, 0, 1.0, stdout="out", values=values if isinstance(values, dict) else {})

    assert engine._condition_state({}, {}) == (None, True, None)
    assert engine._condition_state({"condition": "   "}, {}) == (None, True, None)
    assert engine._condition_state({"condition": "true"}, {}) == ("true", True, None)
    assert engine._condition_state({"condition": "true $"}, {}) == (
        "true $",
        False,
        "Unexpected character in condition: '$'",
    )

    entries = [{"id": "dns idn"}]
    defaults = _run(engine.execute_pipeline({
        "name": "defaults",
        "steps": [
            {},
            {"values": "not-a-dict"},
            {"command": "fail", "retries": 2, "timeout": 6, "continue_on_error": True},
            {"command": "last"},
        ],
        "stop_on_error": True,
    }, runner=capture_runner, entries=entries, timeout=4))
    first = defaults["steps"][0]
    assert first["index"] == 0
    assert first["id"] == "step_1"
    assert first["stage"] == "main"
    assert first["command"] == ""
    assert first["label"] == ""
    assert first["values"] == {}
    assert first["attempts"] == 1
    assert first["retries"] == 0
    assert first["timeout"] == 4
    assert first["condition"] is None
    assert first["condition_met"] is True
    assert first["skipped"] is False
    assert first["status"] == "passed"
    assert first["artifacts"] == []
    assert defaults["steps"][1]["id"] == "step_2"
    assert defaults["steps"][1]["command"] == ""
    assert defaults["steps"][1]["values"] == {}
    assert calls[0] == {"command": "", "values": {}, "timeout": 4, "entries": entries}
    assert calls[1] == {"command": "", "values": "not-a-dict", "timeout": 4, "entries": entries}
    failing = defaults["steps"][2]
    assert failing["id"] == "step_3"
    assert failing["retries"] == 2
    assert failing["timeout"] == 6
    assert failing["attempts"] == 3
    assert failing["status"] == "failed"
    assert defaults["steps"][3]["id"] == "step_4"
    assert defaults["steps"][3]["status"] == "passed"
    assert defaults["ok"] is False
    assert defaults["stopped_early"] is False

    calls.clear()
    stop_default = _run(engine.execute_pipeline({
        "name": "stop-default",
        "steps": [{"command": "fail"}, {"command": "never"}],
    }, runner=capture_runner))
    assert stop_default["stopped_early"] is True
    assert len(stop_default["steps"]) == 1
    assert [call["command"] for call in calls] == ["fail"]

    calls.clear()
    continue_all = _run(engine.execute_pipeline({
        "name": "continue",
        "stop_on_error": False,
        "steps": [{"command": "fail"}, {"command": "after"}],
    }, runner=capture_runner))
    assert continue_all["stopped_early"] is False
    assert [call["command"] for call in calls] == ["fail", "after"]

    calls.clear()
    skipped = _run(engine.execute_pipeline({
        "name": "skipped",
        "stages": [{"name": "A"}, {"name": "B"}],
        "steps": [
            {"id": "s", "stage": "A", "command": "cmd", "condition": "false"},
            {
                "id": "after",
                "stage": "B",
                "command": "after",
                "values": {
                    "indexed": "{{steps.0.command}}",
                    "named": "{{steps.s.ok}}",
                    "stdout": "{{steps.s.stdout}}",
                },
            },
        ],
    }, runner=capture_runner, timeout=7))
    assert skipped["steps"][0] == {
        "index": 0,
        "id": "s",
        "stage": "A",
        "command": "cmd",
        "label": "cmd",
        "values": {},
        "attempts": 0,
        "retries": 0,
        "timeout": 7,
        "condition": "false",
        "condition_met": False,
        "skipped": True,
        "status": "skipped",
        "result": {
            "command": "cmd",
            "ok": True,
            "exit_code": None,
            "duration_ms": 0.0,
            "stdout": "",
            "stderr": "",
            "data": None,
            "error": None,
            "timed_out": False,
            "values": {},
        },
        "artifacts": [],
    }
    assert skipped["steps"][1]["values"] == {"indexed": "cmd", "named": "True", "stdout": ""}
    assert [log for log in skipped["logs"] if log["step_id"] == "s"] == [{
        "stage": "A",
        "step_id": "s",
        "level": "info",
        "stream": "system",
        "message": "cmd skipped: condition not met",
    }]
    assert skipped["stages"] == [
        {"name": "A", "description": "", "status": "skipped", "ok": True, "steps": 1, "duration_ms": 0.0},
        {"name": "B", "description": "", "status": "passed", "ok": True, "steps": 1, "duration_ms": 1.0},
    ]

    calls.clear()
    invalid = _run(engine.execute_pipeline({
        "name": "invalid",
        "stages": [{"name": "A"}],
        "steps": [
            {"id": "bad", "stage": "A", "command": "cmd", "condition": "true $", "continue_on_error": True},
            {
                "id": "next",
                "stage": "A",
                "command": "next",
                "values": {
                    "indexed": "{{steps.0.command}}",
                    "named": "{{steps.bad.ok}}",
                    "command": "{{steps.bad.command}}",
                },
            },
        ],
    }, runner=capture_runner, timeout=7))
    assert invalid["steps"][0] == {
        "index": 0,
        "id": "bad",
        "stage": "A",
        "command": "cmd",
        "label": "cmd",
        "values": {},
        "attempts": 0,
        "retries": 0,
        "timeout": 7,
        "condition": "true $",
        "condition_met": False,
        "skipped": False,
        "status": "failed",
        "result": {
            "command": "cmd",
            "ok": False,
            "exit_code": None,
            "duration_ms": 0.0,
            "stdout": "",
            "stderr": "",
            "data": None,
            "error": "Invalid condition: Unexpected character in condition: '$'",
            "timed_out": False,
            "values": {},
        },
        "artifacts": [],
    }
    assert [log for log in invalid["logs"] if log["step_id"] == "bad"] == [{
        "stage": "A",
        "step_id": "bad",
        "level": "error",
        "stream": "system",
        "message": "cmd failed: invalid condition: Unexpected character in condition: '$'",
    }]
    assert invalid["steps"][1]["status"] == "passed"
    assert invalid["steps"][1]["values"] == {"indexed": "cmd", "named": "False", "command": "cmd"}


def test_schema_exact_normalisation_boundaries_and_errors():
    """Schema exact normalisation, boundary values and exact validation errors."""
    index = catalog_index()
    assert schema.normalise_pipeline(_valid_payload(), index) == {
        "version": 1,
        "name": "chain",
        "description": "",
        "stop_on_error": True,
        "timeout": None,
        "inputs": {},
        "variables": {},
        "stages": [{"name": "main", "description": ""}],
        "steps": [
            {
                "id": "step_1",
                "stage": "main",
                "command": "dns idn",
                "values": {},
                "label": "",
                "retries": 0,
                "timeout": None,
                "condition": None,
                "continue_on_error": False,
                "artifacts": [],
            },
        ],
    }
    boundary = schema.normalise_pipeline({
        "name": "n" * 100,
        "description": "d" * 500,
        "stop_on_error": False,
        "inputs": {"ratio": 1.5, "tuple": (1, 2), "flag": True, "none": None},
        "variables": {},
        "steps": [{"command": "dns idn"}],
    }, index)
    assert boundary["name"] == "n" * 100
    assert boundary["description"] == "d" * 500
    assert boundary["stop_on_error"] is False
    assert boundary["inputs"] == {"ratio": 1.5, "tuple": [1, 2], "flag": True, "none": None}

    exact_errors = [
        ([], TypeError, "Pipeline payload must be an object"),
        ({"steps": [{"command": "dns idn"}]}, ValueError, "Pipeline name is required"),
        (_valid_payload(name=" "), ValueError, "Pipeline name is required"),
        (_valid_payload(name="x" * 101), ValueError, "Pipeline name exceeds 100 characters"),
        (_valid_payload(description="x" * 501), ValueError, "Pipeline description exceeds 500 characters"),
        (_valid_payload(timeout=0), ValueError, "Pipeline timeout must be a number from 0 to 600 seconds"),
        (_valid_payload(variables=[]), TypeError, "variables must be an object"),
        (_valid_payload(variables={"bad key": 1}), ValueError, "Invalid variables key: bad key"),
        (_valid_payload(stop_on_error=False), object(), None),
    ]
    for payload, error_type, message in exact_errors[:-1]:
        with pytest.raises(error_type) as exc_info:
            schema.normalise_pipeline(payload, index)  # type: ignore[arg-type]
        assert str(exc_info.value) == message
    assert schema.normalise_pipeline(exact_errors[-1][0], index)["stop_on_error"] is False
    assert schema.normalise_pipeline({"name": "x", "stop_on_error": True, "steps": [{"command": "dns idn"}]}, index)["stop_on_error"] is True


def test_store_exact_created_updated_and_artifacts(tmp_path, monkeypatch):
    """Store record shapes and artifact metadata are exact contracts."""
    from types import SimpleNamespace

    monkeypatch.setattr(store, "utc_now", lambda: "T0")
    monkeypatch.setattr(store.uuid, "uuid4", lambda: SimpleNamespace(hex="0123456789abcdef"))
    store_path = tmp_path / "pipelines.json"
    index = catalog_index()
    created = store.create_pipeline(_valid_payload(name="exact"), index=index, path=store_path)
    assert created == {
        "id": "0123456789ab",
        "version": 1,
        "name": "exact",
        "description": "",
        "stop_on_error": True,
        "timeout": None,
        "inputs": {},
        "variables": {},
        "stages": [{"name": "main", "description": ""}],
        "steps": [
            {
                "id": "step_1",
                "stage": "main",
                "command": "dns idn",
                "values": {},
                "label": "",
                "retries": 0,
                "timeout": None,
                "condition": None,
                "continue_on_error": False,
                "artifacts": [],
            },
        ],
        "created": "T0",
        "updated": "T0",
    }
    monkeypatch.setattr(store, "utc_now", lambda: "T1")
    updated = store.update_pipeline(created["id"], _valid_payload(name="renamed"), index=index, path=store_path)
    assert updated is not None
    assert updated["created"] == "T0"
    assert updated["updated"] == "T1"
    assert updated["name"] == "renamed"

    artifacts = [
        "ignored",
        {
            "name": "first.txt",
            "step_id": "step",
            "stage": "Stage",
            "content": "hello",
            "content_type": "text/plain; charset=utf-8",
        },
        {"name": "data.json", "content": '{"a":1}', "content_type": "application/json", "truncated": True},
        {"name": "empty.txt"},
    ]
    metadata = store.save_run_artifacts(store_path, "run1", artifacts)
    assert metadata == [
        {
            "name": "first.txt",
            "step_id": "step",
            "stage": "Stage",
            "content_type": "text/plain; charset=utf-8",
            "size": 5,
            "truncated": False,
        },
        {
            "name": "data.json",
            "step_id": "",
            "stage": "",
            "content_type": "application/json",
            "size": 7,
            "truncated": True,
        },
        {
            "name": "empty.txt",
            "step_id": "",
            "stage": "",
            "content_type": "text/plain; charset=utf-8",
            "size": 0,
            "truncated": False,
        },
    ]
    assert store.artifact_path(store_path, "run1", "empty.txt").read_text(encoding="utf-8") == ""

    mixed_runs = tmp_path / "mixed-runs.json"
    mixed_runs.write_text(
        json.dumps([
            {"run_id": 5},
            {"id": "only-id"},
            {"run_id": "r", "id": 3},
            {"id": "ok", "extra": 1},
        ]),
        encoding="utf-8",
    )
    assert store._load_json(mixed_runs, run_records=True) == [{"id": "only-id"}, {"run_id": "r", "id": 3}, {"id": "ok", "extra": 1}]


def test_cli_target_errors_and_custom_store(tmp_path):
    """CLI target resolution respects store paths, suffixes and path separators."""
    runner_cli = CliRunner()
    custom_store = tmp_path / "custom-store.json"
    source = tmp_path / "custom-source.yaml"
    files.write_pipeline_file(source, files.pipeline_template("custom-only"))
    imported = runner_cli.invoke(
        pipeline_commands.pipeline_group,
        ["import", str(source), "--name", "custom-only", "--store", str(custom_store), "-o", "json"],
    )
    assert imported.exit_code == 0, imported.output
    shown = runner_cli.invoke(
        pipeline_commands.pipeline_group,
        ["show", "custom-only", "--store", str(custom_store), "-o", "json"],
    )
    assert shown.exit_code == 0, shown.output
    assert json.loads(shown.output)[0]["source"].startswith("store:")

    base = tmp_path / "missing"
    for suffix in (".yaml", ".yml", ".json", ".YAML", ".YML", ".JSON"):
        target = f"{base}{suffix}"
        result = runner_cli.invoke(pipeline_commands.pipeline_group, ["show", target, "--store", str(custom_store)])
        assert result.exit_code != 0
        assert f"Pipeline file not found: {target}" in result.output
    slash_target = f"{tmp_path}/missing-noext"
    result = runner_cli.invoke(pipeline_commands.pipeline_group, ["show", slash_target, "--store", str(custom_store)])
    assert result.exit_code != 0
    assert f"Pipeline file not found: {slash_target}" in result.output
    backslash_target = "dir\\missing-noext"
    result = runner_cli.invoke(pipeline_commands.pipeline_group, ["show", backslash_target, "--store", str(custom_store)])
    assert result.exit_code != 0
    assert f"Pipeline file not found: {backslash_target}" in result.output
    unknown = runner_cli.invoke(pipeline_commands.pipeline_group, ["show", "unknown.txt", "--store", str(custom_store)])
    assert unknown.exit_code != 0
    assert "Unknown pipeline: unknown.txt" in unknown.output

    assert pipeline_commands._parse_inputs(("a-b=1", "obj={\"x\": 1}", "arr=[1,2]", "empty=")) == {
        "a-b": 1,
        "obj": {"x": 1},
        "arr": [1, 2],
        "empty": "",
    }
    for bad in ("bad.name=1", "bad name=1", "=1"):
        with pytest.raises(Exception, match="Invalid input name"):
            pipeline_commands._parse_inputs((bad,))


def test_engine_retry_arguments_stage_rounding_and_cli_defaults():
    """Retries preserve arguments; stage rounding and CLI defaults are exact."""
    calls: list[dict[str, Any]] = []

    async def flaky(command: str, values: Any, **kwargs: Any) -> CommandResult:
        calls.append({"command": command, "values": values, **kwargs})
        if len(calls) < 2:
            return CommandResult(command, False, 2, 0.5, error="first", values=values if isinstance(values, dict) else {})
        return CommandResult(command, True, 0, 0.5, values=values if isinstance(values, dict) else {})

    entries = [{"id": "x"}]
    result = _run(engine.execute_pipeline({
        "name": "retry",
        "steps": [{"id": "a", "command": "cmd", "values": {"k": "v"}, "retries": 2, "timeout": 3}],
    }, runner=flaky, entries=entries, timeout=9))
    assert result["steps"][0]["attempts"] == 2
    assert calls == [
        {"command": "cmd", "values": {"k": "v"}, "timeout": 3, "entries": entries},
        {"command": "cmd", "values": {"k": "v"}, "timeout": 3, "entries": entries},
    ]

    assert engine._stage_summaries({}, [
        {"stage": "", "skipped": False, "status": "passed", "result": {"duration_ms": 1.2345}},
    ]) == [{"name": "main", "description": "", "status": "passed", "ok": True, "steps": 1, "duration_ms": 1.23}]

    rows = pipeline_commands._step_rows({"ok": True, "steps": [{}]})
    assert rows[0]["run_id"] == ""
    assert rows[0]["step_id"] == ""
    assert rows[0]["status"] == ""
    fallback = pipeline_commands._step_rows({"ok": True, "run_id": "r1", "status": "custom"})[0]
    assert fallback["run_id"] == "r1"
    assert fallback["status"] == "custom"


def test_schema_step_position_errors_and_depth_boundaries():
    """Step-indexed errors and nested JSON depth boundaries are exact."""
    index = catalog_index()
    cases = [
        ({"name": "x", "steps": [{"command": "dns idn"}, {"command": "dns idn", "values": {"bad": 1}}]}, "Step 2 has an unknown parameter: bad"),
        ({"name": "x", "steps": [{"command": "dns idn"}, {"command": "dns idn", "retries": 6}]}, "Step 2 retries must be an integer from 0 to 5"),
        ({"name": "x", "steps": [{"command": "dns idn"}, {"command": "dns idn", "timeout": 0}]}, "Step 2 timeout must be a number from 0 to 600 seconds"),
        ({"name": "x", "steps": [{"command": "dns idn"}, {"command": "dns idn", "condition": 1}]}, "Step 2 condition must be a string"),
        ({"name": "x", "steps": [{"command": "dns idn"}, {"command": "dns idn", "condition": "true $"}]}, "Step 2 condition is invalid: Unexpected character in condition: '$'"),
        ({"name": "x", "steps": [{"command": "dns idn"}, {"command": "dns idn", "artifacts": "bad"}]}, "Step 2 artifacts must be a list"),
        ({"name": "x", "steps": [{"command": "dns idn"}, {"command": "dns idn", "artifacts": [{"name": "bad name"}]}]}, "Step 2 has an invalid artifact name: bad name"),
        ({"name": "x", "stages": [{"name": "S"}], "steps": [{"command": "dns idn"}, {"command": "dns idn", "stage": 1}]}, "Step 2 stage must be a string"),
    ]
    for payload, message in cases:
        with pytest.raises((TypeError, ValueError)) as exc_info:
            schema.normalise_pipeline(payload, index)
        assert str(exc_info.value) == message

    nested_ten: Any = "leaf"
    for _ in range(10):
        nested_ten = [nested_ten]
    nested_eleven: Any = "leaf"
    for _ in range(11):
        nested_eleven = {"k": nested_eleven}
    assert schema._json_value(nested_ten, "field") == nested_ten
    with pytest.raises(ValueError, match="nesting") as exc_info:
        schema._json_value(nested_eleven, "field")
    assert str(exc_info.value) == "field exceeds the maximum nesting depth"
    with pytest.raises(TypeError) as exc_info:
        schema._json_value({"x": [{"y": object()}]}, "inputs")
    assert str(exc_info.value) == "inputs must contain JSON-compatible values"
    with pytest.raises(TypeError) as exc_info:
        schema._json_value([{"y": object()}], "inputs")
    assert str(exc_info.value) == "inputs must contain JSON-compatible values"


def test_store_load_json_default_filter_and_warning(tmp_path, caplog):
    """Run-record filtering and corrupt-store warnings preserve exact behavior."""
    import logging

    path = tmp_path / "records.json"
    path.write_text(json.dumps([{"run_id": "r"}, {"id": "p"}]), encoding="utf-8")
    assert store._load_json(path) == [{"id": "p"}]
    assert store._load_json(path, run_records=True) == [{"run_id": "r"}, {"id": "p"}]
    path.write_text("{bad", encoding="utf-8")
    with caplog.at_level(logging.WARNING, logger="nadzoring.pipeline.store"):
        assert store._load_json(path) == []
    assert len(caplog.records) == 1
    assert caplog.records[0].getMessage().startswith(f"Cannot read pipelines {path}: ")


def test_engine_matrix_artifacts_get_unique_suffixed_names():
    """Matrix variants keep distinct artifact names (payload-1.json, payload-2.json)."""

    async def fake_runner(command: str, values: dict[str, Any], **kwargs: Any) -> CommandResult:
        return CommandResult(command, True, 0, 1.0, stdout="ok", values=values)

    pipeline = {
        "name": "matrix-artifacts",
        "steps": [
            {
                "id": "probe",
                "command": "dns idn",
                "values": {"names": ["{{matrix.host}}"]},
                "matrix": {"host": ["a", "b"]},
                "artifacts": [
                    {"name": "payload.json", "content": "{{matrix.host}}"},
                    {"name": "plain", "content": "x"},
                ],
            },
        ],
    }
    result = _run(engine.execute_pipeline(pipeline, runner=fake_runner))
    assert [item["name"] for item in result["artifacts"]] == [
        "payload-1.json",
        "plain-1",
        "payload-2.json",
        "plain-2",
    ]
    assert [item["content"] for item in result["artifacts"] if item["name"].startswith("payload")] == ["a", "b"]
    assert result["steps"][0]["artifacts"][0]["step_id"] == "probe[host=a]"
    assert engine._artifact_name("a.txt", "-1") == "a-1.txt"
    assert engine._artifact_name("plain", "-2") == "plain-2"
    assert engine._artifact_name("a.txt", "") == "a.txt"


def test_template_lookup_non_ascii_digits_are_missing_paths():
    """Python fallback and native lookup both treat non-ASCII digits as missing."""
    assert templates.lookup(["value"], "²") is None
    assert templates.render_string("x{{items.²}}", {"items": ["value"]}) == "x"
    assert templates.lookup([{"a": 1}], "0.a") == 1
