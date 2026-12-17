"""Additional exact-contract tests that harden pipeline and thirdparty behavior."""

from __future__ import annotations

import inspect
import json
import logging
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
from click.testing import CliRunner

from nadzoring import config as config_module
from nadzoring.commands import pipeline_commands, thirdparty_commands
from nadzoring.pipeline import conditions, engine, files, schema, store, templates
from nadzoring.thirdparty import ToolDefinition, build_command, core, executable_path, models, parse_tool_definitions, run_tool, tool_status, validate_arguments
from nadzoring.web.catalog import catalog_index


def _payload(**overrides: Any) -> dict[str, Any]:
    """Build a valid flat pipeline payload."""
    payload: dict[str, Any] = {"name": "chain", "steps": [{"command": "dns idn"}]}
    payload.update(overrides)
    return payload


def test_condition_exact_messages_tokens_and_boundaries():
    """Condition parser messages, token types and comparison boundaries are exact."""
    assert conditions._literal_token("42") == ("literal", 42)
    assert type(conditions._tokenize("42")[0][1]) is int
    assert type(conditions._tokenize("4.5")[0][1]) is float
    assert conditions._tokenize("42") == [("literal", 42)]
    assert conditions._tokenize("4.5") == [("literal", 4.5)]

    assert conditions.evaluate_condition("false or true", {}) is True
    assert conditions.evaluate_condition("true and false", {}) is False
    not_in_context = {"items": {"same": [1, 2], "other": [2, 3]}}
    assert conditions.evaluate_condition("1 not in {{items.same}}", not_in_context) is False
    assert conditions.evaluate_condition("1 not in {{items.other}}", not_in_context) is True
    assert conditions._ordered_compare(2, ">", 2) is False
    assert conditions._ordered_compare(2, ">=", 2) is True
    assert conditions._ordered_compare(2, ">=", 3) is False
    assert conditions._ordered_compare(2, "<", 2) is False
    assert conditions._ordered_compare(2, "<=", 2) is True

    cases = [
        ("   ", "Condition cannot be empty"),
        ("true ==", "Unexpected end of condition"),
        ("(true", "Unclosed parenthesis in condition"),
        ("(true (", "Unclosed parenthesis in condition"),
        ("$true", "Unexpected character in condition: '$'"),
        ("true false", "Unexpected token in condition: False"),
        ("true not false", "Unexpected token in condition: 'not'"),
        ("true $", "Unexpected character in condition: '$'"),
        ("true " + "$" * 13 + " true", "Unexpected character in condition: '$$$$$$$$$$$$'"),
        ("$" * 13, "Unexpected character in condition: '$$$$$$$$$$$$'"),
        ('"\\x" == 1', "Unexpected string literal in condition: invalid literal"),
    ]
    for expression, message in cases[:-1]:
        with pytest.raises(ValueError) as exc_info:
            conditions.validate_condition(expression)
        assert str(exc_info.value) == message

    with pytest.raises(ValueError) as exc_info:
        conditions.validate_condition('"\\x" == 1')
    assert str(exc_info.value).startswith("Invalid string literal in condition")
    with pytest.raises(TypeError) as exc_info:
        conditions.validate_condition(123)  # type: ignore[arg-type]
    assert str(exc_info.value) == "Condition must be a string"


def test_template_lookup_list_boundaries_and_invalid_keys():
    """Template lookup rejects non-numeric and out-of-range list indexes."""
    assert templates.lookup([10, 20], "1") == 20
    assert templates.lookup([10], "1") is None
    assert templates.lookup([10], "x") is None
    assert templates.lookup({"a": [{"b": 1}]}, "a[0].b") == 1


def test_schema_exact_stage_limits_messages_and_flattening():
    """Schema stage boundaries, text errors and nested flattening are exact contracts."""
    index = catalog_index()

    with pytest.raises(TypeError) as exc_info:
        schema._stage_metadata("bad")
    assert str(exc_info.value) == "'stages' must be a list"

    with pytest.raises(ValueError) as exc_info:
        schema.normalise_pipeline({
            "name": "x",
            "steps": [{"command": "dns idn"}],
            "stages": [{"name": "A", "steps": [{"command": "dns idn"}]}],
        }, index)
    assert str(exc_info.value) == "Provide either 'steps' or nested 'stages', not both"

    with pytest.raises(ValueError) as exc_info:
        schema.normalise_pipeline({
            "name": "x",
            "stages": [
                {"name": "A", "steps": [{"command": "dns idn"}]},
                {"name": 1, "steps": [{"command": "dns idn"}]},
            ],
        }, index)
    assert str(exc_info.value) == "Stage 2 name is required"

    with pytest.raises(ValueError) as exc_info:
        schema.normalise_pipeline({"name": "x", "stages": [{"name": "A", "steps": "bad"}]}, index)
    assert str(exc_info.value) == "Stage 'A' requires a non-empty 'steps' list"

    nested = schema.normalise_pipeline({
        "name": "x",
        "stages": [{"name": "A", "steps": [{"command": "dns idn", "stage": ""}]}],
    }, index)
    assert nested["steps"][0]["stage"] == "A"

    stages, flattened = schema._flatten_nested_stages([{"name": "A", "steps": ["raw"]}], None)
    assert stages == [{"name": "A", "description": ""}]
    assert flattened == ["raw"]

    with pytest.raises(TypeError) as exc_info:
        schema.normalise_pipeline({"name": "x", "steps": [{"command": "dns idn", "stage": 1}]}, index)
    assert str(exc_info.value) == "Step stage must be a string"

    with pytest.raises(ValueError) as exc_info:
        schema.normalise_pipeline({
            "name": "x",
            "steps": [
                {"command": "dns idn", "stage": "A"},
                {"command": "dns idn", "stage": "x" * 65},
            ],
        }, index)
    assert str(exc_info.value) == "Stage 2 name exceeds 64 characters"

    with pytest.raises(TypeError) as exc_info:
        schema.normalise_pipeline({"name": "x", "stages": "bad", "steps": [{"command": "dns idn"}]}, index)
    assert str(exc_info.value) == "'stages' must be a list"

    token = '"' + "{'bad': 1}"
    with pytest.raises(TypeError) as exc_info:
        schema._stage_metadata(["not-a-dict"])
    assert str(exc_info.value) == "Stage 1 must be an object"

    assert len(schema._stage_metadata([
        {"name": f"S{i}", "description": ""} for i in range(schema.MAX_STAGES)
    ])) == schema.MAX_STAGES
    with pytest.raises(ValueError) as exc_info:
        schema._stage_metadata([
            {"name": f"S{i}", "description": ""} for i in range(schema.MAX_STAGES + 1)
        ])
    assert str(exc_info.value) == f"Pipeline supports at most {schema.MAX_STAGES} stages"

    metadata_20 = [{"name": f"S{i}"} for i in range(schema.MAX_STAGES)]
    accepted_metadata = schema.normalise_pipeline({
        "name": "x",
        "stages": metadata_20,
        "steps": [{"command": "dns idn"}],
    }, index)
    assert len(accepted_metadata["stages"]) == schema.MAX_STAGES
    assert len(schema.normalise_pipeline({
        "name": "x",
        "steps": [{"command": "dns idn"}, {"command": "dns idn"}],
    }, index, max_steps=2)["steps"]) == 2

    long_stage_name = "x" * schema.STAGE_NAME_LIMIT
    accepted = schema.normalise_pipeline({
        "name": "x",
        "stages": [{"name": long_stage_name, "description": "d" * schema.DESCRIPTION_LIMIT}],
        "steps": [{"command": "dns idn"}],
    }, index)
    assert accepted["stages"][0]["name"] == long_stage_name
    assert accepted["stages"][0]["description"] == "d" * schema.DESCRIPTION_LIMIT

    spaced = schema.normalise_pipeline({
        "name": "x",
        "stages": [{"name": "My Stage", "description": None}],
        "steps": [{"command": "dns idn"}],
    }, index)
    assert spaced["stages"] == [{"name": "My Stage", "description": ""}]

    with pytest.raises(ValueError) as exc_info:
        schema.normalise_pipeline({"name": "x", "stages": [{"name": "x" * (schema.STAGE_NAME_LIMIT + 1)}]}, index)
    assert str(exc_info.value) == f"Stage 1 name exceeds {schema.STAGE_NAME_LIMIT} characters"

    with pytest.raises(ValueError) as exc_info:
        schema.normalise_pipeline({
            "name": "x",
            "stages": [{"name": "A", "description": "d" * (schema.DESCRIPTION_LIMIT + 1)}],
            "steps": [{"command": "dns idn"}],
        }, index)
    assert str(exc_info.value) == f"Stage 1 description exceeds {schema.DESCRIPTION_LIMIT} characters"

    derived_20 = [{"command": "dns idn", "stage": f"S{i}"} for i in range(schema.MAX_STAGES)]
    assert len(schema.normalise_pipeline({"name": "x", "steps": derived_20}, index)["stages"]) == schema.MAX_STAGES
    with pytest.raises(ValueError) as exc_info:
        schema.normalise_pipeline({"name": "x", "steps": derived_20 + [{"command": "dns idn", "stage": "extra"}]}, index)
    assert str(exc_info.value) == f"Pipeline supports at most {schema.MAX_STAGES} stages"

    with pytest.raises(ValueError) as exc_info:
        schema.normalise_pipeline({"name": "x", "steps": []}, index)
    assert str(exc_info.value) == "Pipeline requires a non-empty 'steps' list"

    with pytest.raises(ValueError) as exc_info:
        schema.normalise_pipeline({
            "name": "x",
            "steps": [{"command": "dns idn"}, {"command": "dns idn"}],
        }, index, max_steps=1)
    assert str(exc_info.value) == "Pipeline supports at most 1 steps"

    assert schema._json_value(token, "field") == token
    assert inspect.signature(files.dump_pipeline_document).parameters["fmt"].default == "yaml"
    assert schema._normalise_stage({"name": " A ", "description": " B "}, 1) == {"name": "A", "description": "B"}


def test_schema_mapping_artifacts_conditions_and_step_boundaries():
    """Schema nested limits, artifact rules, condition limit and step field validation."""
    index = catalog_index()

    mapping = {f"k{i}": i for i in range(schema.MAX_INPUTS)}
    accepted = schema.normalise_pipeline(_payload(inputs=mapping), index)
    assert len(accepted["inputs"]) == schema.MAX_INPUTS
    with pytest.raises(ValueError) as exc_info:
        schema.normalise_pipeline(_payload(inputs={**mapping, "k50": 50}), index)
    assert str(exc_info.value) == f"inputs supports at most {schema.MAX_INPUTS} entries"

    with pytest.raises(TypeError) as exc_info:
        schema.normalise_pipeline(_payload(inputs={"bad": object()}), index)
    assert str(exc_info.value) == "inputs.bad must contain JSON-compatible values"

    nested_dict: Any = "leaf"
    for _ in range(10):
        nested_dict = {"k": nested_dict}
    assert schema._json_value(nested_dict, "field") == nested_dict

    artifacts_10 = [{"name": f"a{i}.txt", "content": "x"} for i in range(schema.MAX_ARTIFACTS_PER_STEP)]
    accepted_artifacts = schema.normalise_pipeline(
        _payload(steps=[{"command": "dns idn", "artifacts": artifacts_10}]),
        index,
    )
    assert len(accepted_artifacts["steps"][0]["artifacts"]) == schema.MAX_ARTIFACTS_PER_STEP
    with pytest.raises(ValueError) as exc_info:
        schema.normalise_pipeline(
            _payload(steps=[{"command": "dns idn", "artifacts": [*artifacts_10, {"name": "extra.txt"}]}]),
            index,
        )
    assert str(exc_info.value) == f"Step 1 supports at most {schema.MAX_ARTIFACTS_PER_STEP} artifacts"
    with pytest.raises(ValueError) as exc_info:
        schema.normalise_pipeline(
            _payload(steps=[{"command": "dns idn", "artifacts": [{"name": "a..b"}]}]),
            index,
        )
    assert str(exc_info.value) == "Step 1 has an invalid artifact name: a..b"
    with pytest.raises(TypeError) as exc_info:
        schema.normalise_pipeline(
            _payload(steps=[{"command": "dns idn", "artifacts": [{"name": "x", "content": object()}]}]),
            index,
        )
    assert str(exc_info.value) == "Step 1 artifact x must contain JSON-compatible values"

    condition_1000 = "not true" + " or true" * 124
    assert len(condition_1000) == schema.CONDITION_LIMIT
    accepted_condition = schema.normalise_pipeline(
        _payload(steps=[{"command": "dns idn", "condition": condition_1000}]),
        index,
    )
    assert accepted_condition["steps"][0]["condition"] == condition_1000
    with pytest.raises(ValueError) as exc_info:
        schema.normalise_pipeline(
            _payload(steps=[{"command": "dns idn", "condition": "x" * (schema.CONDITION_LIMIT + 1)}]),
            index,
        )
    assert str(exc_info.value) == f"Step 1 condition exceeds {schema.CONDITION_LIMIT} characters"

    with pytest.raises(ValueError) as exc_info:
        schema.normalise_pipeline(
            _payload(steps=[{"command": "dns idn", "retries": True}]),
            index,
        )
    assert str(exc_info.value) == f"Step 1 retries must be an integer from 0 to {schema.MAX_RETRIES}"
    assert schema.normalise_pipeline(_payload(steps=[{"command": "dns idn", "retries": 5}]), index)["steps"][0]["retries"] == 5

    with pytest.raises(ValueError) as exc_info:
        schema.normalise_pipeline(
            _payload(steps=[{"command": "dns idn", "timeout": True}]),
            index,
        )
    assert str(exc_info.value) == f"Step 1 timeout must be a number from 0 to {schema.MAX_TIMEOUT:g} seconds"
    assert schema.normalise_pipeline(_payload(steps=[{"command": "dns idn", "timeout": 0.5}]), index)["steps"][0]["timeout"] == 0.5
    assert schema.normalise_pipeline(_payload(steps=[{"command": "dns idn", "timeout": schema.MAX_TIMEOUT}]), index)["steps"][0]["timeout"] == schema.MAX_TIMEOUT

    with pytest.raises(ValueError) as exc_info:
        schema.normalise_pipeline({
            "name": "x",
            "stages": [{"name": "S"}],
            "steps": [{"command": "dns idn", "stage": "x" * 65}],
        }, index)
    assert str(exc_info.value) == "Stage 1 name exceeds 64 characters"


def test_schema_export_defaults_and_export_step():
    """Export builds grouped stages and preserves missing-field defaults."""
    assert schema._export_step({}) == {
        "id": "",
        "label": "",
        "command": "",
        "values": {},
        "retries": 0,
        "timeout": None,
        "continue_on_error": False,
    }
    doc = schema.export_pipeline_document({
        "steps": [
            "ignored",
            {"id": "a"},
            {"id": "b", "stage": "extra"},
            {"id": "c", "stage": "extra"},
        ],
    })
    step_default = {
        "id": "a",
        "label": "",
        "command": "",
        "values": {},
        "retries": 0,
        "timeout": None,
        "continue_on_error": False,
    }
    step_extra = {
        "id": "b",
        "label": "",
        "command": "",
        "values": {},
        "retries": 0,
        "timeout": None,
        "continue_on_error": False,
    }
    step_extra_c = {**step_extra, "id": "c"}
    assert doc == {
        "version": 1,
        "name": "",
        "description": "",
        "stop_on_error": True,
        "timeout": None,
        "inputs": {},
        "variables": {},
        "stages": [
            {"name": "main", "description": "", "steps": [step_default]},
            {"name": "extra", "description": "", "steps": [step_extra, step_extra_c]},
        ],
    }


def test_files_exact_parse_format_serialization_and_write_errors(tmp_path, monkeypatch):
    """Files preserve format defaults, Unicode output and exact errors."""
    with pytest.raises(ValueError) as exc_info:
        files.parse_pipeline_text("  ")
    assert str(exc_info.value) == "Pipeline configuration is empty"
    with pytest.raises(TypeError) as exc_info:
        files.parse_pipeline_text("[1, 2]")
    assert str(exc_info.value) == "Pipeline configuration must be an object"

    assert files.pipeline_document_format("pipeline.JSON") == "json"
    assert files.pipeline_document_format("pipeline.txt") == "yaml"
    with pytest.raises(ValueError) as exc_info:
        files.pipeline_document_format("x", "xml")
    assert str(exc_info.value) == "Unsupported pipeline format: xml"

    assert files.dump_pipeline_document({"z": 1, "a": 2}) == "z: 1\na: 2\n"
    assert files.dump_pipeline_document({"name": "привет"}, fmt="json") == '{\n  "name": "привет"\n}\n'

    existing = tmp_path / "exists.yaml"
    existing.write_text("x: 1\n", encoding="utf-8")
    with pytest.raises(FileExistsError) as exc_info:
        files.write_pipeline_file(existing, {"name": "x"})
    assert str(exc_info.value) == str(existing)

    explicit_json = tmp_path / "explicit.yaml"
    files.write_pipeline_file(explicit_json, {"name": "x"}, fmt="json")
    assert explicit_json.read_text(encoding="utf-8").startswith("{")
    auto_json = tmp_path / "auto.JSON"
    files.write_pipeline_file(auto_json, {"name": "x"})
    assert auto_json.read_text(encoding="utf-8").startswith("{")
    auto_yaml = tmp_path / "auto.yml"
    files.write_pipeline_file(auto_yaml, {"name": "x"})
    assert auto_yaml.read_text(encoding="utf-8").startswith("name:")

    read_calls: list[str | None] = []
    real_read = Path.read_text

    def spy_read(path_self: Path, *args: Any, **kwargs: Any) -> str:
        read_calls.append(kwargs.get("encoding"))
        return real_read(path_self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", spy_read)
    sample = tmp_path / "sample.yaml"
    sample.write_text("name: sample\n", encoding="utf-8")
    assert files.load_pipeline_file(sample) == {"name": "sample"}
    assert read_calls == ["utf-8"]


def test_engine_artifact_serialization_collection_context_and_summaries():
    """Engine serializes custom values, enforces artifact limits and context defaults."""
    class Custom:
        def __str__(self) -> str:
            return "custom-value"

    text, content_type, size, truncated = engine._serialize_artifact({
        "x": Custom(),
        "unicode": "привет",
    })
    assert text == '{\n  "x": "custom-value",\n  "unicode": "привет"\n}'
    assert content_type == "application/json"
    assert size == len(text.encode("utf-8"))
    assert truncated is False

    exact = "a" * engine.MAX_ARTIFACT_BYTES
    exact_text, _, exact_size, exact_truncated = engine._serialize_artifact(exact)
    assert exact_text == exact
    assert exact_size == engine.MAX_ARTIFACT_BYTES
    assert exact_truncated is False

    larger_text, _, _, larger_truncated = engine._serialize_artifact(exact + "b")
    assert larger_truncated is True
    assert larger_text.endswith("\n... truncated ...")

    collected: list[dict[str, Any]] = []
    items = engine._collect_artifacts(
        [None, {"name": 5}, {"name": "empty"}, {"name": "value", "content": "{{inputs.x}}"}],
        {"inputs": {"x": 7}},
        step_id="s1",
        stage="main",
        collected=collected,
    )
    assert [item["name"] for item in items] == ["empty", "value"]
    assert items[0]["content"] == ""
    assert items[0]["content_type"] == "text/plain; charset=utf-8"
    assert items[1]["content"] == "7"
    assert collected == items

    context: dict[str, Any] = {}
    result = {"ok": True}
    engine._record_context_result(context, 2, "abc", result)
    assert context == {"steps": {"2": result, "abc": result}}

    with pytest.raises(TypeError) as exc_info:
        engine._build_context({}, [])  # type: ignore[arg-type]
    assert str(exc_info.value) == "inputs must be an object"

    summaries = engine._stage_summaries({}, [
        {"stage": "extra", "skipped": False, "status": "passed", "result": {"duration_ms": 1}},
        {"stage": "extra", "skipped": False, "status": "passed", "result": {"duration_ms": 2}},
    ])
    assert summaries == [{
        "name": "extra",
        "description": "",
        "status": "passed",
        "ok": True,
        "steps": 2,
        "duration_ms": 3.0,
    }]


def test_store_update_delete_limits_paths_and_artifacts(tmp_path, monkeypatch, caplog):
    """Store persists updates/deletes at custom paths and keeps run/artifact contracts."""
    index = catalog_index()
    store_path = tmp_path / "pipelines.json"

    with pytest.raises(TypeError) as exc_info:
        store.create_pipeline([], index=index, path=store_path)  # type: ignore[arg-type]
    assert str(exc_info.value) == "Pipeline payload must be an object"

    created = store.create_pipeline(_payload(name="v1"), index=index, path=store_path)
    with pytest.raises(TypeError) as exc_info:
        store.update_pipeline(created["id"], [], index=index, path=store_path)  # type: ignore[arg-type]
    assert str(exc_info.value) == "Pipeline payload must be an object"

    with pytest.raises(ValueError) as exc_info:
        store.update_pipeline(
            created["id"],
            {"name": "x", "steps": [{"command": "dns idn"}, {"command": "dns idn"}]},
            index=index,
            path=store_path,
            max_steps=1,
        )
    assert str(exc_info.value) == "Pipeline supports at most 1 steps"

    updated = store.update_pipeline(created["id"], _payload(name="v2"), index=index, path=store_path)
    assert updated is not None
    assert store.load_pipelines(store_path)[0]["name"] == "v2"
    assert store.delete_pipeline(created["id"], path=store_path) is True
    assert store.load_pipelines(store_path) == []
    assert json.loads(store_path.read_text(encoding="utf-8")) == []
    assert store.delete_pipeline("missing", path=store_path) is False
    assert store.export_pipeline_text({"name": "p", "steps": []}).startswith("version: 1\n")
    assert inspect.signature(store.export_pipeline_text).parameters["fmt"].default == "yaml"

    read_calls: list[str | None] = []
    real_normal_read = Path.read_text

    def spy_read(path_self: Path, *args: Any, **kwargs: Any) -> str:
        read_calls.append(kwargs.get("encoding"))
        return real_normal_read(path_self, *args, **kwargs)

    store_path.write_text("[]", encoding="utf-8")
    monkeypatch.setattr(Path, "read_text", spy_read)
    assert store.load_pipelines(store_path) == []
    assert read_calls == ["utf-8"]
    monkeypatch.setattr(Path, "read_text", real_normal_read)

    assert store.artifacts_dir(store_path) == store_path.parent / "pipeline-artifacts"
    with pytest.raises(ValueError) as exc_info:
        store.artifact_path(store_path, "bad/id", "x.txt")
    assert str(exc_info.value) == "Invalid pipeline run id"
    with pytest.raises(ValueError) as exc_info:
        store.artifact_path(store_path, "run1", "../x")
    assert str(exc_info.value) == "Invalid artifact name"

    run1 = {"run_id": "r1"}
    run2 = {"run_id": "r2"}
    store.append_run(store_path, run1, limit=1)
    store.append_run(store_path, run2, limit=1)
    assert store.load_runs(store_path, limit=10) == [run2]

    calls: list[tuple[Path, str, int | None]] = []
    real_write = store.atomic_write_text

    def spy(path: Path, content: str, *, mode: int | None = None) -> Path:
        calls.append((path, content, mode))
        return real_write(path, content, mode=mode)

    monkeypatch.setattr(store, "atomic_write_text", spy)
    metadata = store.save_run_artifacts(store_path, "run1", [{"name": "secret.txt", "content": "data"}])
    assert calls == [(store.artifacts_dir(store_path) / "run1" / "secret.txt", "data", 0o600)]
    assert metadata == [{
        "name": "secret.txt",
        "step_id": "",
        "stage": "",
        "content_type": "text/plain; charset=utf-8",
        "size": 4,
        "truncated": False,
    }]

    bad_path = tmp_path / "bad.json"
    real_read = Path.read_text

    def fail_read(path_self: Path, *args: Any, **kwargs: Any) -> str:
        if path_self == bad_path:
            raise OSError("boom")
        return real_read(path_self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", fail_read)
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="nadzoring.pipeline.store"):
        assert store._load_json(bad_path) == []
    assert [record.getMessage() for record in caplog.records] == [f"Cannot read pipelines {bad_path}: boom"]


def test_cli_bare_suffix_errors_and_input_parsing():
    """CLI target suffix detection and KEY=VALUE parsing accept exact edge cases."""
    runner = CliRunner()
    store_path = "cli-contracts-missing.json"
    for suffix in ("yaml", "yml", "json", "YAML", "YML", "JSON"):
        target = f"missing.{suffix}"
        result = runner.invoke(pipeline_commands.pipeline_group, ["show", target, "--store", store_path])
        assert result.exit_code != 0
        assert f"Pipeline file not found: {Path(target).expanduser()}" in result.output

    assert pipeline_commands._parse_inputs((
        "a=b=c",
        "eq==",
        "a_b-c=1",
        'obj={"x": 1}',
        "arr=[1,2]",
        "empty=",
    )) == {
        "a": "b=c",
        "eq": "=",
        "a_b-c": 1,
        "obj": {"x": 1},
        "arr": [1, 2],
        "empty": "",
    }
    for bad in ("bad.name=1", "bad name=1", "=1", "_=1", "-=1"):
        with pytest.raises(Exception, match="Invalid input name"):
            pipeline_commands._parse_inputs((bad,))


def test_thirdparty_models_and_core_exact_contracts(monkeypatch):
    """Thirdparty model validation, path resolution, policies and durations are exact."""
    assert models._arg_list(["ok"]) == ("ok",)
    assert models._arg_list([5]) is None
    assert models._arg_list([""]) is None
    assert models._arg_list(["bad\x00arg"]) is None

    base = ToolDefinition(name="base", binary="base-bin", timeout=5.0)
    assert models._override(base, {"timeout": -1}).timeout == 5.0
    assert models._override(base, {"timeout": 2}).timeout == 2.0

    assert models._timeout(0.5, None) == 0.5
    assert models._timeout(models.MAX_THIRD_PARTY_TIMEOUT, None) == models.MAX_THIRD_PARTY_TIMEOUT
    assert models._timeout(True, 99.0) == 99.0

    assert models._presets({"one": ["-1"], "bad": ["x\x00"], "two": ["-2"]}, ()) == (
        ("one", ("-1",)),
        ("two", ("-2",)),
    )
    assert models._presets({"bad name": ["-x"], "good": ["-g"]}, ()) == (("good", ("-g",)),)

    parsed = parse_tool_definitions({"tools": {
        "aaa": "not-a-table",
        "zzz": {"binary": "/bin/zzz"},
    }})
    assert parsed[-1].name == "zzz"
    assert parsed[-1].binary == "/bin/zzz"

    parsed = parse_tool_definitions({"tools": {
        "aaa": {"binary": "  "},
        "zzz": {"binary": "/bin/zzz"},
    }})
    assert parsed[-1].name == "zzz"
    assert parsed[-1].binary == "/bin/zzz"

    assert core._decode_stream("text") == "text"
    assert core._decode_stream(None) == ""
    assert core._decode_stream(b"ok") == "ok"
    assert core._decode_stream(b"\xff") == "\ufffd"

    fake_which = lambda _name: sys.executable
    assert executable_path("/definitely/missing/path", which=fake_which) is None
    assert executable_path("~root", which=fake_which) is None
    assert executable_path("demo", which=lambda name: sys.executable if name == "demo" else None) == sys.executable
    monkeypatch.setattr(core.os, "altsep", "x")
    assert executable_path("axb", which=fake_which) is None

    status = tool_status(
        ToolDefinition(name="demo", binary="demo-bin", blocked_args=("-a", "-b")),
        which=fake_which,
    )
    assert status["blocked_args"] == "-a, -b"

    tool = ToolDefinition(name="demo", binary="demo-bin")
    validate_arguments(tool, ["x"] * models.MAX_THIRD_PARTY_ARGS)
    validate_arguments(tool, ["x" * models.MAX_ARG_LENGTH])
    with pytest.raises(ValueError):
        validate_arguments(tool, ["x"] * (models.MAX_THIRD_PARTY_ARGS + 1))
    with pytest.raises(ValueError):
        validate_arguments(tool, ["x" * (models.MAX_ARG_LENGTH + 1)])

    preset_tool = ToolDefinition(name="demo", binary="demo-bin", presets=(("a", ("-a",)), ("b", ("-b",))))
    with pytest.raises(ValueError) as exc_info:
        build_command(preset_tool, preset="bad")
    assert str(exc_info.value) == "Unknown preset for demo: bad (available: a, b)"

    series = iter([5.0, 5.123456])
    monkeypatch.setattr(core, "perf_counter", lambda: next(series))
    result = run_tool(ToolDefinition(name="off", binary="missing", enabled=False), [], which=lambda _n: None)
    assert result["duration_ms"] == 123.46


def test_thirdparty_cli_unknown_messages(monkeypatch):
    """CLI reports exact configured-tool names in unknown-tool errors."""
    tools = (
        ToolDefinition(name="alpha", binary="alpha-bin"),
        ToolDefinition(name="beta", binary="beta-bin"),
    )
    config = config_module.NadzoringConfig(thirdparty_tools=tools, thirdparty_default_timeout=30.0)
    monkeypatch.setattr(thirdparty_commands, "active_config", lambda: config)
    runner = CliRunner()
    unknown = runner.invoke(thirdparty_commands.thirdparty_group, ["show", "missing"])
    assert unknown.exit_code != 0
    assert "Unknown third-party tool: missing (configured: alpha, beta)" in unknown.output

    empty = config_module.NadzoringConfig(thirdparty_tools=(), thirdparty_default_timeout=30.0)
    monkeypatch.setattr(thirdparty_commands, "active_config", lambda: empty)
    none = runner.invoke(thirdparty_commands.thirdparty_group, ["show", "x"])
    assert none.exit_code != 0
    assert "Unknown third-party tool: x (configured: none)" in none.output


def test_run_tool_failure_status_duration_and_preset(monkeypatch):
    """Run failure paths preserve preset and rounded failure durations."""
    tool = ToolDefinition(name="demo", binary="demo-bin", presets=(("fast", ("-f",)),))
    times = iter([5.0, 5.123456])
    monkeypatch.setattr(core, "perf_counter", lambda: next(times))
    result = run_tool(
        tool,
        [],
        preset="fast",
        timeout=2,
        runner=Mock(return_value=subprocess.CompletedProcess(["demo"], 2, "", "boom")),
        which=lambda _n: "/bin/echo",
    )
    assert result["status"] == "failed"
    assert result["preset"] == "fast"
    assert result["duration_ms"] == 123.46
