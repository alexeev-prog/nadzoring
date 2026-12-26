"""Tests for CI pipeline conversion, crypto workflows, customization and hardenings."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import aiohttp
import pytest
import yaml
from aiohttp.test_utils import TestClient, TestServer
from click.testing import CliRunner

from nadzoring import pipeline as pipeline_api
from nadzoring import security as security_api
from nadzoring import web as web_api
from nadzoring.commands import pipeline_commands
from nadzoring.pipeline import converters
from nadzoring.security import crypto_workflow
from nadzoring.security.crypto_workflow import (
    _message_value,
    _participant_names,
    _preview,
    random_participants,
    run_crypto_workflow,
)
from nadzoring.web import alerts, logs, preferences, server


def _index() -> dict[str, dict[str, Any]]:
    """Build a small catalog index covering all converter parameter kinds."""
    return {
        "demo cmd": {
            "id": "demo cmd",
            "path": ["demo", "cmd"],
            "supports_output": True,
            "params": [
                {"name": "target", "kind": "argument", "multiple": False},
                {"name": "names", "kind": "argument", "multiple": True},
                {"name": "flag", "kind": "option", "is_flag": True, "long_opt": "--flag"},
                {"name": "count", "kind": "option", "is_flag": False, "long_opt": "--count"},
                {"name": "tags", "kind": "option", "is_flag": False, "long_opt": None},
                {"name": "hidden", "kind": "option", "is_flag": False, "long_opt": "--hidden", "hidden": True},
                {"name": "output", "kind": "option", "is_flag": False, "long_opt": "--output"},
                {"name": "no_color", "kind": "option", "is_flag": True, "long_opt": "--no-color"},
                {"name": "", "kind": "argument"},
            ],
        },
        "no path": {"id": "no path", "path": [], "supports_output": False, "params": []},
        "setup": {
            "id": "setup",
            "path": ["setup"],
            "supports_output": False,
            "params": [{"name": "only", "kind": "option", "is_flag": False, "long_opt": "--only"}],
        },
    }


def _demo_pipeline() -> dict[str, Any]:
    """Return a stored pipeline with matrices, conditions, retries and timeouts."""
    return {
        "version": 1,
        "name": "Demo Pipeline!",
        "description": "Demo description",
        "timeout": 120,
        "inputs": {"domain": "example.com", "enabled": True, "count": 2, "payload": {"a": 1}},
        "variables": {"source": "ci", "empty": None, "ratio": 1.5},
        "stages": [
            {"name": "Inspect", "description": "First stage"},
            {"name": "Inspect", "description": ""},
        ],
        "steps": [
            {
                "id": "main",
                "stage": "Inspect",
                "command": "demo cmd",
                "label": "Run demo",
                "values": {
                    "target": "{{inputs.domain}}",
                    "names": ["one", "{{variables.source}}", ""],
                    "flag": True,
                    "count": "3",
                    "tags": ["a", "b"],
                },
                "timeout": 90,
                "retries": 2,
                "continue_on_error": True,
                "condition": "{{steps.main.ok}} == true",
            },
            {
                "id": "matrix",
                "stage": "Inspect",
                "command": "demo cmd",
                "values": {"target": "{{inputs.unknown}}"},
                "matrix": {"os": ["linux", "windows"], "py": [3]},
                "timeout": True,
                "continue_on_error": False,
            },
            {
                "id": "no-values",
                "stage": "Extra",
                "command": "no path",
                "values": [],
            },
        ],
    }


def test_converter_helpers_cover_all_branches():
    """Low-level converter helpers format, quote, and expand values safely."""
    assert converters._slug("My Stage!!", "fallback") == "my-stage"
    assert converters._slug("!!!", "fallback") == "fallback"
    assert converters._env_key("PREFIX", "some-key") == "PREFIX_SOME_KEY"
    assert converters._env_key("PREFIX", "!!!") == "PREFIX_VALUE"
    assert converters._cli_text(True) == "true"
    assert converters._cli_text(False) == "false"
    assert converters._cli_text(None) == ""
    assert converters._cli_text("text") == "text"
    assert converters._cli_text(5) == "5"
    assert converters._cli_text({"a": 1}) == '{"a": 1}'
    assert converters._matrix_combinations({}) == [None]
    assert converters._matrix_combinations({"matrix": "bad"}) == [None]
    assert converters._matrix_combinations({"matrix": {"os": "linux"}}) == [None]
    assert converters._matrix_combinations({"matrix": {"os": ["linux", "win"]}}) == [
        {"os": "linux"},
        {"os": "win"},
    ]
    assert converters._apply_matrix("x", None) == "x"
    assert converters._apply_matrix("{{matrix.os}}", {"os": "linux"}) == "linux"
    assert converters._apply_matrix(["{{matrix.os}}"], {"os": "linux"}) == ["linux"]
    assert converters._apply_matrix({"k": "{{matrix.os}}"}, {"os": "linux"}) == {"k": "linux"}
    assert converters._apply_matrix(5, {"os": "linux"}) == 5

    warnings: set[str] = set()
    converted = converters._replace_templates(
        {
            "a": "{{inputs.host}}",
            "b": ["{{variables.name}}", "{{steps.x.ok}}"],
            "c": 3,
        },
        warnings,
    )
    assert converted["a"] == "${NADZORING_INPUT_HOST}"
    assert converted["b"] == ["${NADZORING_VAR_NAME}", ""]
    assert converted["c"] == 3
    assert warnings == {"steps.x.ok"}
    assert converters._replace_templates([1, "{{bad.ref}}"], warnings) == [1, ""]
    assert "bad.ref" in warnings

    assert converters._shell_value("plain") == shlex_quote("plain")
    assert converters._shell_value("pre${NADZORING_INPUT_HOST}") == 'pre"${NADZORING_INPUT_HOST}"'
    assert converters._shell_value("${NADZORING_VAR_X}post") == '"${NADZORING_VAR_X}"post'
    assert converters._shell_value("a${NADZORING_VAR_X}b") == 'a"${NADZORING_VAR_X}"b'
    assert converters._flag_enabled(True) is True
    assert converters._flag_enabled(False) is False
    assert converters._flag_enabled(None) is False
    assert converters._flag_enabled("0") is False
    assert converters._flag_enabled("off") is False
    assert converters._flag_enabled("no") is False
    assert converters._flag_enabled("") is False
    assert converters._flag_enabled("yes") is True
    assert converters._param_items([1, 2]) == [1, 2]
    assert converters._param_items("one") == ["one"]


def shlex_quote(value: str) -> str:
    """Return the standard shell quoting used by the converter."""
    import shlex

    return shlex.quote(value)


def test_command_argv_and_step_scripts():
    """Command argument construction supports all parameter kinds and scripts."""
    index = _index()
    step = {"command": "demo cmd", "values": {}}
    argv = converters._command_argv(
        step,
        {
            "target": "host",
            "names": ["a", "", None, "b"],
            "flag": True,
            "count": 4,
            "tags": ["x", "", None, "y"],
            "hidden": "ignored",
            "output": "ignored",
            "no_color": True,
        },
        index,
    )
    assert argv[:4] == ["python", "-m", "nadzoring", "demo"]
    assert "--flag" in argv
    assert "--count" in argv and "4" in argv
    assert "--tags" in argv and "x" in argv and "y" in argv
    assert "--hidden" not in argv
    assert argv[-3:] == ["--output", "json", "--no-color"]
    assert converters._command_argv({"command": "no path", "values": {}}, {}, index)[:4] == [
        "python",
        "-m",
        "nadzoring",
        "no",
    ]
    assert converters._command_argv({"command": "setup", "values": {"only": "x"}}, {"only": "x"}, index) == [
        "python",
        "-m",
        "nadzoring",
        "setup",
        "--only",
        "x",
    ]
    with pytest.raises(ValueError, match="Unknown pipeline command"):
        converters._command_argv({"command": "missing"}, {}, index)
    with pytest.raises(ValueError, match="Unknown pipeline command"):
        converters._command_argv({"command": ""}, {}, index)

    warnings: set[str] = set()
    script = converters._step_script(
        {
            "command": "demo cmd",
            "values": {"target": "{{inputs.host}}"},
            "timeout": 12.5,
            "retries": 2,
            "continue_on_error": True,
            "condition": "{{steps.x.ok}} == true",
            "id": "s1",
        },
        {"os": "linux"},
        index,
        warnings,
        target="gitlab",
    )
    assert "timeout 12.5s" in script
    assert "until " in script and "sleep 1" in script
    assert script.endswith("|| true")
    assert "condition on step s1 was not translated" in warnings
    plain = converters._step_script(
        {"command": "no path", "values": "bad"},
        None,
        index,
        warnings,
        target="github",
    )
    assert plain == "python -m nadzoring no path"
    assert converters._step_script({"command": "no path"}, None, index, warnings, target="github").count("|| true") == 0


def test_stage_plan_and_job_helpers():
    """Stage planning handles nested documents, stored pipelines and empty plans."""
    nested = converters._stage_plan({
        "stages": [
            {"name": "", "description": "desc", "steps": [{"command": "no path"}, "not-a-step"]},
            "not-a-stage",
        ],
    })
    assert nested[0]["name"] == "Stage 1"
    assert nested[0]["steps"] == [{"command": "no path"}]
    stored = converters._stage_plan({
        "stages": [
            {"name": "One", "description": "first"},
            {"name": "One", "description": "duplicate"},
            "bad",
        ],
        "steps": [
            {"command": "no path", "stage": "One"},
            {"command": "no path"},
            {"command": "no path", "stage": "Two"},
            "not-a-step",
        ],
    })
    assert [item["name"] for item in stored] == ["One", "Two"]
    assert len(stored[0]["steps"]) == 2
    assert converters._stage_plan({"stages": [], "steps": "bad"}) == [
        {"name": "main", "description": "", "steps": []},
    ]
    assert converters._stage_plan({"stages": [{"name": "A"}], "steps": [{"stage": "A"}]})[0]["steps"] == [{"stage": "A"}]

    assert converters._unique_id("job", set(), "fallback") == "job"
    used = {"job"}
    assert converters._unique_id("job", used, "fallback") == "job-2"
    assert converters._unique_id("", used, "fallback") == "fallback"
    assert converters._job_steps(
        {
            "steps": [
                {
                    "command": "demo cmd",
                    "label": "L",
                    "matrix": {"os": ["a", "b"]},
                    "timeout": 90,
                    "continue_on_error": True,
                }
            ],
        },
        _index(),
        set(),
        target="github",
    )[0]["name"] == "L [os=a]"


def test_github_and_gitlab_generation():
    """Both CI targets produce valid YAML with inputs, variables and jobs."""
    index = _index()
    pipeline = _demo_pipeline()
    warnings: set[str] = set()
    plan = converters._stage_plan(pipeline)
    github = yaml.safe_load(converters._github_content(pipeline, plan, index, warnings))
    assert github["name"] == "Demo Pipeline!"
    assert github["on"]["workflow_dispatch"]["inputs"]["domain"]["default"] == "example.com"
    assert github["env"]["NADZORING_INPUT_DOMAIN"] == "${{ inputs.domain }}"
    assert github["env"]["NADZORING_VAR_SOURCE"] == "ci"
    assert github["jobs"]["inspect"]["timeout-minutes"] == 2
    assert github["jobs"]["extra"]["needs"] == ["inspect"]
    assert len(warnings) >= 1

    gitlab = yaml.safe_load(converters._gitlab_content(pipeline, plan, index, warnings))
    assert gitlab["stages"] == ["inspect", "extra"]
    assert gitlab["variables"]["NADZORING_INPUT_DOMAIN"] == "example.com"
    assert gitlab["variables"]["NADZORING_VAR_EMPTY"] == ""
    assert gitlab["nadzoring-inspect"]["timeout"] == "2m"
    assert gitlab["nadzoring-extra"]["needs"] == ["nadzoring-inspect"]
    assert gitlab["nadzoring-extra"]["script"] == ["echo 'No steps in this stage'"]

    duplicate = {"name": "Dup", "stages": [
        {"name": "Same", "steps": [{"command": "no path"}]},
        {"name": "Same", "steps": [{"command": "no path"}]},
    ]}
    dup_plan = converters._stage_plan(duplicate)
    dup_github = yaml.safe_load(converters._github_content(duplicate, dup_plan, index, set()))
    assert dup_github["jobs"]["same-2"]["needs"] == ["same"]
    dup_gitlab = yaml.safe_load(converters._gitlab_content(duplicate, dup_plan, index, set()))
    assert dup_gitlab["stages"] == ["same", "same-2"]
    assert dup_gitlab["nadzoring-same-2"]["needs"] == ["nadzoring-same"]

    minimal = {"name": "   ", "stages": [{"name": "Main", "description": "desc", "steps": []}], "timeout": True}
    github_min = yaml.safe_load(converters._github_content(minimal, converters._stage_plan(minimal), index, set()))
    assert github_min["name"] == "pipeline"
    assert "env" not in github_min
    assert "timeout-minutes" not in github_min["jobs"]["main"]
    gitlab_min = yaml.safe_load(converters._gitlab_content(minimal, converters._stage_plan(minimal), index, set()))
    assert "# description" not in gitlab_min["nadzoring-main"]
    assert "variables" not in gitlab_min
    assert "timeout" not in gitlab_min["nadzoring-main"]

    second = {"name": "No inputs", "stages": [{"name": "Main", "steps": [{"command": "no path"}]}], "timeout": -5}
    gh2 = converters._github_content(second, converters._stage_plan(second), index, set())
    assert "'on':" in gh2
    assert "env" not in yaml.safe_load(gh2)


def test_convert_pipeline_api_and_cli(tmp_path: Path, monkeypatch):
    """Conversion API handles targets, validation, CLI files and errors."""
    index = _index()
    with pytest.raises(TypeError, match="Pipeline must be an object"):
        converters.convert_pipeline([], "github", index=index)
    with pytest.raises(ValueError, match="Unsupported CI target"):
        converters.convert_pipeline({"name": "x"}, "jenkins", index=index)
    github = converters.convert_pipeline(_demo_pipeline(), "github", index=index)
    assert github["filename"] == ".github/workflows/demo-pipeline.yml"
    assert "generated by nadzoring" in github["content"].lower()
    assert github["warnings"]
    gitlab = pipeline_api.pipeline_to_gitlab_ci(_demo_pipeline(), index=index)
    assert gitlab["filename"] == ".gitlab-ci.yml"
    assert pipeline_api.pipeline_to_github_actions({"name": "x", "steps": [{"command": "no path"}]}, index=index)[
        "target"
    ] == "github"
    assert converters._env_key("PREFIX", "") == "PREFIX_VALUE"
    assert converters._github_content(
        {"name": "n", "inputs": {}},
        converters._stage_plan({"steps": [{"command": "no path"}]}),
        index,
        set(),
    ).startswith("# Generated")

    real = converters.convert_pipeline(
        {
            "name": "Real",
            "stages": [{"name": "Inspect", "steps": [{"command": "dns idn", "values": {"names": ["example.com"]}}]}],
        },
        "github",
    )
    assert "dns" in real["content"] and "idn" in real["content"]

    runner = CliRunner()
    pipeline_file = tmp_path / "pipeline.yaml"
    pipeline_file.write_text(
        "version: 1\nname: CLI pipeline\nstages:\n  - name: Inspect\n    steps:\n"
        "      - id: idn\n        command: dns idn\n        values:\n          names: ['example.com']\n",
        encoding="utf-8",
    )
    default_store = tmp_path / "pipelines.json"
    default_store.write_text("[]", encoding="utf-8")
    from nadzoring.web.catalog import catalog_index

    monkeypatch.setattr(pipeline_commands, "_catalog_index", lambda: catalog_index())
    result = runner.invoke(
        pipeline_commands.convert_pipeline_command,
        [str(pipeline_file), "--target", "github", "--store", str(default_store)],
    )
    assert result.exit_code == 0
    output_file = tmp_path / "out" / "workflow.yml"
    result = runner.invoke(
        pipeline_commands.convert_pipeline_command,
        [str(pipeline_file), "--target", "gitlab", "--file", str(output_file), "--store", str(default_store)],
    )
    assert result.exit_code == 0 and output_file.is_file()
    assert runner.invoke(
        pipeline_commands.convert_pipeline_command,
        [str(pipeline_file), "--target", "gitlab", "--file", str(output_file), "--store", str(default_store)],
    ).exit_code != 0
    assert runner.invoke(
        pipeline_commands.convert_pipeline_command,
        [str(pipeline_file), "--target", "gitlab", "--file", str(output_file), "--force", "--store", str(default_store)],
    ).exit_code == 0
    bad_file = tmp_path / "bad.yaml"
    bad_file.write_text("version: 1\nname: Bad\nsteps:\n  - command: missing command\n", encoding="utf-8")
    assert runner.invoke(
        pipeline_commands.convert_pipeline_command,
        [str(bad_file), "--target", "github", "--store", str(default_store)],
    ).exit_code != 0
    with monkeypatch.context() as patch:
        patch.setattr(pipeline_commands, "atomic_write_text", lambda *_a, **_k: (_ for _ in ()).throw(OSError("boom")))
        assert runner.invoke(
            pipeline_commands.convert_pipeline_command,
            [str(pipeline_file), "--target", "github", "--file", str(tmp_path / "x.yml"), "--store", str(default_store)],
        ).exit_code != 0


def test_crypto_workflow_validation_and_execution(monkeypatch):
    """Crypto workflow validates names/messages and never exposes private keys."""
    picked = random_participants(2)
    assert len(picked) == 2 and len(set(picked)) == 2
    assert len(random_participants(4)) == 4
    for bad in (1, True, len(crypto_workflow.PARTICIPANT_NAMES) + 1):
        with pytest.raises(ValueError, match="count"):
            random_participants(bad)
    assert _participant_names(None) and len(_participant_names(None)) == 2
    with pytest.raises(TypeError, match="list"):
        _participant_names("Alice")
    with pytest.raises(ValueError, match="Exactly two"):
        _participant_names(["Alice"])
    with pytest.raises(TypeError, match="strings"):
        _participant_names(["Alice", 5])
    with pytest.raises(ValueError, match="not be empty"):
        _participant_names(["Alice", " "])
    with pytest.raises(ValueError, match="printable"):
        _participant_names(["Alice", "a" * 40])
    with pytest.raises(ValueError, match="printable"):
        _participant_names(["Alice", "a\x00b"])
    with pytest.raises(ValueError, match="distinct"):
        _participant_names(["Alice", " alice "])
    assert _participant_names([" Alice ", "Bob"]) == ["Alice", "Bob"]
    with pytest.raises(TypeError, match="string"):
        _message_value(5)
    with pytest.raises(ValueError, match="empty"):
        _message_value("  ")
    with pytest.raises(ValueError, match="at most"):
        _message_value("x" * 501)
    assert _message_value(" hi ") == "hi"
    assert _preview("short") == "short"
    long_text = "x" * 100
    assert _preview(long_text).endswith("…") and len(_preview(long_text)) == 73
    with pytest.raises(ValueError, match="Unsupported hash"):
        run_crypto_workflow(["A", "B"], hash_algorithm="md5")

    result = run_crypto_workflow(["Алиса", "Боб"], message="secret message")
    assert result["ok"] is True
    assert result["title"] == "Алиса → Боб"
    assert [item["name"] for item in result["participants"]] == ["Алиса", "Боб"]
    assert [node["id"] for node in result["nodes"]] == [
        "keygen-alice",
        "keygen-bob",
        "encrypt",
        "decrypt",
        "sign",
        "verify",
    ]
    assert len(result["edges"]) == 6
    assert len(result["chart"]) == 6
    assert result["preview"]["verified"] is True
    assert result["preview"]["decrypted"] == "secret message"
    serialized = json.dumps(result)
    assert "BEGIN PRIVATE KEY" not in serialized
    assert "secret message" in serialized
    assert result["total_duration_ms"] >= 0.0

    randomized = run_crypto_workflow()
    assert randomized["ok"] is True and len(randomized["participants"]) == 2


def _settings(tmp_path: Path) -> server.WebSettings:
    """Create isolated dashboard settings."""
    static = tmp_path / "static"
    static.mkdir(exist_ok=True)
    (static / "index.html").write_text("<h1>dash</h1>", encoding="utf-8")
    return server.WebSettings(
        static_dir=static,
        pipelines_file=tmp_path / "pipelines.json",
        history_file=tmp_path / "history.jsonl",
        reports_dir=tmp_path / "reports",
        log_file=tmp_path / "events.jsonl",
        auth_file=tmp_path / "auth.json",
        run_timeout=5.0,
        config_file=tmp_path / "nadzoring.toml",
    )


async def _scenario(settings: server.WebSettings, callback: Any) -> Any:
    """Run an async scenario against a live test dashboard."""
    dash = server.Dashboard(settings)
    app = dash.build()
    client = TestClient(TestServer(app), cookie_jar=aiohttp.CookieJar(unsafe=True))
    await client.start_server()
    try:
        return await callback(dash, client)
    finally:
        await client.close()


def test_dashboard_new_endpoints_and_hardening(tmp_path: Path, monkeypatch):
    """Workflow, pipeline conversion, alert tests/history and roles work via API."""
    settings = _settings(tmp_path)
    notified: list[tuple[str, str]] = []

    async def fake_notify(config: Any, event: str, text: str, **_kwargs: Any) -> tuple[bool, str]:
        notified.append((event, text))
        return True, "ok"

    monkeypatch.setattr(server, "notify_event", fake_notify)

    async def scenario(dash: server.Dashboard, client: TestClient[Any, Any]) -> None:
        workflow = await client.post(
            "/api/crypto/workflow",
            json={"participants": ["Алиса", "Боб"], "message": "hello"},
        )
        assert workflow.status == 200
        payload = await workflow.json()
        assert payload["preview"]["decrypted"] == "hello"
        assert "private_key" not in json.dumps(payload)
        assert (await client.post("/api/crypto/workflow", json={})).status == 200
        assert (await client.post("/api/crypto/workflow", json={"participants": "bad"})).status == 400
        assert (await client.post("/api/crypto/workflow", json={"participants": ["A", 5]})).status == 400
        assert (await client.post("/api/crypto/workflow", json={"message": 5})).status == 400
        assert (await client.post("/api/crypto/workflow", json={"message": " "})).status == 400

        created_pipeline = await client.post(
            "/api/pipelines",
            json={
                "name": "Convert me",
                "stages": [{"name": "Inspect", "steps": [{
                    "id": "idn",
                    "command": "dns idn",
                    "values": {"names": ["example.com"]},
                }]}],
            },
        )
        assert created_pipeline.status == 201
        pipeline = await created_pipeline.json()
        converted = await client.get(f"/api/pipelines/{pipeline['id']}/convert/github")
        assert converted.status == 200
        converted_body = await converted.json()
        assert converted_body["target"] == "github"
        assert "jobs:" in converted_body["content"]
        assert (await client.get("/api/pipelines/missing/convert/github")).status == 404
        assert (await client.get(f"/api/pipelines/{pipeline['id']}/convert/jenkins")).status == 400

        await client.put(
            "/api/notifications",
            json={
                "telegram_bot_token": "1:a",
                "telegram_chat_id": "1",
                "telegram_enabled": True,
                "events": ["alert"],
            },
        )
        created = await client.post(
            "/api/alerts",
            json={
                "name": "Latency watch",
                "kind": "latency_threshold",
                "target": "http",
                "threshold": 10,
                "description": "Line 1\nLine 2",
                "notify_telegram": True,
            },
        )
        assert created.status == 201
        alert = await created.json()
        assert alert["description"] == "Line 1\nLine 2"
        updated = await client.put(f"/api/alerts/{alert['id']}", json={"enabled": False, "description": ""})
        assert updated.status == 200
        assert (await updated.json())["description"] == ""
        bad_alert = await client.post(
            "/api/alerts",
            json={"name": "x", "kind": "pipeline_failure", "description": "a" * 241},
        )
        assert bad_alert.status == 400
        bad_alert_type = await client.post(
            "/api/alerts",
            json={"name": "x", "kind": "pipeline_failure", "description": 5},
        )
        assert bad_alert_type.status == 400
        control_alert = await client.post(
            "/api/alerts",
            json={"name": "x", "kind": "pipeline_failure", "description": "bad\x00"},
        )
        assert control_alert.status == 400
        missing_test = await client.post("/api/alerts/missing/test", json={})
        assert missing_test.status == 404
        tested = await client.post(f"/api/alerts/{alert['id']}/test", json={})
        assert tested.status == 200
        assert (await tested.json())["tested"] is True
        assert notified and notified[-1][0] == "alert"
        await client.put(f"/api/alerts/{alert['id']}", json={"notify_telegram": False})
        assert (await client.post(f"/api/alerts/{alert['id']}/test", json={})).status == 200
        assert (await client.get("/api/alerts/history?limit=1")).status == 200
        assert (await client.get("/api/alerts/history?limit=bad")).status == 400
        assert (await client.get("/api/alerts/history?limit=0")).status == 400
        assert (await client.get("/api/alerts/history?limit=201")).status == 400

        operator_token = await client.post("/api/tokens", json={"name": "Op", "role": "operator"})
        assert operator_token.status == 201
        operator_secret = (await operator_token.json())["token"]
        viewer_token = await client.post("/api/tokens", json={"name": "Viewer", "role": "viewer"})
        viewer_secret = (await viewer_token.json())["token"]
        admin_token = await client.post("/api/tokens", json={"name": "Admin", "role": "admin"})
        admin_secret = (await admin_token.json())["token"]
        assert (
            await client.post(
                "/api/crypto/random",
                json={"bytes": 4},
                headers={"Authorization": f"Bearer {operator_secret}"},
            )
        ).status == 403
        assert (
            await client.get(
                "/api/crypto/status",
                headers={"Authorization": f"Bearer {viewer_secret}"},
            )
        ).status == 200
        assert (
            await client.post(
                "/api/crypto/random",
                json={"bytes": 4},
                headers={"Authorization": f"Bearer {admin_secret}"},
            )
        ).status == 200

        events = dash.events.read(limit=500)
        serialized = json.dumps(events)
        assert "private_key" not in serialized
        assert "workflow" in serialized

    asyncio.run(_scenario(settings, scenario))


def test_preferences_customization_validation():
    """Customization preferences validate scale, corners, sidebar and crypto views."""
    defaults = preferences.default_preferences()
    updated = preferences.update_preferences(
        defaults,
        {
            "default_view": "crypto",
            "ui_scale": 120,
            "corner_style": "round",
            "sidebar_collapsed": True,
            "accent": "emerald",
        },
    )
    assert updated.default_view == "crypto"
    assert updated.ui_scale == 120
    assert updated.corner_style == "round"
    assert updated.sidebar_collapsed is True
    assert updated.accent == "emerald"
    assert updated.to_dict()["ui_scale"] == 120
    with pytest.raises(ValueError, match="ui_scale"):
        preferences.update_preferences(defaults, {"ui_scale": 111})
    with pytest.raises(ValueError, match="corner_style"):
        preferences.update_preferences(defaults, {"corner_style": "fancy"})
    with pytest.raises(TypeError, match="sidebar_collapsed"):
        preferences.update_preferences(defaults, {"sidebar_collapsed": "yes"})
    for accent in ("indigo",):
        assert preferences.update_preferences(defaults, {"accent": accent}).accent == accent


def test_alert_description_and_redaction_and_exports(tmp_path: Path):
    """Alert descriptions, log redaction and library exports work as documented."""
    assert alerts._description_value(None) == ""
    assert alerts._description_value(" ok\t\n") == "ok"
    with pytest.raises(TypeError, match="description"):
        alerts._description_value(5)
    with pytest.raises(ValueError, match="description"):
        alerts._description_value("x" * 241)
    with pytest.raises(ValueError, match="description"):
        alerts._description_value("bad\x00")
    created = alerts.create_alert(
        {"name": "A", "kind": "pipeline_failure", "description": "why"},
        [],
    )
    assert created["description"] == "why"
    loaded = alerts.save_alerts([created], tmp_path / "alerts.json")
    assert loaded.is_file()
    parsed = alerts.load_alerts(loaded)
    assert parsed[0]["description"] == "why"
    redacted = logs.redact({
        "passphrase": "secret",
        "private_key": "pem",
        "authorization": "Bearer x",
        "api_key": "k",
        "access_token": "t",
        "credential": "c",
        "signature": "s",
        "nested": [{"totp": "123"}],
        "plain": "visible",
    })
    for key in ("passphrase", "private_key", "authorization", "api_key", "access_token", "credential", "signature"):
        assert redacted[key] == "[redacted]"
    assert redacted["nested"][0]["totp"] == "[redacted]"
    assert redacted["plain"] == "visible"

    assert callable(security_api.run_crypto_workflow)
    assert callable(security_api.symmetric_encrypt)
    assert callable(pipeline_api.convert_pipeline)
    assert callable(pipeline_api.pipeline_to_github_actions)
    assert web_api.Dashboard is server.Dashboard
    assert web_api.create_app is server.create_app
