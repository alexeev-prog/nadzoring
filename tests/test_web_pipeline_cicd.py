"""Tests for pipeline CI/CD API: import/export, run history, logs and artifacts."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from aiohttp.test_utils import TestClient, TestServer

from nadzoring.pipeline import store
from nadzoring.web import server


def _run(coro):
    """Run an async scenario."""
    return asyncio.run(coro)


def _settings(tmp_path: Path) -> server.WebSettings:
    """Create temporary dashboard settings with static assets."""
    static = tmp_path / "static"
    static.mkdir()
    (static / "index.html").write_text("<h1>dash</h1>", encoding="utf-8")
    (static / "styles.css").write_text("body{}", encoding="utf-8")
    return server.WebSettings(
        static_dir=static,
        pipelines_file=tmp_path / "pipelines.json",
        history_file=tmp_path / "history.jsonl",
        reports_dir=tmp_path / "reports",
        log_file=tmp_path / "events.jsonl",
        auth_file=tmp_path / "auth.json",
        run_timeout=5.0,
    )


async def _with_client(settings: server.WebSettings, scenario):
    """Run an async scenario against a live test client."""
    app = server.create_app(settings)
    client = TestClient(TestServer(app))
    await client.start_server()
    try:
        return await scenario(app, client)
    finally:
        await client.close()


def test_pipeline_import_export_endpoints_and_validation(tmp_path):
    """Import and export endpoints handle portable configurations and errors."""
    settings = _settings(tmp_path)
    yaml_text = """
version: 1
name: imported-yaml
description: from yaml
inputs:
  domain: example.com
stages:
  - name: Inspect
    description: first stage
    steps:
      - id: idn
        label: Check IDN
        command: dns idn
        values:
          names: ["{{inputs.domain}}"]
"""

    async def scenario(_app, client):
        imported = await client.post("/api/pipelines/import", json={"content": yaml_text})
        assert imported.status == 201
        record = await imported.json()
        assert record["name"] == "imported-yaml"
        assert record["stages"] == [{"name": "Inspect", "description": "first stage"}]
        assert record["steps"][0]["id"] == "idn"

        as_pipeline = await client.post(
            "/api/pipelines/import",
            json={
                "pipeline": {
                    "name": "from-object",
                    "stages": [{"name": "Main", "steps": [{"command": "dns idn"}]}],
                },
            },
        )
        assert as_pipeline.status == 201
        assert (await as_pipeline.json())["name"] == "from-object"

        raw_import = await client.post(
            "/api/pipelines/import",
            json={"name": "raw-body", "steps": [{"command": "dns idn"}]},
        )
        assert raw_import.status == 201
        assert (await raw_import.json())["name"] == "raw-body"

        assert (await client.post("/api/pipelines/import", json={"content": 5})).status == 400
        assert (await client.post("/api/pipelines/import", json={"pipeline": []})).status == 400
        assert (await client.post("/api/pipelines/import", json={"content": "a: ["})).status == 400
        assert (await client.post("/api/pipelines/import", json={"content": "- list\n"})).status == 400
        assert (await client.post("/api/pipelines/import", json={"content": ""})).status == 400

        export_yaml = await client.get(f"/api/pipelines/{record['id']}/export")
        assert export_yaml.status == 200
        assert export_yaml.headers["Content-Type"].startswith("application/x-yaml")
        assert "attachment" in export_yaml.headers["Content-Disposition"]
        assert f"nadzoring-{record['id']}.yaml" in export_yaml.headers["Content-Disposition"]
        assert "name: imported-yaml" in await export_yaml.text()

        export_json = await client.get(f"/api/pipelines/{record['id']}/export?format=json")
        assert export_json.status == 200
        assert export_json.headers["Content-Type"].startswith("application/json")
        assert json.loads(await export_json.text())["name"] == "imported-yaml"

        assert (await client.get(f"/api/pipelines/{record['id']}/export?format=toml")).status == 400
        assert (await client.get("/api/pipelines/missing/export")).status == 404

        runs_missing = await client.get("/api/pipelines/missing/runs")
        assert runs_missing.status == 404
        empty_runs = await client.get(f"/api/pipelines/{record['id']}/runs")
        assert empty_runs.status == 200
        assert (await empty_runs.json())["runs"] == []
        assert (await client.get("/api/pipelines/runs/missing")).status == 404
        assert (await client.get("/api/pipelines/runs/missing/artifacts/a.txt")).status == 404

    _run(_with_client(settings, scenario))
    assert store.load_runs(settings.pipelines_file) == []


def test_pipeline_run_persistence_history_and_artifacts(tmp_path, monkeypatch):
    """Running a pipeline persists runs, structured logs and downloadable artifacts."""
    settings = _settings(tmp_path)
    captured: dict[str, Any] = {}
    result_holder: dict[str, Any] = {}

    async def fake_execute(pipeline, **kwargs):
        captured.update({"pipeline": pipeline, **kwargs})
        return result_holder["result"]

    monkeypatch.setattr(server, "execute_pipeline", fake_execute)

    async def scenario(_app, client):
        created = await client.post(
            "/api/pipelines",
            json={
                "name": "cicd",
                "stages": [{"name": "Stage", "steps": [{"id": "s1", "command": "dns idn"}]}],
            },
        )
        assert created.status == 201
        pipeline_id = (await created.json())["id"]

        result_holder["result"] = {
            "run_id": "run123456789",
            "pipeline": {"id": pipeline_id, "name": "cicd"},
            "ok": True,
            "status": "passed",
            "steps": [
                {
                    "id": "s1",
                    "stage": "Stage",
                    "command": "dns idn",
                    "label": "Check",
                    "status": "passed",
                    "attempts": 1,
                    "condition_met": True,
                    "result": {"duration_ms": 2.0, "ok": True, "stdout": "hello"},
                    "artifacts": [
                        {
                            "name": "report.txt",
                            "step_id": "s1",
                            "stage": "Stage",
                            "content": "artifact body",
                            "content_type": "text/plain; charset=utf-8",
                            "size": 13,
                            "truncated": False,
                        },
                        {
                            "name": "weird.bin",
                            "step_id": "s1",
                            "stage": "Stage",
                            "content": "abc",
                            "content_type": "application/octet-stream",
                            "size": 3,
                            "truncated": False,
                        },
                        {
                            "name": "orphan.txt",
                            "step_id": "s1",
                            "stage": "Stage",
                            "content": "hidden",
                            "content_type": "text/plain; charset=utf-8",
                        },
                    ],
                },
            ],
            "stages": [{"name": "Stage", "description": "", "status": "passed", "ok": True, "steps": 1, "duration_ms": 2.0}],
            "logs": [{"stage": "Stage", "step_id": "s1", "level": "info", "stream": "stdout", "text": "hello"}],
            "artifacts": [
                {
                    "name": "report.txt",
                    "step_id": "s1",
                    "stage": "Stage",
                    "content": "artifact body",
                    "content_type": "text/plain; charset=utf-8",
                    "size": 13,
                    "truncated": False,
                },
                {
                    "name": "weird.bin",
                    "step_id": "s1",
                    "stage": "Stage",
                    "content": "abc",
                    "content_type": "application/octet-stream",
                    "size": 3,
                    "truncated": False,
                },
            ],
            "duration_ms": 2.0,
            "started_at": "2026-01-01T00:00:00+00:00",
            "finished_at": "2026-01-01T00:00:01+00:00",
        }
        ran = await client.post(
            f"/api/pipelines/{pipeline_id}/run",
            json={"timeout": 4, "inputs": {"host": "override"}},
        )
        assert ran.status == 200
        stored = await ran.json()
        assert captured["timeout"] == 4
        assert captured["inputs"] == {"host": "override"}
        assert captured["entries"]
        assert stored["run_id"] == "run123456789"
        assert stored["id"] == "run123456789"
        assert "content" not in stored["artifacts"][0]
        assert "content" not in stored["steps"][0]["artifacts"][0]
        assert stored["steps"][0]["artifacts"][2] == {
            "name": "orphan.txt",
            "step_id": "s1",
            "stage": "Stage",
            "content_type": "text/plain; charset=utf-8",
        }
        artifact_file = store.artifact_path(settings.pipelines_file, "run123456789", "report.txt")
        assert artifact_file.read_text(encoding="utf-8") == "artifact body"

        runs = await client.get(f"/api/pipelines/{pipeline_id}/runs")
        assert runs.status == 200
        summaries = (await runs.json())["runs"]
        assert len(summaries) == 1
        assert summaries[0]["run_id"] == "run123456789"
        assert summaries[0]["status"] == "passed"
        assert summaries[0]["steps"] == 1
        assert summaries[0]["artifacts"] == 2

        detail = await client.get("/api/pipelines/runs/run123456789")
        assert detail.status == 200
        detail_body = await detail.json()
        assert detail_body["logs"][0]["text"] == "hello"
        assert detail_body["stages"][0]["name"] == "Stage"

        download = await client.get("/api/pipelines/runs/run123456789/artifacts/report.txt")
        assert download.status == 200
        assert download.headers["Content-Type"].startswith("text/plain")
        assert "attachment" in download.headers["Content-Disposition"]
        assert "sandbox" in download.headers["Content-Security-Policy"]
        assert await download.text() == "artifact body"
        inline = await client.get("/api/pipelines/runs/run123456789/artifacts/report.txt?inline=1")
        assert "inline" in inline.headers["Content-Disposition"]
        weird = await client.get("/api/pipelines/runs/run123456789/artifacts/weird.bin")
        assert weird.status == 200
        assert weird.headers["Content-Type"].startswith("text/plain")
        assert (await client.get("/api/pipelines/runs/run123456789/artifacts/missing.txt")).status == 404

        artifact_file.unlink()
        assert (await client.get("/api/pipelines/runs/run123456789/artifacts/report.txt")).status == 404

        assert (await client.post(f"/api/pipelines/{pipeline_id}/run", json={"inputs": []})).status == 400
        assert (await client.post("/api/pipelines/missing/run", json={})).status == 404

        result_holder["result"] = {
            "ok": False,
            "pipeline": "not-a-dict",
            "steps": ["bad", {"id": "x", "artifacts": [{"name": "meta.txt", "content": "strip"}]}],
            "stages": None,
            "logs": {},
            "artifacts": [],
        }
        minimal = await client.post(f"/api/pipelines/{pipeline_id}/run", json={})
        assert minimal.status == 200
        minimal_body = await minimal.json()
        assert minimal_body["run_id"]
        assert minimal_body["status"] == "failed"
        assert minimal_body["ok"] is False
        assert minimal_body["pipeline"]["id"] == pipeline_id
        assert minimal_body["pipeline"]["name"] == "cicd"
        assert len(minimal_body["steps"]) == 1
        assert minimal_body["steps"][0]["artifacts"][0] == {"name": "meta.txt"}
        assert minimal_body["stages"] == []
        assert minimal_body["logs"] == []
        assert minimal_body["artifacts"] == []
        assert minimal_body["started_at"] and minimal_body["finished_at"]

    _run(_with_client(settings, scenario))
    assert server._safe_filename_part("bad/id\"name") == "badidname"
    assert server._safe_filename_part("") == "pipeline"
    dashboard = server.Dashboard(settings)
    assert len(dashboard._pipeline_runs()) == 2
    assert len(dashboard._pipeline_runs("missing")) == 0
    assert dashboard._run_summary({"pipeline": "bad", "steps": None, "artifacts": None})["pipeline"] == {}


def test_pipeline_static_bundle_contains_cicd_ui():
    """The dashboard bundle ships pipeline UI modules and icons."""
    static = Path(server.__file__).parent / "static"
    pipelines_js = (static / "pipelines.js").read_text(encoding="utf-8")
    html = (static / "index.html").read_text(encoding="utf-8")
    css = (static / "styles.css").read_text(encoding="utf-8")
    assert "/static/pipelines.js" in html
    assert "i-package" in html and "i-upload" in html and "i-check-circle" in html
    for token in (
        "pipelineStages",
        "pipelineResultHtml",
        "pipelineRunStagesHtml",
        "pipelineArtifactsHtml",
        "openImportPipelineModal",
        "refreshPipelineRuns",
        "condition",
    ):
        assert token in pipelines_js
    assert ".pipeline-track" in css
    assert ".pipeline-log-panel" in css
    assert ".artifact-grid" in css
    assert ".stage-card" in css
