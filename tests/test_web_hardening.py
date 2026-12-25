"""Security hardening, crypto workflow and dashboard UI bundle regression tests."""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from typing import Any

import aiohttp
import pytest
import yaml
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from nadzoring import pipeline as pipeline_api
from nadzoring import security as security_api
from nadzoring import web as web_api
from nadzoring.pipeline import converters
from nadzoring.pipeline.library import get_template, list_templates
from nadzoring.pipeline.schema import normalise_pipeline
from nadzoring.security import crypto_workflow
from nadzoring.security.crypto_workflow import PARTICIPANT_NAMES
from nadzoring.web import server


def _settings(tmp_path: Path) -> server.WebSettings:
    """Create isolated dashboard settings with a minimal static directory."""
    static = tmp_path / "static"
    static.mkdir(exist_ok=True)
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
        config_file=tmp_path / "nadzoring.toml",
    )


async def _scenario(settings: server.WebSettings, callback: Any) -> Any:
    """Run an async scenario against an isolated dashboard server."""
    dash = server.Dashboard(settings)
    app = dash.build()
    client = TestClient(TestServer(app), cookie_jar=aiohttp.CookieJar(unsafe=True))
    await client.start_server()
    try:
        return await callback(dash, client)
    finally:
        await client.close()


class _FakeRequest:
    """Minimal request double for direct ``_body`` validation tests."""

    def __init__(
        self,
        *,
        content_type: str = "application/json",
        content_length: int | None = None,
        payload: Any = None,
        error: Exception | None = None,
    ) -> None:
        self.content_type = content_type
        self.content_length = content_length
        self._payload = payload
        self._error = error

    async def json(self) -> Any:
        if self._error is not None:
            raise self._error
        return self._payload


def test_json_body_limits_and_error_handling(tmp_path: Path):
    """Body size, nesting depth and node budgets are enforced with JSON 413/400 errors."""
    server._validate_json_limits({"a": [1, 2, {"b": None}]})
    nested: Any = 1
    for _ in range(server._MAX_JSON_DEPTH + 5):
        nested = [nested]
    with pytest.raises(ValueError, match="nested too deeply"):
        server._validate_json_limits({"deep": nested})
    with pytest.raises(ValueError, match="too large"):
        server._validate_json_limits([0] * (server._MAX_JSON_NODES + 1))

    too_large = _FakeRequest(content_length=server._MAX_BODY + 1)
    with pytest.raises(web.HTTPRequestEntityTooLarge):
        asyncio.run(server._body(too_large))  # type: ignore[arg-type]
    http_error = _FakeRequest(error=web.HTTPRequestEntityTooLarge(max_size=1, actual_size=2))
    with pytest.raises(web.HTTPRequestEntityTooLarge):
        asyncio.run(server._body(http_error))  # type: ignore[arg-type]
    assert asyncio.run(server._body(_FakeRequest(payload={"ok": True}))) == {"ok": True}  # type: ignore[arg-type]

    settings = _settings(tmp_path)
    body = b'{"value":"' + b"a" * server._MAX_BODY + b'"}'

    async def scenario(dash: server.Dashboard, client: TestClient[Any, Any]) -> None:
        oversized = await client.post(
            "/api/run",
            data=body,
            headers={"Content-Type": "application/json"},
        )
        assert oversized.status == 413
        assert (await oversized.json())["error"] == "Request body is too large"
        assert oversized.headers["X-Content-Type-Options"] == "nosniff"
        assert oversized.headers["Cache-Control"] == "no-store"
        assert "Content-Security-Policy" in oversized.headers

        deep: Any = 1
        for _ in range(server._MAX_JSON_DEPTH + 5):
            deep = {"n": deep}
        too_deep = await client.post("/api/run", json={"deep": deep})
        assert too_deep.status == 400
        assert "nested too deeply" in (await too_deep.json())["error"]

        many_nodes = await client.post("/api/run", json={"items": list(range(server._MAX_JSON_NODES))})
        assert many_nodes.status == 400
        assert "too large" in (await many_nodes.json())["error"]

    asyncio.run(_scenario(settings, scenario))


def test_crypto_workflow_api_hash_algorithm_and_secrets(tmp_path: Path):
    """Workflow endpoint validates hashes, random names and never leaks private keys."""
    direct = security_api.run_crypto_workflow(["Alice", "Bob"], message="direct", hash_algorithm="sha384")
    assert direct["preview"]["hash_algorithm"] == "sha384"
    assert direct["preview"]["verified"] is True

    settings = _settings(tmp_path)

    async def scenario(dash: server.Dashboard, client: TestClient[Any, Any]) -> None:
        response = await client.post(
            "/api/crypto/workflow",
            json={
                "participants": ["Alice", "Bob"],
                "message": "api secret",
                "hash_algorithm": "sha512",
            },
        )
        assert response.status == 200
        payload = await response.json()
        assert payload["preview"]["decrypted"] == "api secret"
        assert payload["preview"]["hash_algorithm"] == "sha512"
        assert payload["preview"]["verified"] is True
        assert len(payload["nodes"]) == 6 and len(payload["edges"]) == 6
        assert "BEGIN PRIVATE KEY" not in json.dumps(payload)

        bad_hash = await client.post("/api/crypto/workflow", json={"hash_algorithm": "md5"})
        assert bad_hash.status == 400

        randomized = await client.post("/api/crypto/workflow", json={})
        assert randomized.status == 200
        names = [item["name"] for item in (await randomized.json())["participants"]]
        assert len(names) == 2 and all(name in PARTICIPANT_NAMES for name in names)

        events = dash.events.read(limit=200, event="crypto")
        serialized = json.dumps(events)
        assert "private_key" not in serialized
        assert "BEGIN PRIVATE KEY" not in serialized
        workflow_events = [event for event in events if event.get("data", {}).get("operation") == "workflow"]
        assert workflow_events and workflow_events[0]["data"]["hash_algorithm"] in {"sha256", "sha384", "sha512"}

    asyncio.run(_scenario(settings, scenario))


def test_crypto_templates_library_exports_and_conversion(tmp_path: Path):
    """Crypto pipeline templates validate, convert to CI and public exports work."""
    ids = {item["id"] for item in list_templates()}
    assert {"crypto-handshake", "crypto-audit"} <= ids
    index = web_api.catalog_index()
    for template_id in ("crypto-handshake", "crypto-audit"):
        document = get_template(template_id, name=f"Custom {template_id}")
        normalized = normalise_pipeline(document, index)
        github = pipeline_api.convert_pipeline(normalized, "github", index=index)
        gitlab = pipeline_api.convert_pipeline(normalized, "gitlab", index=index)
        assert "generated by nadzoring" in github["content"].lower()
        assert "jobs:" in github["content"]
        assert "stages:" in gitlab["content"]
        assert github["target"] == "github" and gitlab["target"] == "gitlab"

    assert callable(pipeline_api.get_template)
    assert callable(pipeline_api.list_templates)
    assert callable(pipeline_api.record_version)
    assert callable(pipeline_api.diff_documents)
    assert callable(security_api.run_crypto_workflow)
    assert callable(web_api.build_catalog)
    assert callable(web_api.catalog_groups)
    assert callable(web_api.catalog_index)
    assert crypto_workflow.run_crypto_workflow(["A", "B"], message="x")["ok"] is True

    settings = _settings(tmp_path)

    async def scenario(dash: server.Dashboard, client: TestClient[Any, Any]) -> None:
        templates = await client.get("/api/pipelines/templates")
        assert templates.status == 200
        listed_ids = {item["id"] for item in (await templates.json())["templates"]}
        assert {"crypto-handshake", "crypto-audit"} <= listed_ids
        detail = await client.get("/api/pipelines/templates/crypto-handshake", params={"name": "Audit"})
        assert detail.status == 200
        created = await client.post("/api/pipelines", json=(await detail.json())["pipeline"])
        assert created.status == 201
        pipeline_record = await created.json()
        assert pipeline_record["name"] == "Audit"
        converted = await client.get(f"/api/pipelines/{pipeline_record['id']}/convert/gitlab")
        assert converted.status == 200
        body = await converted.json()
        assert body["filename"] == ".gitlab-ci.yml"
        assert "nadzoring-key-material" in body["content"]
        github = await client.get(f"/api/pipelines/{pipeline_record['id']}/convert/github")
        assert github.status == 200
        assert "crypto" in (await github.json())["content"]

    asyncio.run(_scenario(settings, scenario))


def test_dashboard_ui_bundle_tabs_crypto_resize_and_customization():
    """Static bundle ships crypto view, tabs, resize handles, customization and fixes."""
    static = Path(server.__file__).parent / "static"
    html = (static / "index.html").read_text(encoding="utf-8")
    crypto_js = (static / "crypto.js").read_text(encoding="utf-8")
    pipelines_js = (static / "pipelines.js").read_text(encoding="utf-8")
    automation_js = (static / "automation.js").read_text(encoding="utf-8")
    views_js = (static / "views.js").read_text(encoding="utf-8")
    core_js = (static / "core.js").read_text(encoding="utf-8")
    css = (static / "styles.css").read_text(encoding="utf-8")
    i18n_js = (static / "i18n.js").read_text(encoding="utf-8")

    assert (static / "crypto.js").is_file()
    for script in re.findall(r"/static/([A-Za-z0-9_.-]+\.js)", html):
        assert (static / script).is_file(), f"missing script {script}"
    for token in ('href="#crypto"', 'data-nav="crypto"', "crypto.js", "sidebar-resize", "sidebar-collapse", "i-graph"):
        assert token in html
    for token in (
        "renderCrypto",
        "cryptoWorkflowGraph",
        "cryptoTimingChart",
        "cryptoPreviewHtml",
        "cryptoParticipantCards",
        "CRYPTO_NAME_POOL",
        "runCryptoWorkflow",
        "/api/crypto/workflow",
        "data-crypto-tab",
        "cryptoTab",
        "crypto-random-names",
        "bindSplitResize",
        "crypto-preview-resize",
    ):
        assert token in crypto_js
    for token in (
        "pipelineConvertPanel",
        "generatePipelineConversion",
        "pipelineConvertPreviewHtml",
        "GitHub Actions",
        "GitLab CI/CD",
        "data-convert-target",
        "pipeline-convert-preview",
        "/convert/",
    ):
        assert token in pipelines_js
    for token in (
        "data-automation-tab",
        "automationTab",
        "alertHistoryRows",
        "data-test-alert",
        "data-toggle-alert",
        "alert-description",
        "tools-json",
        "apply-tools-json",
        "data-tools-tab",
    ):
        assert token in automation_js
    for token in (
        "data-settings-tab",
        "data-settings-group",
        "setting-ui-scale",
        "setting-corner-style",
        "setting-sidebar-collapsed",
        "monitor-resize",
        "emerald",
        "indigo",
    ):
        assert token in views_js
    for token in (
        "tabsHtml",
        "showTabPanel",
        "setSidebarCollapsed",
        "sidebarWidth",
        "monitorWidth",
        "cryptoPreviewWidth",
        "dataset.corners",
        "dataset.scale",
    ):
        assert token in core_js
    for token in (
        ".tabs",
        ".tab {",
        ".crypto-workflow-layout",
        ".workflow-graph",
        ".convert-preview",
        ".alert-history",
        ".tools-json",
        'data-accent="emerald"',
        'data-accent="indigo"',
        ".accent-emerald",
        ".accent-indigo",
        'data-corners="round"',
        'data-scale="120"',
        "#app.sidebar-collapsed",
        "--monitor-list-width",
        "min-width: 0",
    ):
        assert token in css
    for token in ('"nav.crypto"', '"view.crypto"', "Криптография"):
        assert token in i18n_js


def test_vulnerability_regressions_injection_and_paths(tmp_path: Path):
    """Shell/YAML injection, path traversal and sensitive error messages are contained."""
    assert server._safe_filename_part("../../etc/passwd\r\nX-Evil: 1") == "etcpasswdX-Evil1"
    assert server._safe_filename_part("") == "pipeline"
    assert converters._env_key("NADZORING_VAR", "x\nBAD") == "NADZORING_VAR_X_BAD"

    malicious = "$(touch /tmp/pwned); rm -rf / `id`"
    pipeline = {
        "name": "Injection\non: push",
        "stages": [
            {
                "name": "Main",
                "steps": [{"id": "idn", "command": "dns idn", "values": {"names": [malicious]}}],
            },
        ],
    }
    converted = converters.convert_pipeline(pipeline, "github")
    document = yaml.safe_load(converted["content"])
    assert document["name"] == "Injection\non: push"
    assert isinstance(document["on"], dict) and "workflow_dispatch" in document["on"]
    assert f"'{malicious}'" in converted["content"]

    settings = _settings(tmp_path)

    async def scenario(dash: server.Dashboard, client: TestClient[Any, Any]) -> None:
        for path in (
            "/static/%2e%2e/%2e%2e/etc/passwd",
            "/static/..%2fserver.py",
            "/api/pipelines/runs/..%2f..%2fetc/artifacts/passwd",
        ):
            response = await client.get(path)
            assert response.status in {400, 403, 404}
        missing = await client.get("/api/pipelines/missing/convert/github")
        assert missing.status == 404
        bad_target = await client.post(
            "/api/crypto/decrypt",
            json={"token": "not-a-token", "passphrase": "super-secret-passphrase"},
        )
        assert bad_target.status == 400
        error_text = (await bad_target.json())["error"]
        assert "super-secret-passphrase" not in error_text
        assert "Traceback" not in error_text

    asyncio.run(_scenario(settings, scenario))
