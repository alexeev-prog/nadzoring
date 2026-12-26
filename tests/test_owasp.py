"""OWASP 2026 (Web 2025 + GenAI/Agentic 2026), CLI, API and dashboard UI tests."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer
from click.testing import CliRunner

from nadzoring.commands import security_commands
from nadzoring.security import owasp
from nadzoring.security.owasp import (
    OWASP_AGENTIC_TOP10_2026,
    OWASP_LLM_TOP10_2026,
    OWASP_TOP10_2021,
    OWASP_TOP10_2025,
    OWASP_TOP10_2026,
    OwaspRuntimeContext,
    audit_genai_owasp,
    audit_owasp_2026,
    audit_owasp_top10,
    owasp_markdown,
    owasp_rows,
)
from nadzoring.web import auth, catalog, preferences, server


def _settings(tmp_path: Path, auth_file: Path | None = None, *, cookie_secure: bool = False) -> server.WebSettings:
    """Create isolated dashboard settings."""
    static = tmp_path / "static"
    static.mkdir(parents=True, exist_ok=True)
    (static / "index.html").write_text("<h1>dash</h1>", encoding="utf-8")
    (static / "styles.css").write_text("body{}", encoding="utf-8")
    return server.WebSettings(
        static_dir=static,
        pipelines_file=tmp_path / "pipelines.json",
        history_file=tmp_path / "history.jsonl",
        reports_dir=tmp_path / "reports",
        log_file=tmp_path / "events.jsonl",
        auth_file=auth_file or (tmp_path / "auth.json"),
        run_timeout=5.0,
        cookie_secure=cookie_secure,
        config_file=tmp_path / "nadzoring.toml",
    )


async def _scenario(settings: server.WebSettings, callback: Any) -> Any:
    """Run an async scenario against a live dashboard client."""
    dash = server.Dashboard(settings)
    client = TestClient(TestServer(dash.build()), cookie_jar=aiohttp.CookieJar(unsafe=True))
    await client.start_server()
    try:
        return await callback(dash, client)
    finally:
        await client.close()


def _category(report: dict[str, Any], category_id: str) -> dict[str, Any]:
    """Return one category from a report."""
    return next(item for item in report["categories"] if item["id"] == category_id)


def _check(category: dict[str, Any], check_id: str) -> dict[str, Any]:
    """Return one control from a category."""
    return next(item for item in category["checks"] if item["id"] == check_id)


def test_owasp_catalog_and_combined_reports() -> None:
    """All official 2025/2026 catalogs are present and default reports aggregate all tracks."""
    assert len(OWASP_TOP10_2021) == 10
    assert [item["id"] for item in OWASP_TOP10_2021][:2] == ["A01:2021", "A02:2021"]
    assert [item["id"] for item in OWASP_TOP10_2025] == [
        "A01:2025",
        "A02:2025",
        "A03:2025",
        "A04:2025",
        "A05:2025",
        "A06:2025",
        "A07:2025",
        "A08:2025",
        "A09:2025",
        "A10:2025",
    ]
    assert OWASP_TOP10_2026 == OWASP_TOP10_2025
    assert [item["id"] for item in OWASP_LLM_TOP10_2026] == [f"LLM{i:02d}:2026" for i in range(1, 11)]
    assert [item["id"] for item in OWASP_AGENTIC_TOP10_2026] == [f"ASI{i:02d}:2026" for i in range(1, 11)]

    generated = datetime(2026, 1, 2, tzinfo=UTC)
    web = audit_owasp_top10(now=generated)
    assert web["framework"] == "OWASP Top 10:2025"
    assert web["version"] == "2025"
    assert web["generated_at"] == generated.isoformat()
    assert web["status"] == "warn"
    assert web["summary"]["fail"] == 0
    assert web["summary"]["categories"] == 10
    assert web["summary"]["pass"] + web["summary"]["warn"] == web["summary"]["total"]
    assert len(web["categories"]) == 10
    assert web["categories"][0]["framework"] == "OWASP Top 10:2025"
    assert _check(_category(web, "A01:2025"), "a01_runtime_auth")["scope"] == "runtime"
    assert _category(web, "A05:2025")["status"] == "pass"
    assert _category(web, "A10:2025")["status"] == "pass"

    combined = audit_owasp_2026(now=generated)
    assert combined["framework"].startswith("OWASP 2026")
    assert combined["version"] == "2026"
    assert combined["status"] == "warn"
    assert combined["summary"]["frameworks"] == 3
    assert combined["summary"]["categories"] == 30
    assert combined["summary"]["fail"] == 0
    assert len(combined["frameworks"]) == 3
    assert [item["framework"] for item in combined["frameworks"]] == [
        "OWASP Top 10:2025",
        "OWASP GenAI LLM Top 10:2026",
        "OWASP Top 10 for Agentic Applications 2026",
    ]
    assert len(combined["categories"]) == 30
    assert combined["summary"]["total"] == sum(len(category["checks"]) for category in combined["categories"])

    rows = owasp_rows(combined)
    assert len(rows) == 30
    assert rows[0]["category"] == "A01:2025"
    assert rows[0]["framework"] == "OWASP Top 10:2025"
    assert "Dashboard authentication status" in rows[0]["findings"]
    assert rows[0]["findings"] != "All controls passed"
    assert any(row["findings"] == "All controls passed" for row in rows)
    assert owasp_rows({}) == []
    minimal = owasp_rows({"categories": [{"id": "X", "checks": [{"status": "pass"}]}]})
    assert minimal[0]["findings"] == "All controls passed"


def test_owasp_framework_selection_and_validation() -> None:
    """Framework selection returns the requested tracks and rejects unknown names."""
    expected = {"all": (30, 3), "web": (10, 1), "genai": (20, 2), "llm": (10, 1), "agentic": (10, 1)}
    for framework, (categories, frameworks) in expected.items():
        report = audit_owasp_2026(framework=framework)
        assert len(report["categories"]) == categories
        assert len(report["frameworks"]) == frameworks
        assert report["summary"]["fail"] == 0
    with pytest.raises(ValueError, match="framework must be one of"):
        audit_owasp_2026(framework="unknown")
    genai = audit_genai_owasp(framework="genai")
    assert len(genai["frameworks"]) == 2
    assert genai["version"] == "2026"
    assert len(audit_genai_owasp(framework="llm")["categories"]) == 10
    assert len(audit_genai_owasp(framework="agentic")["categories"]) == 10
    with pytest.raises(ValueError, match="framework must be one of"):
        audit_genai_owasp(framework="unknown")


def test_owasp_runtime_hardening_and_secure_cookie_warning() -> None:
    """Hardened runtime settings turn every control green; partial auth warns on cookies."""
    hardened = OwaspRuntimeContext(
        auth_required=True,
        totp_enabled=True,
        cookie_secure=True,
        crypto_mode=True,
        encrypt_pipelines=True,
        encrypt_results=True,
    )
    report = audit_owasp_2026(runtime=hardened)
    assert report["status"] == "pass"
    assert report["score"] == 100
    assert report["summary"]["fail"] == 0
    assert report["summary"]["warn"] == 0
    assert report["summary"]["pass"] == report["summary"]["total"]
    assert all(category["status"] == "pass" for category in report["categories"])

    auth_only = OwaspRuntimeContext(auth_required=True)
    warning_report = audit_owasp_top10(runtime=auth_only)
    cookie_check = _check(_category(warning_report, "A02:2025"), "a02_runtime_secure_cookies")
    assert cookie_check["status"] == "warn"
    assert "not marked Secure" in cookie_check["detail"]
    auth_check = _check(_category(warning_report, "A01:2025"), "a01_runtime_auth")
    assert auth_check["status"] == "pass"

    local_report = audit_genai_owasp()
    assert _check(_category(local_report, "LLM02:2026"), "llm02_runtime_encryption")["status"] == "warn"
    assert _check(_category(local_report, "LLM03:2026"), "llm03_runtime_auth")["status"] == "warn"
    assert _check(_category(local_report, "ASI03:2026"), "asi03_runtime_auth")["status"] == "warn"
    assert _check(_category(local_report, "ASI10:2026"), "asi10_runtime_totp")["status"] == "warn"


def test_owasp_dependency_floor_lockfile_and_vector_branches(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Dependency, lockfile and vector-store controls cover pass and failure branches."""
    original = owasp.metadata.version

    def prerelease(package: str) -> str:
        return "3.13.3rc1" if package == "aiohttp" else original(package)

    monkeypatch.setattr(owasp.metadata, "version", prerelease)
    assert audit_owasp_top10()["summary"]["fail"] == 0

    monkeypatch.setattr(
        owasp.metadata,
        "version",
        lambda package: "1.0.0" if package == "cryptography" else "99.0.0",
    )
    outdated = audit_owasp_2026(framework="web")
    assert outdated["status"] == "fail"
    dependency_check = _check(_category(outdated, "A03:2025"), "a03_dependency_floors")
    assert "below 46.0.5" in dependency_check["detail"]

    def missing(_package: str) -> str:
        raise owasp.metadata.PackageNotFoundError("missing")

    monkeypatch.setattr(owasp.metadata, "version", missing)
    missing_report = audit_owasp_top10()
    a03 = _category(missing_report, "A03:2025")
    dependency_missing = _check(a03, "a03_dependency_floors")
    assert dependency_missing["status"] == "fail"
    assert "is not installed" in dependency_missing["detail"]

    monkeypatch.setattr(owasp.metadata, "version", original)
    empty_root = tmp_path / "empty"
    empty_root.mkdir()
    no_lock = audit_owasp_2026(empty_root, framework="web")
    assert _check(_category(no_lock, "A03:2025"), "a03_supply_chain_lockfile")["status"] == "fail"

    locked_root = tmp_path / "locked"
    locked_root.mkdir()
    (locked_root / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    with_lock = audit_owasp_2026(locked_root, framework="web")
    assert _check(_category(with_lock, "A03:2025"), "a03_supply_chain_lockfile")["status"] == "pass"

    empty_genai = audit_owasp_2026(empty_root, framework="llm")
    assert _check(_category(empty_genai, "LLM09:2026"), "llm09_vector_store_review")["status"] == "pass"

    (empty_root / "pyproject.toml").write_text("[project]\ndependencies = ['chromadb>=0.5']\n", encoding="utf-8")
    vector_report = audit_owasp_2026(empty_root, framework="llm")
    vector_check = _check(_category(vector_report, "LLM09:2026"), "llm09_vector_store_review")
    assert vector_check["status"] == "warn"
    assert "chromadb" in vector_check["detail"]


def test_owasp_package_shell_usage_is_flagged(tmp_path: Path) -> None:
    """A source tree containing shell=True fails package-level web and agentic controls."""
    (tmp_path / "network_base").mkdir()
    (tmp_path / "network_base" / "bad.py").write_text("subprocess.run(cmd, shell=True)\n", encoding="utf-8")
    web_report = audit_owasp_2026(tmp_path, framework="web")
    package_check = _check(_category(web_report, "A05:2025"), "a05_package_shell_free")
    assert package_check["status"] == "fail"
    assert "network_base/bad.py" in package_check["detail"]
    agentic_report = audit_owasp_2026(tmp_path, framework="agentic")
    assert _check(_category(agentic_report, "ASI05:2026"), "asi05_package_shell_free")["status"] == "fail"


def test_owasp_missing_source_tree_fails_closed(tmp_path: Path) -> None:
    """A missing source tree fails project controls instead of silently passing."""
    report = audit_owasp_top10(tmp_path)
    assert report["status"] == "fail"
    assert report["summary"]["fail"] > 0
    runner_check = _check(_category(report, "A05:2025"), "a05_shell_free")
    assert runner_check["status"] == "fail"
    assert "not found" in runner_check["detail"]


def test_owasp_cli_command_frameworks_and_strict_mode(tmp_path: Path) -> None:
    """The security owasp command renders selected frameworks and strict mode fails on failures."""
    runner = CliRunner()
    result = runner.invoke(security_commands.owasp_command, ["-o", "json"])
    assert result.exit_code == 0
    rows = json.loads(result.output)
    assert len(rows) == 30
    assert rows[0]["category"] == "A01:2025"

    web = runner.invoke(security_commands.owasp_command, ["--framework", "web", "-o", "json"])
    assert web.exit_code == 0
    assert len(json.loads(web.output)) == 10
    genai = runner.invoke(security_commands.owasp_command, ["--framework", "genai", "-o", "json"])
    assert genai.exit_code == 0
    assert len(json.loads(genai.output)) == 20

    empty_root = tmp_path / "empty"
    empty_root.mkdir()
    non_strict = runner.invoke(
        security_commands.owasp_command,
        ["--path", str(empty_root), "--framework", "web", "-o", "json"],
    )
    assert non_strict.exit_code == 0
    assert json.loads(non_strict.output)[0]["status"] == "fail"
    strict = runner.invoke(
        security_commands.owasp_command,
        ["--path", str(empty_root), "--strict", "-o", "json"],
    )
    assert strict.exit_code != 0
    assert "OWASP 2026 audit found failing controls" in strict.output


def test_owasp_settings_default_view_and_group_metadata() -> None:
    """The OWASP view is accepted as default and command groups expose descriptions/icons."""
    updated = preferences.update_preferences(preferences.default_preferences(), {"default_view": "owasp"})
    assert updated.default_view == "owasp"
    assert "owasp" in preferences.ALLOWED_VIEWS

    groups = catalog.catalog_groups(catalog.build_catalog())
    assert groups
    assert all(group["description"] and group["icon"] for group in groups)
    security = next(group for group in groups if group["name"] == "security")
    assert "OWASP" in security["description"]
    assert security["icon"] == "shield"

    custom = catalog.catalog_groups([{"group": "custom", "id": "custom test"}])
    assert custom[0]["description"] == "custom commands"
    assert custom[0]["icon"] == "command"


def test_owasp_api_local_hardened_and_corrupt_auth(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The API reports all frameworks, filter validation, local warnings and corrupt-auth 503."""
    local_settings = _settings(tmp_path / "local")

    async def local_scenario(dash: server.Dashboard, client: TestClient[Any, Any]) -> None:
        response = await client.get("/api/security/owasp")
        assert response.status == 200
        body = await response.json()
        assert body["status"] == "warn"
        assert body["summary"]["frameworks"] == 3
        assert body["summary"]["categories"] == 30
        assert len(body["frameworks"]) == 3
        assert len(body["categories"]) == 30
        assert dash.events.count(event="security") == 1

        web = await (await client.get("/api/security/owasp?framework=web")).json()
        assert len(web["categories"]) == 10
        assert len(web["frameworks"]) == 1
        genai = await (await client.get("/api/security/owasp?framework=genai")).json()
        assert len(genai["categories"]) == 20
        assert (await client.get("/api/security/owasp?framework=bad")).status == 400

        updated = await client.put(
            "/api/settings",
            json={
                "crypto_mode": True,
                "encrypt_pipelines": True,
                "encrypt_results": True,
            },
        )
        assert updated.status == 200
        hardened = await (await client.get("/api/security/owasp")).json()
        assert hardened["status"] == "warn"
        assert _check(_category(hardened, "A04:2025"), "a04_runtime_storage_encryption")["status"] == "pass"
        assert dash.events.count(event="security") == 4

    asyncio.run(_scenario(local_settings, local_scenario))

    corrupt_settings = _settings(tmp_path / "corrupt")
    corrupt_settings.auth_file.parent.mkdir(parents=True, exist_ok=True)
    corrupt_settings.auth_file.write_text("{bad", encoding="utf-8")
    corrupt_dash = server.Dashboard(corrupt_settings)
    corrupt_dash.events.append = lambda *a, **k: {}  # type: ignore[method-assign]

    def raise_auth_error() -> Any:
        raise auth.AuthError("broken")

    monkeypatch.setattr(corrupt_dash, "_auth_config", raise_auth_error)
    response = asyncio.run(corrupt_dash.owasp_audit_view(SimpleNamespace(query={})))  # type: ignore[arg-type]
    assert response.status == 503
    assert json.loads(response.text)["error"] == "Authentication configuration is invalid"


def test_owasp_api_authenticated_full_hardening(tmp_path: Path) -> None:
    """Authenticated dashboards with encryption and strict headers reach full OWASP 2026 pass."""
    auth_file = tmp_path / "secure-auth.json"
    _, secret = auth.setup_auth("admin", "password123", path=auth_file, enable_totp=True)
    assert secret is not None
    settings = _settings(tmp_path / "secure", auth_file, cookie_secure=True)

    async def scenario(dash: server.Dashboard, client: TestClient[Any, Any]) -> None:
        assert (await client.get("/api/security/owasp")).status == 401
        login = await client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "password123", "totp": auth.totp_code(secret)},
        )
        assert login.status == 200
        csrf = (await login.json())["csrf_token"]
        session_token = next(iter(dash.sessions))
        cookie_header = {"Cookie": f"nadzoring_session={session_token}"}
        updated = await client.put(
            "/api/settings",
            json={
                "crypto_mode": True,
                "encrypt_pipelines": True,
                "encrypt_results": True,
            },
            headers={**cookie_header, "X-CSRF-Token": csrf},
        )
        assert updated.status == 200
        response = await client.get("/api/security/owasp", headers=cookie_header)
        assert response.status == 200
        body = await response.json()
        assert body["status"] == "pass"
        assert body["score"] == 100
        assert body["summary"]["fail"] == 0
        assert body["summary"]["warn"] == 0
        assert dash.events.count(event="security") == 1

    asyncio.run(_scenario(settings, scenario))


def test_owasp_markdown_and_deeper_analysis() -> None:
    """Reports include severity/risk analysis and render escaped downloadable Markdown."""
    report = audit_owasp_2026()
    analysis = report["analysis"]
    assert analysis["risk_level"] in {"critical", "high", "medium", "low"}
    assert analysis["findings"] > 0
    assert analysis["top_findings"]
    assert analysis["recommendations"]
    assert analysis["scope"]["project"] > 0
    assert analysis["scope"]["runtime"] > 0
    assert sum(analysis["risk_breakdown"].values()) == len(report["categories"])
    first = analysis["top_findings"][0]
    assert {"framework", "category", "control_id", "severity", "risk", "recommendation"} <= set(first)
    assert report["categories"][0]["severity"]
    assert report["categories"][0]["risk"] in {"critical", "high", "medium", "low"}
    rows = owasp_rows(report)
    assert rows[0]["severity"]
    assert rows[0]["risk"]

    markdown = owasp_markdown(report)
    assert markdown.startswith("# OWASP 2026")
    assert "## Priority findings" in markdown
    assert "OWASP Top 10:2025" in markdown
    assert "OWASP GenAI LLM Top 10:2026" in markdown
    assert "OWASP Top 10 for Agentic Applications 2026" in markdown
    assert "### A01:2025" in markdown
    assert "### LLM01:2026" in markdown
    assert "### ASI01:2026" in markdown
    assert "Recommendation:" in markdown

    minimal = {
        "framework": "A|B",
        "version": "1",
        "summary": {},
        "analysis": {"top_findings": []},
        "categories": [{
            "id": "X",
            "name": "N",
            "status": "warn",
            "risk": "high",
            "summary": "line1\nline2",
            "checks": [{
                "status": "warn",
                "title": "T\nX",
                "scope": "project",
                "severity": "high",
                "detail": "d|e",
                "recommendation": "r",
            }],
        }],
    }
    minimal_md = owasp_markdown(minimal)
    assert "# A\\|B 1" in minimal_md

    duplicate = {
        "framework": "F",
        "version": "1",
        "categories": [{
            "id": "X",
            "name": "N",
            "risk": "high",
            "checks": [
                {
                    "id": "1",
                    "title": "T",
                    "status": "warn",
                    "severity": "high",
                    "scope": "project",
                    "detail": "d",
                    "recommendation": "same",
                },
                {
                    "id": "2",
                    "title": "T",
                    "status": "warn",
                    "severity": "high",
                    "scope": "project",
                    "detail": "d",
                    "recommendation": "same",
                },
                {
                    "id": "3",
                    "title": "T",
                    "status": "warn",
                    "severity": "high",
                    "scope": "project",
                    "detail": "d",
                    "recommendation": "",
                },
            ],
        }],
    }
    deduped = owasp._build_analysis([duplicate])  # ruff: ignore[private-member-access]
    assert len(deduped["recommendations"]) == 1
    assert deduped["recommendations"][0]["recommendation"] == "same"
    assert "No failing or warning controls were found." in minimal_md
    assert "d\\|e" in minimal_md
    assert "- Recommendation: r" in minimal_md


def test_owasp_api_export_formats_and_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The export endpoint produces downloadable JSON/Markdown and validates query params."""
    settings = _settings(tmp_path / "export")

    async def scenario(dash: server.Dashboard, client: TestClient[Any, Any]) -> None:
        exported_json = await client.get("/api/security/owasp/export?format=json&framework=web")
        assert exported_json.status == 200
        payload = await exported_json.json()
        assert payload["format"] == "json"
        assert payload["filename"] == "nadzoring-owasp-web.json"
        assert payload["content_type"] == "application/json"
        parsed = json.loads(payload["content"])
        assert parsed["version"] == "2026"
        assert parsed["frameworks"][0]["version"] == "2025"
        assert len(parsed["categories"]) == 10
        assert payload["score"] == parsed["score"]

        exported_md = await client.get("/api/security/owasp/export?format=markdown")
        assert exported_md.status == 200
        markdown = await exported_md.json()
        assert markdown["filename"] == "nadzoring-owasp-all.md"
        assert markdown["content_type"] == "text/markdown; charset=utf-8"
        assert markdown["content"].startswith("# OWASP 2026")
        assert "## Priority findings" in markdown["content"]
        assert "OWASP GenAI LLM Top 10:2026" in markdown["content"]
        assert dash.events.count(event="security") == 2

        assert (await client.get("/api/security/owasp/export?format=pdf")).status == 400
        assert (await client.get("/api/security/owasp/export?framework=bad")).status == 400

    asyncio.run(_scenario(settings, scenario))

    corrupt_settings = _settings(tmp_path / "corrupt-export")
    corrupt_settings.auth_file.parent.mkdir(parents=True, exist_ok=True)
    corrupt_settings.auth_file.write_text("{bad", encoding="utf-8")
    corrupt_dash = server.Dashboard(corrupt_settings)

    def raise_auth_error() -> Any:
        raise auth.AuthError("broken")

    monkeypatch.setattr(corrupt_dash, "_auth_config", raise_auth_error)
    response = asyncio.run(
        corrupt_dash.export_owasp_view(SimpleNamespace(query={"format": "json", "framework": "all"}))  # type: ignore[arg-type]
    )
    assert response.status == 503
    assert json.loads(response.text)["error"] == "Authentication configuration is invalid"


def test_workspace_tabs_ui_preview_and_bulk_close() -> None:
    """Tabs use replaceable preview tabs, a tab manager, bulk close actions and EN/RU labels."""
    static = Path(server.__file__).parent / "static"
    core_js = (static / "core.js").read_text(encoding="utf-8")
    i18n_js = (static / "i18n.js").read_text(encoding="utf-8")
    css = (static / "styles.css").read_text(encoding="utf-8")
    for token in (
        "WORKSPACE_TAB_LIMIT = 8",
        "previewTab: null",
        "sanitisePreviewTab",
        "promotePreviewTab",
        "promoteWorkspaceTab",
        "closeWorkspaceTabs",
        "closeAllWorkspaceTabs",
        "openTabManagerModal",
        "openTabPickerModal",
        "data-tab-manage-item",
        "workspace-tab-preview-dot",
        "workspace-tabs-manage",
        "workspace-tabs-close-all",
        "workspace-tab-preview-dot",
    ):
        assert token in core_js
    for token in (
        "tabs.manage",
        "tabs.manageHint",
        "tabs.closeSelected",
        "tabs.closeOthers",
        "tabs.closeAllTabs",
        "tabs.preview",
        "Управление вкладками",
        "Закрыть выбранные",
    ):
        assert token in i18n_js
    for token in (
        ".workspace-tab.preview",
        ".workspace-tab-preview-dot",
        ".tab-manager-list",
        ".tab-manager-row",
        ".workspace-tab-manage",
        ".workspace-tab-preview-dot",
    ):
        assert token in css


def test_owasp_dashboard_ui_bundle() -> None:
    """The dashboard ships OWASP 2026 framework sections, filters, group descriptions and EN/RU."""
    static = Path(server.__file__).parent / "static"
    html = (static / "index.html").read_text(encoding="utf-8")
    core_js = (static / "core.js").read_text(encoding="utf-8")
    app_js = (static / "app.js").read_text(encoding="utf-8")
    views_js = (static / "views.js").read_text(encoding="utf-8")
    i18n_js = (static / "i18n.js").read_text(encoding="utf-8")
    css = (static / "styles.css").read_text(encoding="utf-8")

    assert 'href="#owasp"' in html
    assert 'data-nav="owasp"' in html
    assert 'src="/static/views.js?v=46"' in html
    assert 'id="i-shield"' in html
    for token in ("owasp: null", 'owaspFramework: "all"', 'view: "owasp"', "OWASP Top 10"):
        assert token in core_js
    for token in ('"owasp"', "loadOwasp", "renderOwasp", "group.description"):
        assert token in app_js
    for token in (
        "async function loadOwasp",
        "function renderOwasp",
        "/api/security/owasp",
        "owasp-grid",
        "owasp-framework",
        "data-owasp-framework",
        "downloadOwaspReport",
        "owaspAnalysisHtml",
        "owasp-export-json",
        "owasp-export-markdown",
        "/api/security/owasp/export",
        "groupMeta",
        "group-desc",
        "picker-group",
    ):
        assert token in views_js
    for token in (
        "owasp.title",
        "nav.owasp",
        "view.owasp",
        "Соответствие OWASP 2026",
        "owasp.recommendation",
        "owasp.filterWeb",
        "owasp.filterGenai",
        "owasp.filterAgentic",
        "owasp.downloadJson",
        "owasp.downloadMarkdown",
        "owasp.analysis",
    ):
        assert token in i18n_js
    for token in (
        ".owasp-grid",
        ".owasp-card",
        ".owasp-check",
        ".owasp-recommendation",
        ".owasp-framework",
        ".owasp-filters",
        ".group-desc",
        ".picker-group small",
        ".owasp-analysis",
        ".owasp-findings",
    ):
        assert token in css
