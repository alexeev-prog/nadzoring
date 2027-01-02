"""Tests for new networking commands, header tabs, crypto UI and hardening updates."""

from __future__ import annotations

import asyncio
import json
import math
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer
from click.testing import CliRunner

from nadzoring.commands import network_commands, networking_commands
from nadzoring.network_base.address_tools import (
    cidr_contains,
    format_mac,
    ip_info,
    split_cidr,
)
from nadzoring.web import preferences, server
from nadzoring.web.catalog import catalog_index


def _settings(tmp_path: Path) -> server.WebSettings:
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
    dash = server.Dashboard(settings)
    client = TestClient(TestServer(dash.build()), cookie_jar=aiohttp.CookieJar(unsafe=True))
    await client.start_server()
    try:
        return await callback(dash, client)
    finally:
        await client.close()


def test_address_tools_new_helpers_and_commands():
    """Address classification, subnet splitting, containment and MAC formatting work."""
    info = ip_info("192.168.1.10")
    assert info["version"] == 4 and info["is_private"] is True
    assert ip_info("2001:db8::1")["version"] == 6
    with pytest.raises(ValueError, match="Invalid IP"):
        ip_info("nope")

    subnets = split_cidr("192.168.0.0/24", 26)
    assert [item["cidr"] for item in subnets] == [
        "192.168.0.0/26",
        "192.168.0.64/26",
        "192.168.0.128/26",
        "192.168.0.192/26",
    ]
    assert len(split_cidr("2001:db8::/64", 66, limit=1)) == 1
    for bad_args, error in (
        (("192.168.0.0/24", True), TypeError),
        (("192.168.0.0/24", "26"), TypeError),
    ):
        with pytest.raises(error):
            split_cidr(*bad_args)
    with pytest.raises(TypeError, match="limit"):
        split_cidr("192.168.0.0/24", 26, limit=True)
    with pytest.raises(ValueError, match="limit"):
        split_cidr("192.168.0.0/24", 26, limit=0)
    with pytest.raises(ValueError, match="Invalid CIDR"):
        split_cidr("bad/24", 26)
    with pytest.raises(ValueError, match="new_prefix"):
        split_cidr("192.168.0.0/24", 23)
    with pytest.raises(ValueError, match="new_prefix"):
        split_cidr("192.168.0.0/24", 33)

    assert cidr_contains("192.168.1.0/24", "192.168.1.25")["contained"] is True
    assert cidr_contains("192.168.1.0/24", "192.168.2.25")["contained"] is False
    mismatch = cidr_contains("192.168.1.0/24", "2001:db8::1")
    assert mismatch["version_match"] is False and mismatch["contained"] is False
    with pytest.raises(ValueError, match="Invalid CIDR or address"):
        cidr_contains("bad", "1.2.3.4")

    assert format_mac("aa-bb-cc-dd-ee-ff", "colon")["formatted"] == "aa:bb:cc:dd:ee:ff"
    assert format_mac("aa-bb-cc-dd-ee-ff", "hyphen")["formatted"] == "AA-BB-CC-DD-EE-FF"
    assert format_mac("aa-bb-cc-dd-ee-ff", "plain")["formatted"] == "AABBCCDDEEFF"
    assert format_mac("aa-bb-cc-dd-ee-ff", "cisco")["formatted"] == "AABB.CCDD.EEFF"
    with pytest.raises(ValueError, match="Unsupported MAC style"):
        format_mac("aa-bb-cc-dd-ee-ff", "weird")

    runner = CliRunner()
    result = runner.invoke(networking_commands.ip_info_command, ["10.0.0.1", "-o", "json"])
    assert result.exit_code == 0 and json.loads(result.output)[0]["address"] == "10.0.0.1"
    assert runner.invoke(networking_commands.ip_info_command, ["bad"]).exit_code != 0

    result = runner.invoke(
        networking_commands.subnet_split_command,
        ["192.168.0.0/24", "--prefix", "26", "-o", "json"],
    )
    assert result.exit_code == 0
    assert [item["cidr"] for item in json.loads(result.output)][0] == "192.168.0.0/26"
    assert runner.invoke(networking_commands.subnet_split_command, ["192.168.0.0/24", "--prefix", "23"]).exit_code != 0

    result = runner.invoke(
        networking_commands.cidr_contains_command,
        ["192.168.1.0/24", "192.168.1.5", "-o", "json"],
    )
    assert result.exit_code == 0 and json.loads(result.output)[0]["contained"] is True
    assert runner.invoke(networking_commands.cidr_contains_command, ["bad", "1.2.3.4"]).exit_code != 0
    assert runner.invoke(
        networking_commands.cidr_contains_command,
        ["192.168.1.0/24", "10.0.0.1", "--within"],
    ).exit_code != 0

    result = runner.invoke(
        networking_commands.mac_format_command,
        ["aa-bb-cc-dd-ee-ff", "--style", "cisco", "-o", "json"],
    )
    assert result.exit_code == 0 and json.loads(result.output)[0]["formatted"] == "AABB.CCDD.EEFF"
    assert runner.invoke(networking_commands.mac_format_command, ["bad"]).exit_code != 0


def test_tcp_ping_and_mtr_commands(monkeypatch: pytest.MonkeyPatch):
    """New TCP ping and MTR commands format rows and clamp parameters."""
    calls: list[tuple[str, int, int]] = []

    def fake_latency(host: str, *, port: int, samples: int, timeout_config: Any) -> dict[str, Any]:
        calls.append((host, port, samples))
        if host == "down.example":
            return {
                "host": host,
                "port": port,
                "sent": samples,
                "received": 0,
                "loss_pct": 100.0,
                "samples_ms": [],
                "summary": None,
                "status": "down",
                "error": "connection refused",
            }
        return {
            "host": host,
            "port": port,
            "sent": samples,
            "received": samples,
            "loss_pct": 0.0,
            "samples_ms": [1.0],
            "summary": {"min_ms": 1.0, "avg_ms": 1.5, "p95_ms": 2.0, "max_ms": 2.5, "jitter_ms": 0.2},
            "status": "ok",
            "error": None,
        }

    monkeypatch.setattr(network_commands, "measure_tcp_latency", fake_latency)
    runner = CliRunner()
    result = runner.invoke(
        network_commands.tcp_ping_command,
        ["ok.example", "down.example", "--port", "8443", "--samples", "3", "-o", "json"],
    )
    assert result.exit_code == 0
    assert sorted(calls) == [("down.example", 8443, 3), ("ok.example", 8443, 3)]
    rows = json.loads(result.output)
    assert [row["host"] for row in rows] == ["ok.example", "down.example"]
    assert rows[1]["error"] == "connection refused"

    mtr_calls: list[tuple[Any, ...]] = []

    def fake_mtr(target: str, **kwargs: Any) -> list[dict[str, Any]]:
        mtr_calls.append((target, kwargs))
        return [{"target": target, "hop": 1, "host": "gw", "ip": "10.0.0.1", "loss_pct": 0.0, "best_ms": 1.0, "avg_ms": 1.0, "worst_ms": 1.0}]

    monkeypatch.setattr(network_commands, "mtr", fake_mtr)
    result = runner.invoke(
        network_commands.mtr_command,
        ["example.com", "--cycles", "2", "--max-hops", "5", "--per-hop-timeout", "20", "--read-timeout", "3", "--sudo", "-o", "json"],
    )
    assert result.exit_code == 0
    rows = json.loads(result.output)
    assert rows[0]["target"] == "example.com"
    target, kwargs = mtr_calls[-1]
    assert target == "example.com"
    assert kwargs["cycles"] == 2 and kwargs["max_hops"] == 5
    assert kwargs["per_hop_timeout"] == 3.0 and kwargs["use_sudo"] is True


def test_preferences_new_customization_flags():
    """Animation and header-tab preferences validate and round-trip."""
    defaults = preferences.default_preferences()
    updated = preferences.update_preferences(defaults, {"ui_animations": False, "show_header_tabs": False})
    assert updated.ui_animations is False and updated.show_header_tabs is False
    assert updated.to_dict()["ui_animations"] is False and updated.to_dict()["show_header_tabs"] is False
    with pytest.raises(TypeError, match="ui_animations"):
        preferences.update_preferences(defaults, {"ui_animations": "no"})
    with pytest.raises(TypeError, match="show_header_tabs"):
        preferences.update_preferences(defaults, {"show_header_tabs": 1})


def test_security_headers_csp_logout_and_non_finite_json(tmp_path: Path):
    """CSP directives, logout clearing and non-finite JSON protection are enforced."""
    settings = _settings(tmp_path)

    async def scenario(dash: server.Dashboard, client: TestClient[Any, Any]) -> None:
        health = await client.get("/api/health")
        csp = health.headers["Content-Security-Policy"]
        for directive in ("worker-src 'none'", "manifest-src 'self'", "media-src 'none'", "frame-ancestors 'none'"):
            assert directive in csp
        assert health.headers["X-Content-Type-Options"] == "nosniff"

        nan = await client.post(
            "/api/run",
            data='{"x": NaN}',
            headers={"Content-Type": "application/json"},
        )
        assert nan.status == 400
        assert "finite numbers" in (await nan.json())["error"]
        infinity = await client.post(
            "/api/run",
            data='{"x": Infinity}',
            headers={"Content-Type": "application/json"},
        )
        assert infinity.status == 400

        logout = await client.post("/api/auth/logout", json={})
        assert logout.status == 200
        assert "cookies" in logout.headers["Clear-Site-Data"]
        assert "storage" in logout.headers["Clear-Site-Data"]

    asyncio.run(_scenario(settings, scenario))


def test_new_commands_are_catalogued_and_ui_bundle_updated():
    """New commands appear in the dashboard catalog and UI ships tabs/scenarios/convert UI."""
    index = catalog_index()
    for command_id in (
        "networking ip-info",
        "networking subnet-split",
        "networking cidr-contains",
        "networking mac-format",
        "network-base tcp-ping",
        "network-base mtr",
    ):
        assert command_id in index

    static = Path(server.__file__).parent / "static"
    html = (static / "index.html").read_text(encoding="utf-8")
    core_js = (static / "core.js").read_text(encoding="utf-8")
    crypto_js = (static / "crypto.js").read_text(encoding="utf-8")
    pipelines_js = (static / "pipelines.js").read_text(encoding="utf-8")
    views_js = (static / "views.js").read_text(encoding="utf-8")
    automation_js = (static / "automation.js").read_text(encoding="utf-8")
    css = (static / "styles.css").read_text(encoding="utf-8")
    i18n_js = (static / "i18n.js").read_text(encoding="utf-8")

    for token in ("topbar-row", "workspace-tabs", 'id="sidebar-collapse"'):
        assert token in html
    for token in (
        "WORKSPACE_VIEWS",
        "sanitiseOpenTabs",
        "ensureWorkspaceTab",
        "renderWorkspaceTabs",
        "openTabPickerModal",
        "data-pick-tab",
        "workspace-tab-add",
        "dataset.animations",
        "hide-header-tabs",
    ):
        assert token in core_js
    for token in (
        "cryptoT",
        "cryptoScenarios",
        "storeCryptoScenarios",
        "openCryptoScenarioModal",
        "crypto-scenario-save",
        "crypto-scenario-edit",
        "crypto-scenario-delete",
        "cryptoScenarioId",
        "cryptoNodeLabel",
        "cryptoEdgeLabel",
        "crypto-asym-encrypt-btn",
        "crypto-asym-decrypt-btn",
        "crypto-create-workflow-pipeline",
        "crypto-tool-grid",
        "workflow-lane",
        "crypto-graph-legend",
    ):
        assert token in crypto_js
    for token in (
        "openPipelineConvertModal",
        "convert-pipeline",
        "convert-choice-grid",
        "data-convert-choice",
        "convert-modal-preview",
        'id="convert-pipeline"',
    ):
        assert token in pipelines_js
    for token in (
        "setting-ui-animations",
        "setting-show-header-tabs",
        "ui_animations",
        "show_header_tabs",
        "dataset.animations",
        "hide-header-tabs",
    ):
        assert token in views_js
    for token in ("tool-name", "tool-binary", "tool-primary-grid", "tool-timeout", 'type="text"'):
        assert token in automation_js
    for token in (
        "workspace-tabs",
        "workspace-tab-add",
        "tab-picker-grid",
        "cascadeIn",
        "navCascade",
        "data-animations",
        "hide-header-tabs",
        "crypto-scenario-bar",
        "crypto-tool-grid",
        "workflow-lane",
        "convert-choice-grid",
        "tool-primary-grid",
    ):
        assert token in css
    for token in ('"tabs.add"', '"crypto.scenario.label"', '"pipelines.convertTitle"', "Криптография"):
        assert token in i18n_js
    for token in ("crypto.node.keygen_signing", "crypto.edge.signing_secret", "crypto.role.sender"):
        assert token in i18n_js


def test_console_encryption_switch_custom_selects_and_argument_split():
    """The console exposes an off-by-default encryption toggle and site-styled dropdowns."""
    static = Path(server.__file__).parent / "static"
    core_js = (static / "core.js").read_text(encoding="utf-8")
    views_js = (static / "views.js").read_text(encoding="utf-8")
    forms_js = (static / "forms.js").read_text(encoding="utf-8")
    i18n_js = (static / "i18n.js").read_text(encoding="utf-8")
    css = (static / "styles.css").read_text(encoding="utf-8")

    for token in (
        "console-encrypt-result",
        "consoleEncryptSwitchHtml",
        "updateConsoleEncryption",
        "console.encryptionOn",
        "console.encryptionOff",
        "data-run-encrypt",
    ):
        assert token in (views_js + i18n_js)
    assert "payload.encrypt = Boolean(encryptToggle.checked)" in forms_js
    assert "splitArgumentTokens" in forms_js
    assert "split(/\\s+/)" in forms_js
    for token in (
        "enhanceCustomSelects",
        "syncCustomSelect",
        "setCustomSelectOpen",
        "closeCustomSelects",
        "customSelectObserver",
        "select-trigger",
        "select-menu",
        "select-option",
    ):
        assert token in core_js
    for token in (".custom-select", ".select-trigger", ".select-menu", ".select-option", ".console-encrypt-switch"):
        assert token in css
    for key in (
        "console.encryptResult",
        "console.encryptHint",
        "Шифровать результат",
        "По умолчанию выключено",
    ):
        assert key in i18n_js
    assert "encrypt_results" in forms_js or "encrypt_results" in views_js
