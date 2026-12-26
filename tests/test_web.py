"""Tests for the local web dashboard, catalog, runner and API."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import click
import pytest
from aiohttp.test_utils import TestClient, TestServer

from nadzoring import __version__
from nadzoring.commands import web_commands
from nadzoring.history import Observation, append_observation
from nadzoring.web import catalog as catalog_module
from nadzoring.web import pipelines, runner, server
from nadzoring.web.runner import CommandResult


def _make_root() -> click.Group:
    """Build a small Click tree with every supported parameter type."""

    @click.group()
    def root() -> None:
        """Test root group."""

    @root.command()
    @click.option("--choice", type=click.Choice(["a", "b"]), default="a")
    @click.option("--irange", type=click.IntRange(1, 5))
    @click.option("--frange", type=click.FloatRange(0.5, 2.0))
    @click.option("--num", type=click.INT)
    @click.option("--ratio", type=click.FLOAT)
    @click.option("--boolval", type=click.BOOL)
    @click.option("--path", type=click.Path(exists=False))
    @click.option("--multi", multiple=True, default=("x", "y"))
    @click.option("--flag", is_flag=True)
    @click.option("--hidden", hidden=True)
    @click.option("--secret", default=None)
    @click.option("--output", type=click.Choice(["json", "yaml"]))
    @click.option("--default-callable", default=lambda: 1)
    @click.argument("args", nargs=-1)
    def leaf(**_kwargs: object) -> None:
        """Leaf command."""

    @root.group()
    def demo() -> None:
        """Demo group."""

    @demo.command()
    def child() -> None:
        """Child command."""

    @root.group(name="web")
    def web() -> None:
        """Web group."""

    @web.command()
    def serve() -> None:
        """Serve command."""

    root.add_command(demo, name="demo-alias")
    return root


def test_catalog_introspection():
    """Catalog entries expose all supported parameter metadata."""
    entries = catalog_module.build_catalog(_make_root())
    assert [entry["id"] for entry in entries] == ["demo child", "leaf"]
    leaf = next(entry for entry in entries if entry["id"] == "leaf")
    params = {param["name"]: param for param in leaf["params"]}
    assert params["choice"]["type"]["kind"] == "choice"
    assert params["irange"]["type"]["min"] == 1
    assert params["frange"]["type"]["max"] == 2.0
    assert params["num"]["type"]["kind"] == "int"
    assert params["ratio"]["type"]["kind"] == "float"
    assert params["boolval"]["type"]["kind"] == "bool"
    assert params["path"]["type"]["kind"] == "path"
    assert params["multi"]["default"] == ["x", "y"]
    assert params["flag"]["default"] is False
    assert params["hidden"]["hidden"] is True
    assert params["output"]["hidden"] is True
    assert params["secret"]["secret"] is True
    assert params["default_callable"]["default"] is None
    assert params["args"]["kind"] == "argument"
    assert params["args"]["multiple"] is True
    assert leaf["supports_json"] is True
    assert catalog_module._param_spec(object()) is None  # type: ignore[arg-type]


def test_catalog_real_tree_and_groups():
    """The installed tree excludes aliases and the web command."""
    entries = catalog_module.build_catalog()
    ids = {entry["id"] for entry in entries}
    assert "dns resolve" in ids
    assert "block check" in ids
    assert "rkn check" not in ids
    assert "web serve" not in ids
    assert catalog_module.catalog_index(entries)["dns resolve"]["supports_json"] is True
    assert catalog_module.catalog_index(entries)["completion bash"]["supports_json"] is False
    groups = catalog_module.catalog_groups(entries)
    assert any(group["name"] == "dns" and group["count"] > 0 for group in groups)
    assert any(group["name"] == "general" for group in groups)
    assert catalog_module.catalog_index([]) == {}


def test_runner_helpers():
    """Value normalisation, JSON parsing and failure classification."""
    assert runner._is_flag_value(True) is True
    assert runner._is_flag_value("yes") is True
    assert runner._is_flag_value(0) is False
    assert runner._items(None) == []
    assert runner._items(["a", "", None]) == ["a"]
    assert runner._items("a") == ["a"]
    assert runner._items("") == []
    assert runner._trim("short") == "short"
    assert "truncated" in runner._trim("x" * 20, limit=5)
    assert runner._parse_json("") is None
    assert runner._parse_json("text") is None
    assert runner._parse_json("[") is None
    assert runner._parse_json('{"a": 1}') == {"a": 1}
    assert runner._is_failure("block status", 3) is False
    assert runner._is_failure("block status", 4) is True
    assert runner._is_failure("core version", 3) is False
    assert runner._is_failure("core version", 2) is True
    assert runner._is_failure("dns resolve", 1) is True
    assert runner._timeout_value(None) == 120.0
    assert runner._timeout_value("bad") == 120.0
    assert runner._timeout_value(0) == 1.0
    assert runner._timeout_value(9999) == 600.0


def test_build_argv_real_commands():
    """Forms map to Click options and positional arguments."""
    entries = catalog_module.build_catalog()
    index = catalog_module.catalog_index(entries)
    argv = runner.build_argv(
        index["dns resolve"],
        {
            "domains": ["example.com", "example.org"],
            "record_types": ["A", "MX"],
            "short": True,
            "nameserver": "1.1.1.1",
            "output": "yaml",
            "save": "x",
            "watch": True,
        },
        python_executable="python",
    )
    assert argv[:5] == ["python", "-m", "nadzoring", "dns", "resolve"]
    assert "example.com" in argv and "--type" in argv and "MX" in argv
    assert "--short" in argv
    assert "--output" in argv
    assert argv[argv.index("--output") + 1] == "json"
    assert "--save" not in argv
    assert "--watch" not in argv
    assert "--no-color" in argv

    completion = runner.build_argv(index["completion bash"], {})
    assert "--output" not in completion
    assert completion[-2:] == ["completion", "bash"]

    long_running = runner.build_argv(index["monitor http"], {"url": "https://example.com"})
    assert "--cycles" in long_running and "1" in long_running
    explicit = runner.build_argv(index["monitor http"], {"url": "https://example.com", "cycles": 4})
    assert "4" in explicit
    invalid = runner.build_argv(index["monitor http"], {"url": "https://example.com", "cycles": "bad"})
    assert "1" in invalid
    unguarded = runner.build_argv(index["dns monitor"], {"domain": "example.com", "cycles": 0})
    assert "1" in unguarded
    no_cycles = runner.build_argv(index["arp monitor-spoofing"], {})
    assert "--cycles" not in no_cycles

    health = runner.build_argv(index["dns health"], {"domain": "example.com"})
    assert health[-5:] == ["example.com", "--output", "json", "--quiet", "--no-color"]


def test_command_result_serialisation():
    """Command results serialise all public fields."""
    result = CommandResult("dns idn", True, 0, 1.0, values={"names": ["x"]})
    assert result.as_dict()["command"] == "dns idn"
    assert result.as_dict()["values"] == {"names": ["x"]}


class _FakeProcess:
    def __init__(self, *, code: int | None = 0, stdout: bytes = b"", stderr: bytes = b"", timeout: bool = False):
        self.returncode = code
        self.stdout = stdout
        self.stderr = stderr
        self.timeout = timeout
        self.killed = False

    async def communicate(self) -> tuple[bytes, bytes]:
        """Return output, optionally raising one timeout first."""
        if self.timeout:
            self.timeout = False
            raise TimeoutError
        return self.stdout, self.stderr

    def kill(self) -> None:
        """Mark the process as killed."""
        self.killed = True


def _run(coro):
    """Run one coroutine in a fresh event loop."""
    return asyncio.run(coro)


def test_run_command_success_and_errors(monkeypatch):
    """Subprocess results handle success, failures and timeouts."""
    entries = catalog_module.build_catalog()
    process = _FakeProcess(stdout=b'[{"value": 1}]')
    monkeypatch.setattr(runner.asyncio, "create_subprocess_exec", AsyncMock(return_value=process))
    result = _run(runner.run_command("dns idn", {"names": ["example.com"]}, entries=entries))
    assert result.ok is True
    assert result.data == [{"value": 1}]

    failed = _FakeProcess(code=2, stderr=b"line\nfailure")
    monkeypatch.setattr(runner.asyncio, "create_subprocess_exec", AsyncMock(return_value=failed))
    error = _run(runner.run_command("dns idn", {"names": ["x"]}, entries=entries))
    assert error.ok is False
    assert error.error == "failure"

    silent = _FakeProcess(code=2)
    monkeypatch.setattr(runner.asyncio, "create_subprocess_exec", AsyncMock(return_value=silent))
    assert _run(runner.run_command("dns idn", {"names": ["x"]}, entries=entries)).error == "Exited with code 2"

    timed = _FakeProcess(timeout=True)
    monkeypatch.setattr(runner.asyncio, "create_subprocess_exec", AsyncMock(return_value=timed))
    timeout_result = _run(runner.run_command("dns idn", {"names": ["x"]}, timeout=0.01, entries=entries))
    assert timeout_result.timed_out is True
    assert timed.killed is True

    monkeypatch.setattr(runner.asyncio, "create_subprocess_exec", AsyncMock(side_effect=OSError("boom")))
    start_error = _run(runner.run_command("dns idn", {"names": ["x"]}, entries=entries))
    assert start_error.error.startswith("Cannot start command")

    assert _run(runner.run_command("unknown command", {}, entries=entries)).error.startswith("Unknown command")


def test_run_command_status_exit_codes(monkeypatch):
    """Block status partially successful exits remain pipeline successes."""
    entries = catalog_module.build_catalog()
    process = _FakeProcess(code=2, stdout=b'[{"verdict": "blocked"}]')
    monkeypatch.setattr(runner.asyncio, "create_subprocess_exec", AsyncMock(return_value=process))
    result = _run(runner.run_command("block status", {"targets": ["example.com"]}, entries=entries))
    assert result.ok is True
    assert result.exit_code == 2


def test_pipeline_store_and_validation(tmp_path):
    """Pipelines persist, update, delete and reject invalid payloads."""
    store = tmp_path / "pipelines.json"
    assert pipelines.pipelines_path(store) == store
    assert pipelines.load_pipelines(store) == []
    with pytest.raises(ValueError, match="name"):
        pipelines.create_pipeline({"name": "", "steps": []}, path=store)
    with pytest.raises(ValueError, match="exceeds"):
        pipelines.create_pipeline({"name": "x" * 200, "steps": []}, path=store)
    with pytest.raises(ValueError, match="non-empty"):
        pipelines.create_pipeline({"name": "x", "steps": []}, path=store)
    with pytest.raises(ValueError, match="unknown command"):
        pipelines.create_pipeline({"name": "x", "steps": [{"command": "nope"}]}, path=store)
    with pytest.raises(TypeError, match="Step 1"):
        pipelines.create_pipeline({"name": "x", "steps": ["bad"]}, path=store)
    with pytest.raises(TypeError, match="values"):
        pipelines.create_pipeline({"name": "x", "steps": [{"command": "dns idn", "values": "bad"}]}, path=store)
    with pytest.raises(TypeError, match="payload"):
        pipelines.create_pipeline([], path=store)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="description"):
        pipelines.create_pipeline({"name": "x", "description": "d" * 600, "steps": [{"command": "dns idn"}]}, path=store)
    with pytest.raises(TypeError, match="payload"):
        pipelines.update_pipeline("id", [], path=store)  # type: ignore[arg-type]

    created = pipelines.create_pipeline(
        {"name": "Chain", "description": "d", "steps": [{"command": "dns idn", "values": {"names": ["example.com"]}}]},
        path=store,
    )
    assert created["id"]
    assert len(pipelines.load_pipelines(store)) == 1
    assert pipelines.update_pipeline("missing", {"name": "x"}, path=store) is None
    updated = pipelines.update_pipeline(created["id"], {"name": "Renamed", "steps": [{"command": "dns idn"}]}, path=store)
    assert updated is not None and updated["name"] == "Renamed"
    assert pipelines.delete_pipeline("missing", path=store) is False
    assert pipelines.delete_pipeline(created["id"], path=store) is True
    assert pipelines.load_pipelines(store) == []


def test_pipeline_limits_and_corrupt_store(tmp_path, monkeypatch):
    """Store corruption and pipeline limits degrade or reject cleanly."""
    store = tmp_path / "pipelines.json"
    store.write_text("{not json", encoding="utf-8")
    assert pipelines.load_pipelines(store) == []
    store.write_text("{}", encoding="utf-8")
    assert pipelines.load_pipelines(store) == []
    store.write_text("[]", encoding="utf-8")
    monkeypatch.setattr(pipelines, "_MAX_PIPELINES", 1)
    pipelines.create_pipeline({"name": "one", "steps": [{"command": "dns idn"}]}, path=store)
    with pytest.raises(ValueError, match="limit"):
        pipelines.create_pipeline({"name": "two", "steps": [{"command": "dns idn"}]}, path=store)
    monkeypatch.setattr(pipelines, "_MAX_STEPS", 1)
    with pytest.raises(ValueError, match="at most"):
        pipelines.create_pipeline(
            {"name": "many", "steps": [{"command": "dns idn"}, {"command": "dns idn"}]},
            path=tmp_path / "many.json",
        )


def test_template_resolution():
    """Templates resolve dict/list paths and missing values."""
    context = {"steps": [{"data": [{"hostname": "example.com"}], "stdout": "x"}]}

    def rendered(value):
        """Render a template value."""
        return pipelines.resolve_templates(value, context)

    assert rendered("{{steps.0.data.0.hostname}}") == "example.com"
    assert rendered("{{ steps[0].stdout }}") == "x"
    assert rendered("{{steps.9.missing}}") == ""
    assert rendered("prefix-{{steps.0.data.0.hostname}}") == "prefix-example.com"
    assert rendered({"a": ["{{steps.0.stdout}}", 1]}) == {"a": ["x", 1]}
    assert rendered(5) == 5
    assert rendered(None) is None


def test_execute_pipeline_success_and_failure(tmp_path):
    """Pipelines execute sequentially, template values and stop on error."""
    pipeline = {
        "id": "p1",
        "name": "chain",
        "stop_on_error": True,
        "steps": [
            {"command": "dns idn", "values": {"names": ["example.com"]}, "label": "first"},
            {"command": "dns idn", "values": {"names": "{{steps.0.data.0.name}}"}},
        ],
    }
    calls = []

    async def fake_runner(command, values, **_kwargs):
        """Return a synthetic result and record resolved values."""
        calls.append((command, values))
        return CommandResult(command, True, 0, 1.0, data=[{"name": "next"}], values=values)

    result = _run(pipelines.execute_pipeline(pipeline, runner=fake_runner))
    assert result["ok"] is True
    assert len(result["steps"]) == 2
    assert calls[1][1]["names"] == "next"

    async def failed_runner(command, values, **_kwargs):
        """Return a failure result."""
        return CommandResult(command, False, 2, 1.0, error="boom")

    stopped = _run(pipelines.execute_pipeline(pipeline, runner=failed_runner))
    assert stopped["ok"] is False
    assert len(stopped["steps"]) == 1

    pipeline["stop_on_error"] = False
    continued = _run(pipelines.execute_pipeline(pipeline, runner=failed_runner))
    assert len(continued["steps"]) == 2


def _settings(tmp_path: Path) -> server.WebSettings:
    """Create temporary web settings with static assets and history."""
    static = tmp_path / "static"
    static.mkdir()
    (static / "index.html").write_text("<h1>dash</h1>", encoding="utf-8")
    (static / "styles.css").write_text("body{}", encoding="utf-8")
    history_file = tmp_path / "history.jsonl"
    append_observation(
        Observation(timestamp="2026-12-15T10:00:00+00:00", kind="http", target="a", status="ok", latency_ms=10.0),
        history_file,
    )
    append_observation(
        Observation(timestamp="2026-12-15T10:01:00+00:00", kind="tcp", target="b", status="down"),
        history_file,
    )
    return server.WebSettings(
        static_dir=static,
        pipelines_file=tmp_path / "pipelines.json",
        history_file=history_file,
        reports_dir=tmp_path / "reports",
        log_file=tmp_path / "events.jsonl",
        auth_file=tmp_path / "auth.json",
        run_timeout=5.0,
    )


async def _with_client(settings: server.WebSettings, scenario, app=None):
    """Run an async scenario with a live TestClient."""
    app = app or server.create_app(settings)
    client = TestClient(TestServer(app))
    await client.start_server()
    try:
        return await scenario(app, client)
    finally:
        await client.close()


def test_server_views(monkeypatch, tmp_path):
    """Static, health, catalog, overview and history endpoints respond."""
    settings = _settings(tmp_path)

    async def scenario(app, client):
        """Exercise read-only endpoints."""
        index = await client.get("/")
        assert index.status == 200
        assert "dash" in await index.text()
        css = await client.get("/static/styles.css")
        assert css.status == 200
        assert (await client.get("/static/missing.css")).status == 404
        health = await client.get("/api/health")
        assert (await health.json())["version"] == __version__
        commands = await client.get("/api/commands")
        assert "dns resolve" in {entry["id"] for entry in (await commands.json())["commands"]}
        overview = await client.get("/api/overview")
        payload = await overview.json()
        assert payload["commands"] > 0
        assert payload["history"]["records"] == 2
        assert payload["runs"]["success_pct"] == 0.0
        history = await client.get("/api/history?hours=all&kind=http")
        body = await history.json()
        assert body["total"] == 1
        assert body["summary"][0]["kind"] == "http"
        filtered = await client.get("/api/history?hours=all&target=a")
        assert (await filtered.json())["total"] == 1
        assert (await client.get("/api/history?hours=bad")).status == 400
        assert (await client.get("/api/history?hours=-1")).status == 400

    _run(_with_client(settings, scenario))


def test_server_run_and_overview(monkeypatch, tmp_path):
    """Run endpoint validates payloads, executes and updates counters."""
    settings = _settings(tmp_path)
    calls = []

    async def fake_run(command, values, **kwargs):
        """Return a synthetic command result."""
        calls.append((command, values, kwargs.get("timeout")))
        return CommandResult(command, True, 0, 2.0, data={"ok": True}, values=values)

    monkeypatch.setattr(server, "run_command", fake_run)

    async def scenario(app, client):
        """Exercise run endpoint branches."""
        assert (await client.post("/api/run", data="{", headers={"Content-Type": "application/json"})).status == 400
        assert (await client.post("/api/run", json=[])).status == 400
        assert (await client.post("/api/run", json={})).status == 400
        assert (await client.post("/api/run", json={"command": "unknown"})).status == 404
        assert (await client.post("/api/run", json={"command": "dns idn", "values": []})).status == 400
        response = await client.post("/api/run", json={"command": "dns idn", "values": {"names": ["x"]}, "timeout": 3})
        assert response.status == 200
        assert (await response.json())["data"] == {"ok": True}
        assert calls[-1][2] == 3
        overview = await (await client.get("/api/overview")).json()
        assert overview["runs"]["total"] == 1
        assert overview["runs"]["success_pct"] == 100.0

    _run(_with_client(settings, scenario))


def test_server_pipelines(monkeypatch, tmp_path):
    """Pipeline CRUD and run endpoints work and report missing ids."""
    settings = _settings(tmp_path)

    async def fake_execute(pipeline, **kwargs):
        """Return a synthetic pipeline result."""
        return {"pipeline": {"id": pipeline["id"], "name": pipeline["name"]}, "ok": True, "steps": [], "duration_ms": 1.0}

    monkeypatch.setattr(server, "execute_pipeline", fake_execute)

    async def scenario(app, client):
        """Exercise pipeline endpoints."""
        assert (await (await client.get("/api/pipelines")).json())["pipelines"] == []
        invalid = await client.post("/api/pipelines", json={"name": "", "steps": []})
        assert invalid.status == 400
        created_response = await client.post(
            "/api/pipelines",
            json={"name": "chain", "steps": [{"command": "dns idn", "values": {"names": ["x"]}}]},
        )
        assert created_response.status == 201
        created = await created_response.json()
        assert (await client.put(f"/api/pipelines/{created['id']}", json={"name": "renamed", "steps": [{"command": "dns idn"}]})).status == 200
        assert (await client.put("/api/pipelines/missing", json={"name": "x", "steps": [{"command": "dns idn"}]})).status == 404
        run = await client.post(f"/api/pipelines/{created['id']}/run")
        assert (await run.json())["ok"] is True
        run_with_body = await client.post(f"/api/pipelines/{created['id']}/run", json={"timeout": 2})
        assert run_with_body.status == 200
        assert (await client.post("/api/pipelines/missing/run")).status == 404
        assert (await client.delete(f"/api/pipelines/{created['id']}")).status == 200
        assert (await client.delete(f"/api/pipelines/{created['id']}")).status == 404

    _run(_with_client(settings, scenario))


def test_server_error_middleware(tmp_path):
    """Unexpected and validation exceptions become JSON errors."""
    settings = _settings(tmp_path)
    app = server.create_app(settings)

    async def boom(_request):
        """Raise an unexpected exception."""
        raise RuntimeError("boom")

    async def invalid(_request):
        """Raise a validation error."""
        raise ValueError("bad input")

    async def forbidden(_request):
        """Raise an HTTP exception."""
        raise server.web.HTTPForbidden()

    app.router.add_get("/api/boom", boom)
    app.router.add_get("/api/invalid", invalid)
    app.router.add_get("/api/forbidden", forbidden)

    async def scenario(_app, client):
        """Exercise middleware branches."""
        boom_response = await client.get("/api/boom")
        assert boom_response.status == 500
        assert (await boom_response.json())["error"] == "Internal server error"
        invalid_response = await client.get("/api/invalid")
        assert invalid_response.status == 400
        assert (await invalid_response.json())["error"] == "bad input"
        assert (await client.get("/api/forbidden")).status == 403

    _run(_with_client(settings, scenario, app=app))


def test_settings_and_server_start(monkeypatch, tmp_path):
    """Default settings and server start options are wired."""
    assert server.default_settings().static_dir.name == "static"
    custom = server.WebSettings(
        tmp_path,
        tmp_path / "p.json",
        tmp_path / "h.jsonl",
        tmp_path / "r",
        tmp_path / "e.jsonl",
        tmp_path / "a.json",
        run_timeout=3.0,
    )
    assert custom.run_timeout == 3.0
    captured = {}

    def fake_run_app(app, **kwargs):
        """Capture run_app arguments."""
        captured["app"] = app
        captured.update(kwargs)

    class FakeTimer:
        def __init__(self, delay, function, args=()):
            captured["timer"] = (delay, function, args)

        def start(self):
            """Mark the timer as started."""
            captured["timer_started"] = True

    monkeypatch.setattr(server, "create_app", lambda settings=None: object())
    monkeypatch.setattr(server.web, "run_app", fake_run_app)
    monkeypatch.setattr(server.threading, "Timer", FakeTimer)
    monkeypatch.setattr(server.webbrowser, "open", lambda url: captured.setdefault("opened", url))
    server.run_server("127.0.0.1", 9000, open_browser=True)
    assert captured["timer_started"] is True
    assert captured["host"] == "127.0.0.1"
    assert captured["port"] == 9000
    server.run_server(open_browser=False)
    assert captured["port"] == 8765


def test_web_command(monkeypatch, tmp_path, capsys):
    """The web serve command enforces loopback and remote authentication safety."""
    assert web_commands._is_loopback("localhost") is True
    assert web_commands._is_loopback("127.0.0.1") is True
    assert web_commands._is_loopback("::1") is True
    assert web_commands._is_loopback("0.0.0.0") is False
    assert web_commands._is_loopback("not-a-host") is False

    from nadzoring import config as config_module

    monkeypatch.setattr(web_commands, "active_config", lambda: config_module.NadzoringConfig())
    calls = []
    monkeypatch.setattr("nadzoring.web.server.run_server", lambda *args, **kwargs: calls.append((args, kwargs)))
    result = web_commands.serve_command.callback.__wrapped__(
        "127.0.0.1",
        8765,
        open_browser=False,
        allow_remote=False,
        insecure_remote=False,
        auth_file=str(tmp_path / "auth.json"),
        reports_dir=str(tmp_path / "reports"),
        log_file=str(tmp_path / "events.jsonl"),
        session_hours=None,
        cookie_secure=None,
        quiet=True,
    )
    assert result == []
    assert calls[0][0] == ("127.0.0.1", 8765)
    assert calls[0][1]["settings"].reports_dir == tmp_path / "reports"
    with pytest.raises(click.ClickException, match="loopback"):
        web_commands.serve_command.callback.__wrapped__(
            "0.0.0.0",
            8765,
            open_browser=False,
            allow_remote=False,
            insecure_remote=False,
            auth_file=str(tmp_path / "auth.json"),
            reports_dir=None,
            log_file=None,
            session_hours=None,
            cookie_secure=None,
            quiet=True,
        )
    with pytest.raises(click.ClickException, match="authentication"):
        web_commands.serve_command.callback.__wrapped__(
            "0.0.0.0",
            8765,
            open_browser=False,
            allow_remote=True,
            insecure_remote=False,
            auth_file=str(tmp_path / "missing-auth.json"),
            reports_dir=None,
            log_file=None,
            session_hours=None,
            cookie_secure=None,
            quiet=True,
        )
    web_commands.serve_command.callback.__wrapped__(
        "0.0.0.0",
        8765,
        open_browser=False,
        allow_remote=False,
        insecure_remote=True,
        auth_file=str(tmp_path / "missing-auth.json"),
        reports_dir=None,
        log_file=None,
        session_hours=None,
        cookie_secure=None,
        quiet=False,
    )
    assert calls[-1][1]["settings"].auth_file == tmp_path / "missing-auth.json"
    assert calls[-1][1]["settings"].disable_auth is False

    existing_auth = tmp_path / "existing-auth.json"
    existing_auth.write_text("{}", encoding="utf-8")
    capsys.readouterr()
    web_commands.serve_command.callback.__wrapped__(
        "127.0.0.1",
        8765,
        open_browser=False,
        allow_remote=False,
        insecure_remote=False,
        auth_file=str(existing_auth),
        reports_dir=None,
        log_file=None,
        session_hours=None,
        cookie_secure=None,
        quiet=False,
        debug=True,
    )
    assert "debug mode, authentication disabled" in capsys.readouterr().out
    assert calls[-1][1]["settings"].disable_auth is True
    with pytest.raises(click.ClickException, match="debug"):
        web_commands.serve_command.callback.__wrapped__(
            "0.0.0.0",
            8765,
            open_browser=False,
            allow_remote=True,
            insecure_remote=False,
            auth_file=str(existing_auth),
            reports_dir=None,
            log_file=None,
            session_hours=None,
            cookie_secure=None,
            quiet=True,
            debug=True,
        )
    web_commands.serve_command.callback.__wrapped__(
        "0.0.0.0",
        8765,
        open_browser=False,
        allow_remote=True,
        insecure_remote=True,
        auth_file=str(existing_auth),
        reports_dir=None,
        log_file=None,
        session_hours=None,
        cookie_secure=None,
        quiet=True,
        debug=True,
    )
    assert calls[-1][1]["settings"].disable_auth is True


def test_web_static_asset_bundle():
    """The packaged SPA bundle includes modular scripts, auth UI and neutral theme."""
    static = Path(server.__file__).parent / "static"
    expected = {
        "index.html",
        "styles.css",
        "core.js",
        "charts.js",
        "forms.js",
        "views.js",
        "workspace.js",
        "app.js",
    }
    assert {item.name for item in static.iterdir()} >= expected
    html = (static / "index.html").read_text(encoding="utf-8")
    for script in ("core.js", "charts.js", "forms.js", "views.js", "workspace.js", "app.js"):
        assert f"/static/{script}" in html
    assert "auth-screen" in html
    assert "search-trigger" in html
    css = (static / "styles.css").read_text(encoding="utf-8")
    assert "--bg: #141414" in css
    assert "--accent: #e5e5e5" in css
    assert 'html[data-theme="dark"][data-accent="blue"]' in css
    assert "accent-picker" in css
    assert "prefers-reduced-motion" in css
    core_js = (static / "core.js").read_text(encoding="utf-8")
    views_js = (static / "views.js").read_text(encoding="utf-8")
    assert "ACCENT_CHOICES" in core_js
    assert "applyAccent" in core_js
    assert "setting-accent" in views_js
    assert "consoleMainHtml" in views_js
    assert "updateConsoleSelection" in views_js
    assert 'applyTheme(stored || "dark", false)' in core_js
    assert "applyPreferences" in core_js
    assert "enhanceResizableTables" in core_js
    assert "col-resize" in css and "result-column-select" in css
    assert "result-column-select" in (static / "forms.js").read_text(encoding="utf-8")
    assert "data-copy-cli-result" in (static / "forms.js").read_text(encoding="utf-8")
    assert "clear-console-history" in views_js
    assert "matrixRowHtml" in (static / "pipelines.js").read_text(encoding="utf-8")
    assert "conditionOperandOptions" in (static / "pipelines.js").read_text(encoding="utf-8")
    i18n_js = (static / "i18n.js").read_text(encoding="utf-8")
    assert "RU_PHRASES" in i18n_js and "localizeDocumentText" in i18n_js
    assert "renderSettings" in (static / "views.js").read_text(encoding="utf-8")
    assert "exportResult" in (static / "forms.js").read_text(encoding="utf-8")
    assert "Network monitoring" in (static / "index.html").read_text(encoding="utf-8")
    assert "sidebar-close" in (static / "index.html").read_text(encoding="utf-8")
    assert "lineChart" in (static / "charts.js").read_text(encoding="utf-8")
    assert "validateScalar" in (static / "forms.js").read_text(encoding="utf-8")
    assert "result-actions" in (static / "forms.js").read_text(encoding="utf-8")
    assert "widget-library" in css
    assert "openMonitoringWidgetModal" in (static / "views.js").read_text(encoding="utf-8")
    assert "monitoring_refresh_seconds" in (static / "views.js").read_text(encoding="utf-8")
    assert "copy-metrics-url" in (static / "views.js").read_text(encoding="utf-8")
    assert "confirmDestructive" in (static / "core.js").read_text(encoding="utf-8")
    assert "reduce-motion" in css
