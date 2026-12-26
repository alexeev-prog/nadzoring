"""Tests for Rust/Python runtime selection and extended native helpers."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer
from click.testing import CliRunner

from nadzoring import _native
from nadzoring import cli as cli_module
from nadzoring.network_base import address_tools
from nadzoring.pipeline import converters, engine, schema
from nadzoring.web import catalog as catalog_module
from nadzoring.web import runner, server
from nadzoring.web.runner import CommandResult


class _FakeProcess:
    """Minimal subprocess stub for runner tests."""

    def __init__(self, *, code: int | None = 0, stdout: bytes = b"{}", stderr: bytes = b"") -> None:
        self.returncode = code
        self.stdout = stdout
        self.stderr = stderr
        self.killed = False

    async def communicate(self) -> tuple[bytes, bytes]:
        """Return configured output."""
        return self.stdout, self.stderr

    def kill(self) -> None:
        """Mark the process as killed."""
        self.killed = True


def _run(coro: Any) -> Any:
    """Run one coroutine in a fresh event loop."""
    return asyncio.run(coro)


def test_native_runtime_selection_modes() -> None:
    """Runtime modes switch between Rust, Python and strict native dispatch."""
    previous_module = _native.native_module()
    previous_runtime = _native.get_runtime()
    stub = SimpleNamespace(identify_hash=lambda value: f"native:{value}")
    try:
        _native._set_native_module(stub)
        _native.set_runtime(None)
        assert _native.get_runtime() == "auto"
        assert _native.dispatch("identify_hash", lambda value: f"py:{value}", "x") == "native:x"

        _native.set_runtime("python")
        assert _native.get_runtime() == "python"
        assert _native.dispatch("identify_hash", lambda value: f"py:{value}", "x") == "py:x"

        _native.set_runtime("native")
        assert _native.get_runtime() == "native"
        assert _native.dispatch("identify_hash", lambda value: f"py:{value}", "x") == "native:x"
        with pytest.raises(_native.NativeRuntimeError, match="unavailable"):
            _native.dispatch("missing", lambda: "py")

        with _native.runtime_context("python"):
            assert _native.get_runtime() == "python"
            assert _native.dispatch("identify_hash", lambda value: f"py:{value}", "x") == "py:x"
        assert _native.get_runtime() == "native"

        _native.set_runtime("auto")
        with pytest.raises(ValueError, match="runtime must be one of"):
            _native.set_runtime("bogus")
        with pytest.raises(ValueError, match="runtime must be one of"):
            with _native.runtime_context("bogus"):
                pass

        _native._set_native_module(None)
        _native.set_runtime("python")
        assert _native.dispatch("identify_hash", lambda value: f"py:{value}", "x") == "py:x"
        _native.set_runtime("native")
        with pytest.raises(_native.NativeRuntimeError, match="not installed"):
            _native.dispatch("identify_hash", lambda value: f"py:{value}", "x")
    finally:
        _native._set_native_module(previous_module)
        _native.set_runtime(previous_runtime)


def test_env_runtime_normalisation(monkeypatch: pytest.MonkeyPatch) -> None:
    """Environment runtime values are validated case-insensitively."""
    monkeypatch.setenv("NADZORING_RUNTIME", " PYTHON ")
    assert _native._env_runtime() == "python"
    monkeypatch.setenv("NADZORING_RUNTIME", "bogus")
    assert _native._env_runtime() == "auto"
    monkeypatch.delenv("NADZORING_RUNTIME", raising=False)
    assert _native._env_runtime() == "auto"


def test_native_functions_listing() -> None:
    """Available native functions are reported from the active module."""
    previous = _native.native_module()
    try:
        _native._set_native_module(None)
        assert _native.native_functions() == []
        full = SimpleNamespace(
            **{name: (lambda *_args, **_kwargs: None) for name in _native.NATIVE_FUNCTIONS},
        )
        _native._set_native_module(full)
        assert _native.native_functions() == list(_native.NATIVE_FUNCTIONS)
        partial = SimpleNamespace(identify_hash=lambda _value: None, escape_label=42)
        _native._set_native_module(partial)
        assert _native.native_functions() == ["identify_hash"]
    finally:
        _native._set_native_module(previous)


def test_extended_native_helpers_parity() -> None:
    """New Rust helpers match the pure-Python fallbacks and reject bad MACs."""
    previous = _native.native_module()
    slugs = [
        ("Stage One", "pipeline"),
        ("!!!", "fallback"),
        ("123 go", "stage"),
        ("A" * 80, "x"),
        ("__keep_--me__", "stage"),
    ]
    keys = [
        ("NADZORING_INPUT", " my key! "),
        ("NADZORING_VAR", "!!!"),
        ("PREFIX", "a.b-c"),
    ]
    shell_values = ["", "plain-text_1.2/3", "a b", "it's", 'x"y']
    ansi_values = [
        "\x1b[31mred\x1b[0m",
        "\x1b[1;32mok\x1b[0m plain",
        "no codes",
        "\x1b[31",
        "\x1b",
        "привет \x1b[1mмир",
    ]
    macs = ["A4-BB-CC-DD-EE-FF", "01:00:5e:00:00:01", "02:00:00:00:00:01", "a4bb.ccdd.eeff"]
    try:
        native = (
            [converters._slug(value, fallback) for value, fallback in slugs],
            [converters._env_key(prefix, key) for prefix, key in keys],
            [converters._quote(value) for value in shell_values],
            [runner._strip_ansi(value) for value in ansi_values],
            [address_tools.analyse_mac(value) for value in macs],
        )
        _native._set_native_module(None)
        fallback = (
            [converters._slug(value, fallback) for value, fallback in slugs],
            [converters._env_key(prefix, key) for prefix, key in keys],
            [converters._quote(value) for value in shell_values],
            [runner._strip_ansi(value) for value in ansi_values],
            [address_tools.analyse_mac(value) for value in macs],
        )
        with pytest.raises(ValueError, match="Invalid MAC"):
            address_tools.analyse_mac("nope")
        assert address_tools._parse_mac_python("") is None
        assert address_tools._parse_mac_python("not") is None
    finally:
        _native._set_native_module(previous)
    assert native == fallback
    assert native[0][:4] == ["stage-one", "fallback", "stage-123-go", "a" * 48]
    assert native[1] == ["NADZORING_INPUT_MY_KEY", "NADZORING_VAR_VALUE", "PREFIX_A_B_C"]
    assert native[2] == ["''", "plain-text_1.2/3", "'a b'", "'it'\"'\"'s'", '\'x"y\'']
    assert native[3] == ["red", "ok plain", "no codes", "\x1b[31", "\x1b", "привет мир"]
    assert native[4][0]["address"] == "a4:bb:cc:dd:ee:ff"
    assert native[4][1]["is_multicast"] is True
    assert native[4][2]["is_locally_administered"] is True


def test_schema_runtime_validation_and_export() -> None:
    """Pipeline and step runtime fields validate and round-trip through exports."""
    index = catalog_module.catalog_index()
    payload = {
        "name": "runtime",
        "runtime": " Native ",
        "steps": [
            {"command": "dns idn", "runtime": "python"},
            {"command": "dns idn", "runtime": "AUTO"},
            {"command": "dns idn", "runtime": "   "},
        ],
    }
    normalised = schema.normalise_pipeline(payload, index)
    assert normalised["runtime"] == "native"
    assert normalised["steps"][0]["runtime"] == "python"
    assert normalised["steps"][1]["runtime"] == "auto"
    assert "runtime" not in normalised["steps"][2]
    document = schema.export_pipeline_document(normalised)
    assert document["runtime"] == "native"
    assert document["stages"][0]["steps"][0]["runtime"] == "python"
    assert document["stages"][0]["steps"][1]["runtime"] == "auto"
    assert "runtime" not in document["stages"][0]["steps"][2]

    auto_doc = schema.export_pipeline_document({
        "name": "legacy",
        "runtime": "auto",
        "steps": [{"command": "dns idn", "runtime": "bogus"}],
    })
    assert "runtime" not in auto_doc
    assert "runtime" not in auto_doc["stages"][0]["steps"][0]

    blank = schema.normalise_pipeline(
        {"name": "blank", "runtime": "  ", "steps": [{"command": "dns idn"}]},
        index,
    )
    assert "runtime" not in blank

    with pytest.raises(TypeError, match="'runtime' must be a string"):
        schema.normalise_pipeline({"name": "x", "runtime": 5, "steps": [{"command": "dns idn"}]}, index)
    with pytest.raises(ValueError, match="'runtime' must be one of"):
        schema.normalise_pipeline({"name": "x", "runtime": "rust", "steps": [{"command": "dns idn"}]}, index)
    with pytest.raises(TypeError, match="Step 1 runtime must be a string"):
        schema.normalise_pipeline({"name": "x", "steps": [{"command": "dns idn", "runtime": 5}]}, index)
    with pytest.raises(ValueError, match="Step 1 runtime must be one of"):
        schema.normalise_pipeline(
            {"name": "x", "steps": [{"command": "dns idn", "runtime": "bogus"}]},
            index,
        )


def test_engine_runtime_resolution_and_forwarding(monkeypatch: pytest.MonkeyPatch) -> None:
    """Engine resolves pipeline/step/run runtime and forwards it to the runner."""
    calls: list[tuple[str, dict[str, Any]]] = []

    async def fake_runner(command: str, values: dict[str, Any], **kwargs: Any) -> CommandResult:
        calls.append((command, kwargs))
        return CommandResult(command, True, 0, 1.0, values=values)

    monkeypatch.setattr(engine, "native_available", lambda: True)
    pipeline = {
        "name": "runtime",
        "runtime": "native",
        "steps": [
            {"id": "inherit", "command": "inherit", "condition": "true"},
            {"id": "py", "command": "py", "runtime": "python"},
            {"id": "skip", "command": "skip", "runtime": "python", "condition": "false"},
            {"id": "auto", "command": "auto", "runtime": "auto"},
        ],
    }
    result = _run(engine.execute_pipeline(pipeline, runner=fake_runner))
    assert result["ok"] is True
    assert calls[0][1]["runtime"] == "native"
    assert calls[1][1]["runtime"] == "python"
    assert "runtime" not in calls[2][1]
    assert result["steps"][0]["runtime"] == "native"
    assert result["steps"][1]["runtime"] == "python"
    assert result["steps"][2]["runtime"] == "python"
    assert "runtime" not in result["steps"][3]

    assert engine._step_runtime({"runtime": "native"}, {"runtime": "python"}, None) == "python"
    assert engine._step_runtime({"runtime": "native"}, {}, "python") == "python"
    assert engine._step_runtime({"runtime": 5}, {}, None) == "auto"
    assert engine._step_runtime({"runtime": "bogus"}, {}, None) == "auto"
    assert engine._step_runtime({}, {}, None) == "auto"

    calls.clear()
    override = _run(
        engine.execute_pipeline(
            {"name": "override", "steps": [{"command": "cmd", "runtime": "python"}]},
            runner=fake_runner,
            runtime="native",
        ),
    )
    assert calls[0][1]["runtime"] == "native"
    assert override["steps"][0]["runtime"] == "native"
    with pytest.raises(ValueError, match="runtime must be one of"):
        _run(engine.execute_pipeline({"name": "x"}, runner=fake_runner, runtime="bogus"))


def test_engine_native_unavailable_fails_step(monkeypatch: pytest.MonkeyPatch) -> None:
    """A native step fails clearly when Rust is unavailable, honoring stop/continue."""
    called: list[str] = []

    async def fake_runner(command: str, values: dict[str, Any], **kwargs: Any) -> CommandResult:
        called.append(command)
        return CommandResult(command, True, 0, 1.0, values=values)

    monkeypatch.setattr(engine, "native_available", lambda: False)
    stopped = _run(engine.execute_pipeline({
        "name": "native-missing",
        "runtime": "native",
        "steps": [
            {"id": "first", "command": "first"},
            {"id": "second", "command": "second"},
        ],
    }, runner=fake_runner))
    assert stopped["ok"] is False
    assert stopped["stopped_early"] is True
    assert called == []
    step = stopped["steps"][0]
    assert step["status"] == "failed"
    assert step["runtime"] == "native"
    assert "Rust native acceleration is not installed" in step["result"]["error"]

    continued = _run(engine.execute_pipeline({
        "name": "native-continue",
        "steps": [
            {
                "id": "native",
                "command": "native",
                "runtime": "native",
                "continue_on_error": True,
                "matrix": {"os": ["linux"]},
            },
            {"id": "py", "command": "py", "runtime": "python"},
        ],
    }, runner=fake_runner))
    assert continued["ok"] is False
    assert [item["id"] for item in continued["steps"]] == ["native[os=linux]", "py"]
    assert continued["steps"][0]["matrix"] == {"os": "linux"}
    assert called == ["py"]


def test_converter_runtime_env_prefix() -> None:
    """CI conversion adds an explicit runtime environment prefix per step."""
    index = catalog_module.catalog_index()
    pipeline = {
        "name": "Runtime CI",
        "runtime": "python",
        "stages": [
            {
                "name": "Run",
                "steps": [
                    {"id": "inherit", "command": "dns idn", "values": {"names": ["example.com"]}},
                    {
                        "id": "native",
                        "command": "dns idn",
                        "values": {"names": ["example.com"]},
                        "runtime": "native",
                    },
                    {"id": "auto", "command": "dns idn", "values": {"names": ["example.com"]}, "runtime": "auto"},
                ],
            },
        ],
    }
    github = converters.convert_pipeline(pipeline, "github", index=index)
    assert "env NADZORING_RUNTIME=python python -m nadzoring dns idn" in github["content"]
    assert "env NADZORING_RUNTIME=native python -m nadzoring dns idn" in github["content"]
    assert github["content"].count("NADZORING_RUNTIME=python") == 1
    assert github["content"].count("NADZORING_RUNTIME=native") == 1
    assert "NADZORING_RUNTIME=auto" not in github["content"]
    gitlab = converters.convert_pipeline(pipeline, "gitlab", index=index)
    assert "env NADZORING_RUNTIME=python" in gitlab["content"]
    assert "env NADZORING_RUNTIME=native" in gitlab["content"]
    assert converters._pipeline_runtime({"runtime": " NATIVE "}) == "native"
    assert converters._pipeline_runtime({"runtime": 5}) == "auto"
    assert converters._pipeline_runtime({"runtime": "bogus"}) == "auto"
    assert converters._step_runtime({"runtime": 5}, "python") == "python"
    assert converters._step_runtime({"runtime": "bogus"}, "python") == "auto"
    assert converters._step_runtime({}, "auto") == "auto"


def test_runner_runtime_env_and_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    """Runner sets subprocess runtime env vars and rejects unavailable Rust."""
    entries = catalog_module.build_catalog()
    captured: dict[str, Any] = {}
    spawns = 0

    async def fake_exec(*argv: Any, **kwargs: Any) -> _FakeProcess:
        nonlocal spawns
        spawns += 1
        captured["argv"] = argv
        captured["env"] = kwargs.get("env", {})
        return _FakeProcess()

    monkeypatch.setattr(runner.asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(runner, "native_available", lambda: True)
    monkeypatch.setenv("NADZORING_DISABLE_NATIVE", "1")
    monkeypatch.delenv("NADZORING_RUNTIME", raising=False)
    native = _run(
        runner.run_command(
            "dns idn",
            {"names": ["example.com"]},
            entries=entries,
            runtime="native",
        ),
    )
    assert captured["env"]["NADZORING_RUNTIME"] == "native"
    assert "NADZORING_DISABLE_NATIVE" not in captured["env"]
    assert native.runtime == "native"
    assert native.as_dict()["runtime"] == "native"

    python = _run(
        runner.run_command(
            "dns idn",
            {"names": ["example.com"]},
            entries=entries,
            runtime="python",
        ),
    )
    assert captured["env"]["NADZORING_RUNTIME"] == "python"
    assert captured["env"]["NADZORING_DISABLE_NATIVE"] == "1"
    assert python.as_dict()["runtime"] == "python"

    monkeypatch.delenv("NADZORING_DISABLE_NATIVE")
    auto = _run(runner.run_command("dns idn", {"names": ["example.com"]}, entries=entries))
    assert "NADZORING_RUNTIME" not in captured["env"]
    assert "runtime" not in auto.as_dict()

    with pytest.raises(ValueError, match="runtime must be one of"):
        _run(runner.run_command("dns idn", {}, entries=entries, runtime="bogus"))

    spawns_before = spawns
    monkeypatch.setattr(runner, "native_available", lambda: False)
    unavailable = _run(
        runner.run_command(
            "dns idn",
            {"names": ["example.com"]},
            entries=entries,
            runtime="native",
        ),
    )
    assert spawns == spawns_before
    assert unavailable.ok is False
    assert unavailable.runtime == "native"
    assert "Rust native acceleration is not installed" in unavailable.error

    unknown = _run(runner.run_command("unknown command", {}, entries=entries, runtime="python"))
    assert unknown.runtime == "python"


def test_server_runtime_metadata_and_forwarding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Server exposes runtime metadata and forwards runtime choices to runs."""
    static = tmp_path / "static"
    static.mkdir()
    (static / "index.html").write_text("ok", encoding="utf-8")
    settings = server.WebSettings(
        static_dir=static,
        pipelines_file=tmp_path / "pipelines.json",
        history_file=tmp_path / "history.jsonl",
        reports_dir=tmp_path / "reports",
        log_file=tmp_path / "events.jsonl",
        auth_file=tmp_path / "auth.json",
        disable_auth=True,
    )
    captured: dict[str, Any] = {}

    async def fake_run(command: str, values: dict[str, Any], **kwargs: Any) -> CommandResult:
        captured["runtime"] = kwargs.get("runtime")
        return CommandResult(command, True, 0, 1.0, values=values)

    async def fake_execute(pipeline: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        captured["pipeline_runtime"] = kwargs.get("runtime")
        name = pipeline.get("name") or ""
        return {
            "run_id": "run123456789",
            "pipeline": {"id": pipeline.get("id"), "name": name},
            "ok": True,
            "status": "passed",
            "steps": [],
            "stages": [],
            "logs": [],
            "artifacts": [],
            "duration_ms": 1.0,
            "started_at": "2026-01-01T00:00:00+00:00",
            "finished_at": "2026-01-01T00:00:01+00:00",
        }

    monkeypatch.setattr(server, "run_command", fake_run)
    monkeypatch.setattr(server, "execute_pipeline", fake_execute)

    async def scenario() -> None:
        app = server.create_app(settings)
        client = TestClient(TestServer(app))
        await client.start_server()
        try:
            catalog = await (await client.get("/api/commands")).json()
            assert catalog["runtimes"] == ["auto", "native", "python"]
            assert "available" in catalog["native"]
            assert catalog["native"]["functions"]

            bad = await client.post(
                "/api/run",
                json={"command": "dns idn", "values": {"names": ["example.com"]}, "runtime": "bogus"},
            )
            assert bad.status == 400
            ok = await client.post(
                "/api/run",
                json={"command": "dns idn", "values": {"names": ["example.com"]}, "runtime": "python"},
            )
            assert ok.status == 200
            assert captured["runtime"] == "python"

            created = await client.post(
                "/api/pipelines",
                json={
                    "name": "rt",
                    "runtime": "native",
                    "steps": [{"command": "dns idn", "values": {"names": ["example.com"]}}],
                },
            )
            pipeline_id = (await created.json())["id"]
            ran = await client.post(f"/api/pipelines/{pipeline_id}/run", json={"runtime": "python"})
            assert ran.status == 200
            assert captured["pipeline_runtime"] == "python"
            default_run = await client.post(f"/api/pipelines/{pipeline_id}/run", json={})
            assert default_run.status == 200
            assert captured["pipeline_runtime"] is None
        finally:
            await client.close()

    asyncio.run(scenario())
    assert server._payload_runtime({}) is None
    assert server._payload_runtime({"runtime": None}) is None
    assert server._payload_runtime({"runtime": "native"}) == "native"
    with pytest.raises(ValueError, match="'runtime' must be one of"):
        server._payload_runtime({"runtime": "bogus"})


def test_cli_runtime_option(monkeypatch: pytest.MonkeyPatch) -> None:
    """The CLI root option sets and restores the runtime, failing strict native."""
    calls: list[str] = []
    monkeypatch.setattr(cli_module, "get_runtime", lambda: "auto")
    monkeypatch.setattr(cli_module, "set_runtime", lambda mode: calls.append(mode))
    runner_cli = CliRunner()

    result = runner_cli.invoke(cli_module.cli, ["--runtime", "python", "core", "version"])
    assert result.exit_code == 0
    assert calls == ["python", "auto"]

    calls.clear()
    monkeypatch.setattr(cli_module, "native_available", lambda: False)
    failed = runner_cli.invoke(cli_module.cli, ["--runtime", "native", "core", "version"])
    assert failed.exit_code != 0
    assert "not installed" in failed.output
    assert calls == []

    monkeypatch.setattr(cli_module, "native_available", lambda: True)
    native_ok = runner_cli.invoke(cli_module.cli, ["--runtime", "native", "core", "version"])
    assert native_ok.exit_code == 0
    assert calls == ["native", "auto"]

    plain = runner_cli.invoke(cli_module.cli, ["core", "version"])
    assert plain.exit_code == 0
    assert calls == ["native", "auto"]


def test_cli_runtime_option_restores_real_runtime_state() -> None:
    """A real CLI invocation restores the process runtime after the command."""
    previous = _native.get_runtime()
    _native.set_runtime("auto")
    try:
        result = CliRunner().invoke(cli_module.cli, ["--runtime", "python", "core", "version"])
        assert result.exit_code == 0
        assert _native.get_runtime() == "auto"
    finally:
        _native.set_runtime(previous)
