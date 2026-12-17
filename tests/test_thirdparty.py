"""Tests for thirdparty configuration, execution policy and CLI commands."""

from __future__ import annotations

import subprocess
import sys
from unittest.mock import Mock

import click
import pytest
from click.testing import CliRunner

from nadzoring import config as config_module
from nadzoring.commands import thirdparty_commands
from nadzoring.thirdparty import (
    DEFAULT_TOOL_DEFINITIONS,
    ToolDefinition,
    build_command,
    core,
    executable_path,
    find_tool,
    models,
    parse_tool_definitions,
    run_tool,
    tool_status,
    validate_arguments,
)


def _tool(**overrides) -> ToolDefinition:
    """Build a test tool definition with sensible defaults."""
    values = {
        "name": "demo",
        "binary": "demo-bin",
        "description": "demo tool",
    }
    values.update(overrides)
    return ToolDefinition(**values)


def test_default_tools_and_config_parsing(tmp_path):
    """Built-in tools parse, override, disable and add custom definitions."""
    defaults = parse_tool_definitions({})
    assert defaults == DEFAULT_TOOL_DEFINITIONS
    names = [tool.name for tool in defaults]
    for expected in ("nmap", "ssh", "curl", "wget", "ping", "ifconfig", "ip", "dig", "traceroute"):
        assert expected in names
    assert [name for name, _ in find_tool(defaults, "ip").presets] == ["addr", "route", "link"]

    section = {
        "disabled": ["traceroute", "custom-off", 42],
        "tools": {
            "nmap": {
                "binary": " /opt/bin/nmap ",
                "description": " custom description ",
                "enabled": False,
                "args": ["-Pn", "-T4"],
                "allowed_args": ["-sV", "-p"],
                "blocked_args": ["--script"],
                "timeout": 120,
                "presets": {"quick": ["-F"], "bad name": ["-x"], "broken": "nope"},
            },
            "curl": {
                "args": "broken",
                "allowed_args": 5,
                "blocked_args": None,
                "presets": ["not", "a", "mapping"],
                "timeout": 0,
                "enabled": "yes",
                "description": 123,
                "binary": "",
            },
            "bad name": {"binary": "x"},
            "UPPER": {"binary": "x"},
            "not-table": "x",
            "missing-binary": {"description": "no binary"},
            "custom-off": {"binary": "/usr/bin/false"},
            "custom": {
                "binary": "/usr/local/bin/custom",
                "description": "custom tool",
                "args": ["--quiet"],
                "allowed_args": ["--format"],
                "blocked_args": ["--exec"],
                "timeout": 7.5,
                "presets": {"json": ["--format", "json"]},
            },
        },
    }
    parsed = parse_tool_definitions(section)
    assert len([tool.name for tool in parsed]) == len({tool.name for tool in parsed})
    assert [tool.name for tool in parsed] == [
        "nmap", "ssh", "curl", "wget", "ping", "ifconfig", "ip", "dig", "traceroute",
        "custom", "custom-off",
    ]
    index = {tool.name: tool for tool in parsed}
    nmap = index["nmap"]
    assert nmap.binary == "/opt/bin/nmap"
    assert nmap.description == "custom description"
    assert nmap.enabled is False
    assert nmap.default_args == ("-Pn", "-T4")
    assert nmap.allowed_args == ("-sV", "-p")
    assert nmap.blocked_args == ("--script",)
    assert nmap.timeout == 120.0
    assert nmap.preset_map() == {"quick": ("-F",)}

    curl = index["curl"]
    assert curl.binary == "curl"
    assert curl.default_args == ()
    assert curl.allowed_args == ()
    assert curl.blocked_args == ()
    assert curl.enabled is True
    assert curl.description == DEFAULT_TOOL_DEFINITIONS[2].description
    assert curl.timeout is None
    assert curl.preset_map() == {}
    nonnumeric = parse_tool_definitions({"tools": {"wget": {"timeout": "fast"}}})
    assert find_tool(nonnumeric, "wget").timeout is None

    assert index["traceroute"].enabled is False
    assert index["custom"].description == "custom tool"
    assert index["custom"].default_args == ("--quiet",)
    assert index["custom"].preset_map() == {"json": ("--format", "json")}
    assert index["custom-off"].enabled is False
    assert "bad name" not in index
    assert "UPPER" not in index
    assert "not-table" not in index
    assert "missing-binary" not in index

    ignored = parse_tool_definitions({"disabled": "nope", "tools": {"x": {"binary": "x", "args": ["\x00"]}}})
    assert find_tool(ignored, "x") is not None
    assert find_tool(ignored, "x").default_args == ()
    custom = find_tool(parsed, "custom")
    assert custom is not None and custom.name == "custom"
    assert find_tool(parsed, "missing") is None


def test_config_template_and_sections(tmp_path):
    """The config file template and parser expose thirdparty settings."""
    assert "[thirdparty]" in config_module.CONFIG_TEMPLATE
    assert "default_timeout" in config_module.CONFIG_TEMPLATE
    cfg_path = tmp_path / "nadzoring.toml"
    cfg_path.write_text(
        """
[thirdparty]
default_timeout = 45
disabled = ["dig"]

[thirdparty.tools.nmap]
binary = "/bin/nmap"
timeout = 90
presets = { quick = ["-F"] }
""",
        encoding="utf-8",
    )
    loaded = config_module.load_config(cfg_path)
    assert loaded.thirdparty_default_timeout == 45.0
    nmap = find_tool(loaded.thirdparty_tools, "nmap")
    assert nmap is not None and nmap.binary == "/bin/nmap" and nmap.timeout == 90.0
    dig = find_tool(loaded.thirdparty_tools, "dig")
    assert dig is not None and dig.enabled is False
    flat = config_module.config_as_dict(loaded)
    assert "nmap" in flat["thirdparty_tools"]
    assert flat["thirdparty_default_timeout"] == 45.0
    assert config_module.config_from_mapping({"thirdparty": {"default_timeout": -1}}).thirdparty_default_timeout == 30.0


def test_executable_path_resolution(tmp_path, monkeypatch):
    """Executable lookup handles paths, permissions and PATH entries."""
    executable = tmp_path / "tool.sh"
    executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    executable.chmod(0o755)
    not_executable = tmp_path / "plain.txt"
    not_executable.write_text("x", encoding="utf-8")
    not_executable.chmod(0o644)

    assert executable_path(str(executable)) == str(executable)
    assert executable_path(str(not_executable)) is None
    assert executable_path(str(tmp_path / "missing")) is None
    assert executable_path("demo", which=lambda _name: str(executable)) == str(executable)
    assert executable_path("demo", which=lambda _name: str(not_executable)) is None
    assert executable_path("demo", which=lambda _name: str(tmp_path / "missing")) is None
    assert executable_path("demo", which=lambda _name: None) is None

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    tilde_tool = home / "bin-tool"
    tilde_tool.write_text("#!/bin/sh\n", encoding="utf-8")
    tilde_tool.chmod(0o755)
    assert executable_path("~/bin-tool") == str(tilde_tool)


def test_tool_status_and_argument_policy():
    """Argument allow/block policies and status formatting work."""
    tool = _tool(
        binary="demo-bin",
        default_args=("-q",),
        allowed_args=("-p", "--format"),
        blocked_args=("--exec",),
        timeout=12.0,
        presets=(("fast", ("-p", "80")), ("empty", ())),
    )
    status = tool_status(tool, which=lambda _name: sys.executable, default_timeout=99.0)
    assert status["available"] is True
    assert status["path"] == sys.executable
    assert status["timeout"] == 12.0
    assert status["default_args"] == "-q"
    assert status["allowed_args"] == "-p, --format"
    assert status["blocked_args"] == "--exec"
    assert status["presets"] == "fast: -p 80; empty:"
    unavailable = tool_status(tool, which=lambda _name: None, default_timeout=99.0)
    assert unavailable["available"] is False and unavailable["path"] == ""
    default_timeout_status = tool_status(_tool(), which=lambda _name: None, default_timeout=99.0)
    assert default_timeout_status["timeout"] == 99.0

    validate_arguments(tool, ["--format", "json", "positional", "--"])
    with pytest.raises(ValueError, match="at most"):
        validate_arguments(tool, ["x"] * 129)
    for bad in ("", None, "x\x00y", "x" * 4097):
        with pytest.raises(ValueError, match="Unsafe|non-empty"):
            validate_arguments(tool, [bad])  # type: ignore[list-item]
    with pytest.raises(ValueError, match="blocked"):
        validate_arguments(tool, ["--execute"])
    with pytest.raises(ValueError, match="not allowed"):
        validate_arguments(tool, ["--unknown"])
    unrestricted = _tool()
    validate_arguments(unrestricted, ["--anything", "value"])


def test_build_command_presets_and_tilde(monkeypatch, tmp_path):
    """Command construction applies defaults, presets, extra args and tilde expansion."""
    tool = _tool(
        binary="/bin/demo",
        default_args=("--base",),
        presets=(("quick", ("--fast",)),),
    )
    assert build_command(tool) == ["/bin/demo", "--base"]
    assert build_command(tool, ["target"], preset="quick") == ["/bin/demo", "--base", "--fast", "target"]
    with pytest.raises(ValueError, match="Unknown preset"):
        build_command(tool, preset="missing")
    no_presets = _tool()
    with pytest.raises(ValueError, match="available: none"):
        build_command(no_presets, preset="missing")
    monkeypatch.setenv("HOME", str(tmp_path))
    tilde = _tool(binary="~/demo")
    assert build_command(tilde) == [str(tmp_path / "demo")]


def test_run_tool_success_failure_timeout_and_errors(monkeypatch, tmp_path):
    """External execution returns structured results for every failure mode."""
    tool = _tool(binary="/bin/echo", default_args=(), timeout=5.0)
    real = run_tool(tool, ["hello"], which=lambda _name: "/bin/echo")
    assert real["ok"] is True
    assert real["stdout"].strip() == "hello"
    assert real["status"] == "ok"
    assert real["argv"] == ["/bin/echo", "hello"]
    assert real["error"] is None

    runner = Mock(return_value=subprocess.CompletedProcess(["demo"], 2, "out", "line1\nlast error\n"))
    failed = run_tool(tool, ["x"], runner=runner, which=lambda _name: "/bin/echo", timeout=3)
    assert failed["ok"] is False and failed["status"] == "failed"
    assert failed["error"] == "last error"
    assert failed["stdout"] == "out"
    assert runner.call_args.kwargs["timeout"] == 3.0
    assert runner.call_args.kwargs["shell"] is False

    runner_empty = Mock(return_value=subprocess.CompletedProcess(["demo"], 3, b"bytes out", b""))
    failed_empty = run_tool(tool, [], runner=runner_empty, which=lambda _name: "/bin/echo")
    assert failed_empty["error"] == "Exited with code 3"
    assert failed_empty["stdout"] == "bytes out"

    runner_timeout = Mock(side_effect=subprocess.TimeoutExpired(["demo"], 2.0, output=b"partial", stderr="err"))
    timed_out = run_tool(tool, [], runner=runner_timeout, which=lambda _name: "/bin/echo", timeout=2)
    assert timed_out["timed_out"] is True and timed_out["status"] == "timeout"
    assert timed_out["stdout"] == "partial" and timed_out["stderr"] == "err"
    assert timed_out["exit_code"] is None

    runner_oserror = Mock(side_effect=OSError("denied"))
    broken = run_tool(tool, [], runner=runner_oserror, which=lambda _name: "/bin/echo")
    assert broken["status"] == "error" and "Cannot execute" in broken["error"]

    disabled = run_tool(_tool(enabled=False), [], which=lambda _name: "/bin/echo")
    assert disabled["ok"] is False and "disabled" in disabled["error"]
    missing = run_tool(_tool(binary="missing-tool"), [], which=lambda _name: None)
    assert missing["ok"] is False and "not found" in missing["error"]

    with pytest.raises(ValueError, match="timeout"):
        run_tool(tool, [], timeout=0)
    with pytest.raises(ValueError, match="timeout"):
        run_tool(tool, [], timeout=models.MAX_THIRD_PARTY_TIMEOUT + 1)

    script = tmp_path / "real.sh"
    script.write_text("#!/bin/sh\necho script-ok\n", encoding="utf-8")
    script.chmod(0o755)
    script_result = run_tool(_tool(binary=str(script)), [])
    assert script_result["ok"] is True and script_result["stdout"].strip() == "script-ok"


def test_cli_thirdparty_commands(monkeypatch):
    """Thirdparty CLI lists, checks, shows and runs configured programs."""
    tools = (
        _tool(name="alpha", binary="alpha-bin", description="Alpha", timeout=4.0),
        _tool(name="beta", binary="beta-bin", description="Beta", enabled=False, presets=(("fast", ("-f",)),)),
    )
    config = config_module.NadzoringConfig(thirdparty_tools=tools, thirdparty_default_timeout=22.0)
    monkeypatch.setattr(thirdparty_commands, "active_config", lambda: config)

    def fake_path(binary: str, **_kwargs: object) -> str | None:
        return sys.executable if binary == "alpha-bin" else None

    monkeypatch.setattr("nadzoring.thirdparty.core.executable_path", fake_path)
    runner = CliRunner()
    listed = runner.invoke(thirdparty_commands.thirdparty_group, ["list", "-o", "json"])
    assert listed.exit_code == 0, listed.output
    assert '"name": "alpha"' in listed.output and '"name": "beta"' in listed.output
    available = runner.invoke(thirdparty_commands.thirdparty_group, ["list", "--available", "-o", "json"])
    assert available.exit_code == 0
    assert '"name": "alpha"' in available.output and '"name": "beta"' not in available.output

    shown = runner.invoke(thirdparty_commands.thirdparty_group, ["show", "alpha", "-o", "json"])
    assert shown.exit_code == 0 and '"presets": ""' in shown.output
    unknown = runner.invoke(thirdparty_commands.thirdparty_group, ["show", "missing"])
    assert unknown.exit_code != 0 and "Unknown third-party tool" in unknown.output

    checked = runner.invoke(thirdparty_commands.thirdparty_group, ["check", "alpha", "-o", "json"])
    assert checked.exit_code == 0 and '"available": true' in checked.output
    checked_all = runner.invoke(thirdparty_commands.thirdparty_group, ["check", "-o", "json"])
    assert checked_all.exit_code == 0 and '"name": "beta"' in checked_all.output
    checked_bad = runner.invoke(thirdparty_commands.thirdparty_group, ["check", "missing"])
    assert checked_bad.exit_code != 0

    captured: dict[str, object] = {}

    def fake_run(tool, arguments, *, preset=None, timeout=None, default_timeout=30.0):
        captured.update({
            "tool": tool.name,
            "arguments": arguments,
            "preset": preset,
            "timeout": timeout,
            "default_timeout": default_timeout,
        })
        return {"tool": tool.name, "ok": True, "status": "ok", "command": "alpha-bin -f -x", "argv": ["alpha-bin", "-f", "-x"]}

    monkeypatch.setattr(thirdparty_commands, "run_tool", fake_run)
    ran = runner.invoke(
        thirdparty_commands.thirdparty_group,
        ["run", "-o", "json", "--preset", "fast", "--timeout", "3", "alpha", "-x", "target"],
    )
    assert ran.exit_code == 0, ran.output
    assert captured == {
        "tool": "alpha",
        "arguments": ("-x", "target"),
        "preset": "fast",
        "timeout": 3.0,
        "default_timeout": 22.0,
    }

    monkeypatch.setattr(
        thirdparty_commands,
        "run_tool",
        lambda *_args, **_kwargs: {"tool": "alpha", "ok": False, "status": "failed", "error": "boom"},
    )
    failed = runner.invoke(thirdparty_commands.thirdparty_group, ["run", "alpha", "-o", "json"])
    assert failed.exit_code == 1
    assert '"ok": false' in failed.output

    monkeypatch.setattr(thirdparty_commands, "run_tool", Mock(side_effect=ValueError("bad args")))
    invalid = runner.invoke(thirdparty_commands.thirdparty_group, ["run", "alpha"])
    assert invalid.exit_code != 0 and "bad args" in invalid.output

    monkeypatch.setattr(thirdparty_commands, "run_tool", Mock(side_effect=ValueError("bad args")))
    result = runner.invoke(thirdparty_commands.thirdparty_group, ["run", "missing"])
    assert result.exit_code != 0

    empty_config = config_module.NadzoringConfig(thirdparty_tools=(), thirdparty_default_timeout=30.0)
    monkeypatch.setattr(thirdparty_commands, "active_config", lambda: empty_config)
    none = runner.invoke(thirdparty_commands.thirdparty_group, ["show", "x"])
    assert none.exit_code != 0 and "none" in none.output


def test_thirdparty_core_decode_text():
    """Core text decoding keeps plain strings and handles missing output."""
    assert core._decode_stream("text") == "text"
    assert core._decode_stream(None) == ""


def test_thirdparty_exact_results_and_definitions(monkeypatch):
    """Exact result shapes and default tool metadata are stable contracts."""
    defaults = parse_tool_definitions({})
    assert [(tool.name, tool.binary, tool.description, tool.enabled) for tool in defaults] == [
        ("nmap", "nmap", "Network port scanner and service/OS fingerprinting utility", True),
        ("ssh", "ssh", "OpenSSH remote login and remote command client", True),
        ("curl", "curl", "HTTP/HTTPS/FTP transfer and API probing client", True),
        ("wget", "wget", "Non-interactive network downloader", True),
        ("ping", "ping", "ICMP echo reachability probe", True),
        ("ifconfig", "ifconfig", "Legacy network interface configuration utility", True),
        ("ip", "ip", "Linux iproute2 utility for addresses, links and routes", True),
        ("dig", "dig", "DNS lookup and delegation diagnostics utility", True),
        ("traceroute", "traceroute", "Network path and hop-latency probe", True),
    ]
    ip_tool = find_tool(defaults, "ip")
    assert ip_tool is not None
    assert ip_tool.presets == (("addr", ("addr",)), ("route", ("route",)), ("link", ("link",)))

    custom = ToolDefinition(name="custom", binary="custom-bin")
    assert tool_status(
        custom,
        which=lambda _name: sys.executable,
        default_timeout=30.0,
    ) == {
        "name": "custom",
        "description": "",
        "enabled": True,
        "binary": "custom-bin",
        "path": sys.executable,
        "available": True,
        "timeout": 30.0,
        "default_args": "",
        "allowed_args": "",
        "blocked_args": "",
        "presets": "",
    }

    monkeypatch.setattr(core, "perf_counter", lambda: 5.0)
    demo = ToolDefinition(
        name="demo",
        binary="/bin/echo",
        default_args=("-n",),
        presets=(("fast", ("--fast",)),),
    )
    ok_runner = Mock(return_value=subprocess.CompletedProcess(["demo"], 0, "out", ""))
    assert run_tool(demo, ["x"], preset="fast", runner=ok_runner, which=lambda _n: "/bin/echo") == {
        "tool": "demo",
        "command": "/bin/echo -n --fast x",
        "argv": ["/bin/echo", "-n", "--fast", "x"],
        "preset": "fast",
        "status": "ok",
        "ok": True,
        "exit_code": 0,
        "duration_ms": 0.0,
        "stdout": "out",
        "stderr": "",
        "timed_out": False,
        "error": None,
    }
    fail_runner = Mock(return_value=subprocess.CompletedProcess(["demo"], 2, "out", "bad\nlast error\n"))
    assert run_tool(demo, [], runner=fail_runner, which=lambda _n: "/bin/echo") == {
        "tool": "demo",
        "command": "/bin/echo -n",
        "argv": ["/bin/echo", "-n"],
        "preset": None,
        "status": "failed",
        "ok": False,
        "exit_code": 2,
        "duration_ms": 0.0,
        "stdout": "out",
        "stderr": "bad\nlast error\n",
        "timed_out": False,
        "error": "last error",
    }
    timeout_runner = Mock(side_effect=subprocess.TimeoutExpired(["demo"], 2.0, output=b"out", stderr=b"err"))
    assert run_tool(demo, [], timeout=2, runner=timeout_runner, which=lambda _n: "/bin/echo") == {
        "tool": "demo",
        "command": "/bin/echo -n",
        "argv": ["/bin/echo", "-n"],
        "preset": None,
        "status": "timeout",
        "ok": False,
        "exit_code": None,
        "duration_ms": 0.0,
        "stdout": "out",
        "stderr": "err",
        "timed_out": True,
        "error": "Tool exceeded the 2 s timeout",
    }
    assert run_tool(ToolDefinition(name="demo", binary="missing-tool"), [], which=lambda _n: None) == {
        "tool": "demo",
        "command": "missing-tool",
        "argv": ["missing-tool"],
        "preset": None,
        "status": "error",
        "ok": False,
        "exit_code": None,
        "duration_ms": 0.0,
        "stdout": "",
        "stderr": "",
        "timed_out": False,
        "error": "Executable not found: missing-tool",
    }
    assert run_tool(ToolDefinition(name="off", binary="missing-tool", enabled=False), [], which=lambda _n: None) == {
        "tool": "off",
        "command": "missing-tool",
        "argv": ["missing-tool"],
        "preset": None,
        "status": "error",
        "ok": False,
        "exit_code": None,
        "duration_ms": 0.0,
        "stdout": "",
        "stderr": "",
        "timed_out": False,
        "error": "Tool is disabled: off",
    }
    assert run_tool(ToolDefinition(name="demo", binary="/bin/echo"), [], runner=Mock(side_effect=OSError("denied")), which=lambda _n: "/bin/echo") == {
        "tool": "demo",
        "command": "/bin/echo",
        "argv": ["/bin/echo"],
        "preset": None,
        "status": "error",
        "ok": False,
        "exit_code": None,
        "duration_ms": 0.0,
        "stdout": "",
        "stderr": "",
        "timed_out": False,
        "error": "Cannot execute /bin/echo: denied",
    }


def test_run_tool_boundaries_preset_and_duration(monkeypatch):
    """Run timeout boundaries, preset propagation and duration rounding are exact."""
    demo = ToolDefinition(name="demo", binary="demo-bin", presets=(("fast", ("-f",)),))
    assert run_tool(
        demo,
        [],
        timeout=models.MAX_THIRD_PARTY_TIMEOUT,
        which=lambda _n: sys.executable,
        runner=Mock(return_value=subprocess.CompletedProcess(["demo"], 0, "", "")),
    )["ok"] is True

    def check_runner(command, **kwargs):
        assert kwargs == {"capture_output": True, "timeout": 1.0, "check": False, "shell": False}
        return subprocess.CompletedProcess(command, 0, "ok", "")

    times = iter([5.0, 5.123456])
    monkeypatch.setattr(core, "perf_counter", lambda: next(times))
    result = run_tool(
        demo,
        ["x"],
        preset="fast",
        timeout=1,
        which=lambda _n: sys.executable,
        runner=check_runner,
    )
    assert result["duration_ms"] == 123.46
    assert result["preset"] == "fast"
    assert result["argv"] == ["demo-bin", "-f", "x"]

    monkeypatch.setattr(core, "perf_counter", lambda: 5.0)
    failure_runner = Mock(return_value=subprocess.CompletedProcess(["demo"], 2, "", "one\ntwo\nthree\n"))
    failed = run_tool(demo, [], preset="fast", runner=failure_runner, which=lambda _n: "/bin/echo")
    assert failed["error"] == "three"
    assert failed["preset"] == "fast"
    timeout_runner = Mock(side_effect=subprocess.TimeoutExpired(["demo"], 2.0))
    timed = run_tool(demo, [], preset="fast", runner=timeout_runner, which=lambda _n: "/bin/echo")
    assert timed["preset"] == "fast"
    missing = run_tool(ToolDefinition(name="demo", binary="missing-bin", presets=(("fast", ("-f",)),)), [], preset="fast", which=lambda _n: None)
    assert missing["preset"] == "fast"
    disabled = run_tool(ToolDefinition(name="demo", binary="demo-bin", enabled=False, presets=(("fast", ("-f",)),)), [], preset="fast", which=lambda _n: None)
    assert disabled["preset"] == "fast"
    oserror = run_tool(demo, [], preset="fast", runner=Mock(side_effect=OSError("no")), which=lambda _n: "/bin/echo")
    assert oserror["preset"] == "fast"

    parsed = parse_tool_definitions({"tools": {"my-tool": {
        "binary": "/bin/my-tool",
        "description": "desc",
        "enabled": False,
        "args": ["-q"],
        "allowed_args": ["-x"],
        "blocked_args": ["-y"],
        "timeout": 10,
        "presets": {"fast": ["-f"]},
    }}})
    custom = find_tool(parsed, "my-tool")
    assert custom == ToolDefinition(
        name="my-tool",
        binary="/bin/my-tool",
        description="desc",
        enabled=False,
        default_args=("-q",),
        allowed_args=("-x",),
        blocked_args=("-y",),
        timeout=10.0,
        presets=(("fast", ("-f",)),),
    )
