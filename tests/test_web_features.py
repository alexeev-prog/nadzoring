"""Tests for typed runner validation, pipeline retries, CLI settings and logging."""

from __future__ import annotations

import asyncio
import io
import sys
from pathlib import Path
from typing import Any

import click
import pytest
from click.testing import CliRunner

from nadzoring import config as config_module
from nadzoring.commands import monitor_commands, web_commands
from nadzoring.web import auth, catalog, pipelines, runner
from nadzoring.web.runner import CommandResult


def _run(coro):
    """Run one coroutine in a fresh event loop."""
    return asyncio.run(coro)


def _param(name: str, *, kind: str = "option", type_kind: str = "str", required: bool = False, multiple: bool = False, is_flag: bool = False, hidden: bool = False, **extra: Any) -> dict[str, Any]:
    """Build one catalog parameter description for validation tests."""
    return {
        "name": name,
        "kind": kind,
        "long_opt": f"--{name}" if kind == "option" else None,
        "required": required,
        "is_flag": is_flag,
        "multiple": multiple,
        "nargs": -1 if multiple and kind == "argument" else 1,
        "hidden": hidden,
        "default": None,
        "help": "",
        "type": {"kind": type_kind, **extra},
    }


def _entry(*params: dict[str, Any]) -> dict[str, Any]:
    """Build a synthetic catalog entry."""
    return {"id": "demo", "path": ["demo"], "params": list(params), "supports_output": False, "supports_save": False, "long_running": False}


def test_runner_low_level_helpers():
    """Low-level conversion and choice helpers handle edge cases."""
    assert runner._text_item(True) == "true"
    assert runner._text_item(False) == "false"
    assert runner._text_item(5) == "5"
    assert runner._items(False) == ["false"]
    assert runner._items("") == []
    argv: list[str] = []
    runner._append_option(argv, None, "x")
    assert argv == []
    runner._append_option(argv, "--x", False)
    assert argv == ["--x", "false"]
    runner._append_argument(argv, {"multiple": False}, "")
    runner._append_argument(argv, {"multiple": True}, ["a", "b"])
    assert argv == ["--x", "false", "a", "b"]
    runner._append_flag(argv, {"long_opt": "--flag"}, "off")
    assert argv == ["--x", "false", "a", "b"]

    case_insensitive = {"name": "mode", "type": {"kind": "choice", "choices": ["Fast", "Slow"], "case_sensitive": False}}
    assert runner._validate_choice(case_insensitive, "fast") == "Fast"
    with pytest.raises(ValueError, match="one of"):
        runner._validate_choice(case_insensitive, "other")
    strict = {"name": "mode", "type": {"kind": "choice", "choices": ["Fast"], "case_sensitive": True}}
    assert runner._validate_choice(strict, "Fast") == "Fast"
    with pytest.raises(ValueError, match="one of"):
        runner._validate_choice(strict, "fast")


def test_validate_values_types_bounds_and_required():
    """Typed validation accepts valid values and rejects every invalid shape."""
    entry = _entry(
        _param("flag", is_flag=True),
        _param("hidden", hidden=True),
        _param("text", required=True),
        _param("count", type_kind="int", min=0, max=5),
        _param("ratio", type_kind="float", min=0.5, max=2.0),
        _param("enabled", type_kind="bool"),
        _param("choose", type_kind="choice", choices=["A", "B"], case_sensitive=False),
        _param("tags", type_kind="choice", choices=["x", "y"], multiple=True),
        _param("nums", multiple=True, type_kind="int"),
        _param("items", kind="argument", multiple=True, type_kind="int"),
        _param("optional_multi", multiple=True, type_kind="str"),
        _param("optional", type_kind="str"),
    )
    assert runner.validate_values(entry, {"text": "ok"}) == {"flag": False, "text": "ok"}
    assert runner.validate_values(_entry(_param("optional")), None) == {}
    with pytest.raises(TypeError, match="'values'"):
        runner.validate_values(entry, [])
    with pytest.raises(ValueError, match="Unknown parameter"):
        runner.validate_values(entry, {"text": "ok", "nope": 1})

    full = runner.validate_values(
        entry,
        {
            "flag": "on",
            "hidden": "ignored",
            "text": "  hello  ",
            "count": "3",
            "ratio": 1.5,
            "enabled": "yes",
            "choose": "b",
            "tags": ["x", "", None, "y"],
            "nums": ["1", 2.0, " 3 "],
            "items": "1\n\n2",
            "optional_multi": ["", None],
            "optional": None,
        },
    )
    assert full == {
        "flag": True,
        "text": "hello",
        "count": 3,
        "ratio": 1.5,
        "enabled": True,
        "choose": "B",
        "tags": ["x", "y"],
        "nums": [1, 2, 3],
        "items": [1, 2],
    }
    assert runner.validate_values(entry, {"text": "ok", "count": 2.0, "enabled": "off", "optional": ""})["count"] == 2
    assert runner.validate_values(entry, {"text": "ok", "enabled": False})["enabled"] is False
    assert runner.validate_values(entry, {"text": "ok", "enabled": "0"})["enabled"] is False

    invalid_cases = [
        {"text": " "},
        {"text": "ok", "count": True},
        {"text": "ok", "count": {"a": 1}},
        {"text": "ok", "count": 1.5},
        {"text": "ok", "count": "bad"},
        {"text": "ok", "count": 6},
        {"text": "ok", "count": -1},
        {"text": "ok", "ratio": True},
        {"text": "ok", "ratio": [1]},
        {"text": "ok", "ratio": "bad"},
        {"text": "ok", "ratio": "nan"},
        {"text": "ok", "ratio": "inf"},
        {"text": "ok", "ratio": 0.1},
        {"text": "ok", "ratio": 3.0},
        {"text": "ok", "ratio": object()},
        {"text": "ok", "enabled": "maybe"},
        {"text": "ok", "choose": "C"},
        {"text": "ok", "items": ["bad"]},
        {"text": "ok", "optional": {"bad": 1}},
    ]
    for payload in invalid_cases:
        with pytest.raises((TypeError, ValueError)):
            runner.validate_values(entry, payload)

    required_multi = _entry(_param("tags", kind="argument", required=True, multiple=True, type_kind="str"))
    with pytest.raises(ValueError, match="Missing required"):
        runner.validate_values(required_multi, {"tags": ["", " "]})

    assert runner.validate_values(entry, {"text": "ok", "optional_multi": "single"})["optional_multi"] == ["single"]

    class Blank:
        def __str__(self):
            return "   "

    assert "optional" not in runner.validate_values(entry, {"text": "ok", "optional": Blank()})
    with pytest.raises(ValueError, match="Missing required"):
        runner.validate_values(_entry(_param("text", required=True)), {"text": Blank()})


def test_build_argv_save_output_and_parse_json():
    """Output/save flags are appended and layered JSON output is recovered."""
    entries = catalog.catalog_index()
    argv = runner.build_argv(entries["dns idn"], {"names": ["example.com"]}, output="html", save_path="/tmp/report.html")
    assert argv[argv.index("--output") + 1] == "html"
    assert argv[argv.index("--save") + 1] == "/tmp/report.html"
    with pytest.raises(ValueError, match="cannot save"):
        runner.build_argv(_entry(_param("x")), {}, save_path="/tmp/x")
    assert "--output" not in runner.build_argv(_entry(_param("x")), {"x": "1"})

    assert runner._parse_json("") is None
    assert runner._parse_json("plain") is None
    assert runner._parse_json("[") is None
    assert runner._parse_json("log\n[1, 2]\ntrailing") == [1, 2]
    assert runner._parse_json('prefix {"a": 1}') is None
    assert runner._parse_json('lines\n{bad\n{"a": 1}') == {"a": 1}


def test_kill_process_paths(monkeypatch):
    """Timeout cleanup kills process groups and falls back safely."""

    class Process:
        pid = 4321

        def __init__(self):
            self.killed = False

        def kill(self):
            self.killed = True

    calls: list[tuple[int, int]] = []
    monkeypatch.setattr(runner.os, "killpg", lambda pid, sig: calls.append((pid, sig)))
    process = Process()
    runner._kill_process(process)
    assert calls == [(4321, runner.signal.SIGKILL)]
    assert process.killed is False

    def missing(_pid, _sig):
        raise ProcessLookupError

    monkeypatch.setattr(runner.os, "killpg", missing)
    fallback = Process()
    runner._kill_process(fallback)
    assert fallback.killed is True

    def denied(_pid, _sig):
        raise PermissionError

    monkeypatch.setattr(runner.os, "killpg", denied)
    fallback = Process()
    runner._kill_process(fallback)
    assert fallback.killed is True

    no_pid = type("P", (), {"kill": lambda self: setattr(self, "killed", True)})()
    runner._kill_process(no_pid)
    assert no_pid.killed is True
    monkeypatch.setattr(runner.os, "name", "nt")
    windows = Process()
    runner._kill_process(windows)
    assert windows.killed is True


def test_run_command_validates_and_forwards_report_flags(monkeypatch):
    """Invalid values raise before spawn; report flags reach the subprocess."""
    entries = catalog.build_catalog()
    with pytest.raises(ValueError, match="Missing required"):
        _run(runner.run_command("dns idn", {}, entries=entries))
    with pytest.raises(ValueError, match="Unknown parameter"):
        _run(runner.run_command("dns idn", {"bogus": 1}, entries=entries))

    captured = {}

    class Process:
        returncode = 0

        async def communicate(self):
            return b'[{"ok": true}]', b""

    async def fake_exec(*args, **kwargs):
        captured["args"] = args
        captured["kwargs"] = kwargs
        return Process()

    monkeypatch.setattr(runner.asyncio, "create_subprocess_exec", fake_exec)
    result = _run(
        runner.run_command(
            "dns idn",
            {"names": ["example.com"]},
            timeout=3,
            entries=entries,
            output="csv",
            save_path="/tmp/out.csv",
        ),
    )
    assert result.ok is True
    assert result.data == [{"ok": True}]
    assert result.values == {"names": ["example.com"]}
    assert "--output" in captured["args"] and "csv" in captured["args"]
    assert "--save" in captured["args"] and "/tmp/out.csv" in captured["args"]
    assert captured["kwargs"]["start_new_session"] is (runner.os.name == "posix")


def test_pipeline_extended_validation_and_retries(tmp_path):
    """Pipelines validate retries/timeouts/keys and retry failed steps."""
    store = tmp_path / "pipelines.json"
    base = {"name": "chain", "steps": [{"command": "dns idn"}]}
    with pytest.raises(ValueError, match="unknown parameter"):
        pipelines.create_pipeline({"name": "bad", "steps": [{"command": "dns idn", "values": {"bogus": 1}}]}, path=store)
    for bad_retries in (True, "1", -1, 6):
        with pytest.raises(ValueError, match="retries"):
            pipelines.create_pipeline({"name": "bad", "steps": [{"command": "dns idn", "retries": bad_retries}]}, path=store)
    for bad_timeout in (True, "1", 0, 601):
        with pytest.raises(ValueError, match="timeout"):
            pipelines.create_pipeline({"name": "bad", "steps": [{"command": "dns idn", "timeout": bad_timeout}]}, path=store)
    with pytest.raises(ValueError, match="Pipeline timeout"):
        pipelines.create_pipeline({"name": "bad", "timeout": 0, "steps": [{"command": "dns idn"}]}, path=store)

    created = pipelines.create_pipeline(
        {
            "name": "retries",
            "timeout": 9,
            "steps": [
                {"command": "dns idn", "values": {"names": ["example.com"]}, "retries": 2, "timeout": 3},
                {"command": "dns idn", "values": {"names": ["example.org"]}, "label": "second"},
            ],
        },
        path=store,
    )
    assert created["timeout"] == 9.0
    assert created["steps"][0]["retries"] == 2
    assert created["steps"][0]["timeout"] == 3.0
    assert created["steps"][1]["timeout"] is None
    assert created["steps"][1]["label"] == "second"

    calls = []

    async def flaky(command, values, **kwargs):
        calls.append(kwargs.get("timeout"))
        if len(calls) < 3:
            return CommandResult(command, False, 2, 1.0, error="fail", values=values)
        return CommandResult(command, True, 0, 1.0, data=[{"name": "ok"}], values=values)

    result = _run(pipelines.execute_pipeline(created, runner=flaky))
    assert result["ok"] is True
    assert result["steps"][0]["attempts"] == 3
    assert result["steps"][1]["result"]["ok"] is True
    assert result["steps"][1]["timeout"] == 9.0
    assert calls[:3] == [3.0, 3.0, 3.0]

    async def always_fail(command, values, **kwargs):
        return CommandResult(command, False, 2, 1.0, error="fail", values=values)

    stopped = _run(pipelines.execute_pipeline({**created, "steps": [created["steps"][0], created["steps"][1]]}, runner=always_fail))
    assert stopped["ok"] is False
    assert stopped["steps"][0]["attempts"] == 3
    assert stopped["stopped_early"] is True
    assert len(stopped["steps"]) == 1

    continued = _run(
        pipelines.execute_pipeline(
            {**created, "stop_on_error": False, "steps": [created["steps"][0], created["steps"][1]]},
            runner=always_fail,
            timeout=4,
        ),
    )
    assert continued["stopped_early"] is False
    assert len(continued["steps"]) == 2
    assert continued["steps"][1]["timeout"] == 9.0

    no_timeout = _run(
        pipelines.execute_pipeline(
            {"name": "plain", "steps": [{"command": "dns idn"}]},
            runner=always_fail,
            timeout=7,
        ),
    )
    assert no_timeout["steps"][0]["timeout"] == 7


def test_catalog_extended_metadata():
    """Catalog entries expose save, report and monitoring metadata."""
    entries = catalog.catalog_index()
    assert entries["dns idn"]["supports_reports"] is True
    assert "html" in entries["dns idn"]["report_formats"]
    assert entries["dns idn"]["supports_save"] is True
    assert entries["dns idn"]["monitoring"] is False
    assert entries["monitor http"]["monitoring"] is True
    assert entries["completion bash"]["supports_reports"] is False
    assert entries["completion bash"]["output_formats"] == []


def test_config_web_section_parsing(tmp_path):
    """The [web] configuration section parses validated values."""
    config = config_module.config_from_mapping({
        "web": {
            "host": " 0.0.0.0 ",
            "port": 9000,
            "auth_file": "~/auth.json",
            "reports_dir": "/tmp/reports",
            "log_file": "/tmp/events.jsonl",
            "session_hours": 12,
            "cookie_secure": True,
            "metrics_enabled": False,
            "metrics_token": "s3cret-token",
        },
    })
    assert config.web_host == "0.0.0.0"
    assert config.web_port == 9000
    assert config.web_auth_file == "~/auth.json"
    assert config.web_reports_dir == "/tmp/reports"
    assert config.web_log_file == "/tmp/events.jsonl"
    assert config.web_session_hours == 12.0
    assert config.web_cookie_secure is True
    assert config.web_metrics_enabled is False
    assert config.web_metrics_token == "s3cret-token"
    flat = config_module.config_as_dict(config)
    assert flat["web_host"] == "0.0.0.0"
    assert flat["web_port"] == 9000
    assert flat["web_cookie_secure"] is True
    assert flat["web_metrics_enabled"] is False
    assert flat["web_metrics_token_configured"] is True
    assert "s3cret-token" not in str(flat)

    defaults = config_module.config_from_mapping({"web": {"host": " ", "port": 99999, "session_hours": 0}})
    assert defaults.web_host == "127.0.0.1"
    assert defaults.web_port == 8765
    assert defaults.web_session_hours == 24.0
    assert defaults.web_metrics_enabled is True
    assert defaults.web_metrics_token is None
    assert config_module.config_from_mapping({"web": {"port": True}}).web_port == 8765
    assert "[web]" in config_module.CONFIG_TEMPLATE
    assert "metrics_enabled" in config_module.CONFIG_TEMPLATE


def test_web_auth_cli_setup_status_and_paths(tmp_path, monkeypatch):
    """The auth CLI creates, protects, reports and validates credential stores."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setattr(web_commands, "active_config", lambda: config_module.NadzoringConfig())
    assert web_commands._auth_path(None) == tmp_path / "config" / "nadzoring" / "web_auth.json"
    configured = tmp_path / "configured.json"
    monkeypatch.setattr(web_commands, "active_config", lambda: config_module.NadzoringConfig(web_auth_file=str(configured)))
    assert web_commands._auth_path(None) == configured
    explicit = tmp_path / "explicit.json"
    assert web_commands._auth_path(str(explicit)) == explicit

    path = tmp_path / "auth.json"
    monkeypatch.setattr(click, "prompt", lambda *_args, **_kwargs: "password123")
    row = web_commands.auth_setup.callback.__wrapped__("admin", str(path), force=False, no_totp=False, password_stdin=False)[0]
    assert row["status"] == "configured"
    assert row["totp_enabled"] is True
    assert row["totp_secret"]
    assert row["otp_uri"].startswith("otpauth://totp/")
    with pytest.raises(click.ClickException, match="already exists"):
        web_commands.auth_setup.callback.__wrapped__("admin", str(path), force=False, no_totp=False, password_stdin=False)

    status = web_commands.auth_status.callback.__wrapped__(str(path))[0]
    assert status["valid"] is True
    assert status["username"] == "admin"
    assert status["totp_enabled"] is True
    missing = web_commands.auth_status.callback.__wrapped__(str(tmp_path / "missing.json"))[0]
    assert missing["exists"] is False

    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{", encoding="utf-8")
    bad_status = web_commands.auth_status.callback.__wrapped__(str(corrupt))[0]
    assert bad_status["valid"] is False
    assert "error" in bad_status

    monkeypatch.setattr("nadzoring.web.auth.load_auth", lambda _path: None)
    none_status = web_commands.auth_status.callback.__wrapped__(str(path))[0]
    assert none_status["valid"] is False

    monkeypatch.setattr(sys, "stdin", io.StringIO("newpassword\n"))
    no_totp = web_commands.auth_setup.callback.__wrapped__("admin", str(path), force=True, no_totp=True, password_stdin=True)[0]
    assert no_totp["totp_enabled"] is False
    assert "totp_secret" not in no_totp
    monkeypatch.setattr(sys, "stdin", io.StringIO("\n"))
    with pytest.raises(click.ClickException, match="No password"):
        web_commands.auth_setup.callback.__wrapped__("admin", str(path), force=True, no_totp=True, password_stdin=True)
    monkeypatch.setattr(sys, "stdin", io.StringIO("password123\n"))
    with pytest.raises(click.ClickException, match="Cannot create"):
        web_commands.auth_setup.callback.__wrapped__("bad name", str(tmp_path / "x.json"), force=True, no_totp=True, password_stdin=True)

    valid_file = tmp_path / "valid.json"
    auth.setup_auth("admin", "password123", path=valid_file, enable_totp=False)
    monkeypatch.setattr(web_commands, "active_config", lambda: config_module.NadzoringConfig(web_host="127.0.0.1", web_port=9999))
    calls = []
    monkeypatch.setattr("nadzoring.web.server.run_server", lambda *args, **kwargs: calls.append((args, kwargs)))
    web_commands.serve_command.callback.__wrapped__(
        None,
        None,
        open_browser=True,
        allow_remote=False,
        insecure_remote=False,
        auth_file=str(valid_file),
        reports_dir=None,
        log_file=None,
        session_hours=2,
        cookie_secure=True,
        quiet=False,
    )
    assert calls[-1][0] == ("127.0.0.1", 9999)
    assert calls[-1][1]["settings"].cookie_secure is True
    assert calls[-1][1]["settings"].session_ttl_hours == 2


def test_web_serve_remote_auth_branches(tmp_path, monkeypatch):
    """Remote binding validates auth files and reports invalid stores."""
    monkeypatch.setattr(web_commands, "active_config", lambda: config_module.NadzoringConfig())
    calls = []
    monkeypatch.setattr("nadzoring.web.server.run_server", lambda *args, **kwargs: calls.append((args, kwargs)))
    valid_file = tmp_path / "auth.json"
    auth.setup_auth("admin", "password123", path=valid_file, enable_totp=False)
    web_commands.serve_command.callback.__wrapped__(
        "0.0.0.0",
        8765,
        open_browser=False,
        allow_remote=True,
        insecure_remote=False,
        auth_file=str(valid_file),
        reports_dir=None,
        log_file=None,
        session_hours=None,
        cookie_secure=None,
        quiet=False,
    )
    assert len(calls) == 1

    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{}", encoding="utf-8")
    with pytest.raises(click.ClickException, match="Invalid authentication store"):
        web_commands.serve_command.callback.__wrapped__(
            "0.0.0.0",
            8765,
            open_browser=False,
            allow_remote=True,
            insecure_remote=False,
            auth_file=str(corrupt),
            reports_dir=None,
            log_file=None,
            session_hours=None,
            cookie_secure=None,
            quiet=True,
        )
    monkeypatch.setattr("nadzoring.web.auth.load_auth", lambda _path: None)
    with pytest.raises(click.ClickException, match="missing"):
        web_commands.serve_command.callback.__wrapped__(
            "0.0.0.0",
            8765,
            open_browser=False,
            allow_remote=True,
            insecure_remote=False,
            auth_file=str(valid_file),
            reports_dir=None,
            log_file=None,
            session_hours=None,
            cookie_secure=None,
            quiet=True,
        )


def test_monitor_group_shows_menu():
    """Invoking monitor without a subcommand prints help and exits zero."""
    result = CliRunner().invoke(monitor_commands.monitor_group, [])
    assert result.exit_code == 0
    assert "Commands:" in result.output
    assert "report" in result.output


def test_variadic_argument_splitting_negative_flag_and_error_summary():
    """Whitespace-separated web inputs split, negative flags map and stderr summaries stay clean."""
    entries = catalog.catalog_index()
    ping = runner.validate_values(entries["network-base http-ping"], {"urls": ["habr.com github.com"]})
    assert ping["urls"] == ["habr.com", "github.com"]
    block = runner.validate_values(entries["block check"], {"targets": "youtube.com x.com t.me"})
    assert block["targets"] == ["youtube.com", "x.com", "t.me"]

    variadic = runner.validate_values(
        _entry(_param("ids", kind="argument", multiple=True, type_kind="int")),
        {"ids": [None, "1 2", 3]},
    )
    assert variadic["ids"] == [1, 2, 3]

    disabled = runner.build_argv(entries["dns benchmark"], {"domains": ["example.com"], "parallel": False})
    assert "--sequential" in disabled
    assert "--parallel" not in disabled
    enabled = runner.build_argv(entries["dns benchmark"], {"domains": ["example.com"], "parallel": True})
    assert "--parallel" in enabled

    noisy = "\x1b[31m\rProbing URLs: 0%|  | 0/1 [00:00<?, ?url/s]Traceback (most recent call last):\nAssertionError: b'habr.com'\rProbing URLs: 100%| 1/1\n"
    assert runner._error_summary(noisy, 1) == "AssertionError: b'habr.com'"
    assert runner._error_summary("", 2) == "Exited with code 2"
    assert runner._error_summary("", None) == "Command failed"
    assert runner._error_summary("Probing URLs: 1%|", 3) == "Exited with code 3"
    long_summary = runner._error_summary("x" * 500, 1)
    assert long_summary.endswith("…")
    assert len(long_summary) == 401
