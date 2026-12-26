"""Tests for persistent web reports."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from nadzoring.web import reports
from nadzoring.web.runner import CommandResult


def _run(coro):
    """Run one coroutine in a fresh event loop."""
    return asyncio.run(coro)


def test_report_metadata_helpers(tmp_path):
    """Report metadata is validated, sorted and safely resolved."""
    assert reports.default_reports_dir().name == "reports"
    assert reports.reports_index_path(tmp_path) == tmp_path / "index.json"
    error = reports.ReportError("failed", result={"ok": False})
    assert str(error) == "failed"
    assert error.result == {"ok": False}
    assert reports.ReportError("plain").result is None
    assert reports._valid_filename("abc.html", "html") is True
    assert reports._valid_filename(1, "html") is False
    assert reports._valid_filename("abc.html", 1) is False
    assert reports._valid_filename("../abc.html", "html") is False
    assert reports._valid_filename("abc.png", "html") is False
    assert reports._valid_filename("abc.json", "html") is False

    records = [
        "ignored",
        {"id": "bad", "format": "html", "filename": "x.html", "command": "a", "title": "t"},
        {"id": "aaaaaaaaaaaa", "format": "html", "filename": "../x.html", "command": "a", "title": "t"},
        {"id": "aaaaaaaaaaaa", "format": "html", "filename": "x.html", "command": "", "title": "t"},
        {"id": "aaaaaaaaaaaa", "format": "html", "filename": "x.html", "command": "a", "title": 1},
        {
            "id": "bbbbbbbbbbbb",
            "format": "json",
            "filename": "b.json",
            "command": "dns idn",
            "title": "Older",
            "created": "2026-01-01T00:00:00+00:00",
            "size": "not-a-number",
            "duration_ms": None,
        },
        {
            "id": "aaaaaaaaaaaa",
            "format": "html",
            "filename": "a.html",
            "command": "dns idn",
            "title": "Newer",
            "created": "2026-02-01T00:00:00+00:00",
            "size": 12,
            "duration_ms": 3.5,
            "exit_code": 0,
            "ok": True,
        },
    ]
    reports.save_reports(records, tmp_path)  # type: ignore[arg-type]
    loaded = reports.load_reports(tmp_path)
    assert [item["id"] for item in loaded] == ["aaaaaaaaaaaa", "bbbbbbbbbbbb"]
    assert loaded[1]["size"] == 0
    assert loaded[1]["duration_ms"] == 0.0
    assert loaded[1]["ok"] is True
    assert reports.find_report("bad", tmp_path) is None
    assert reports.find_report("cccccccccccc", tmp_path) is None
    assert reports.find_report("aaaaaaaaaaaa", tmp_path)["title"] == "Newer"
    assert reports.report_file(loaded[0], tmp_path) == tmp_path / "a.html"
    with pytest.raises(ValueError, match="unsafe"):
        reports.report_file({"filename": "../x.html", "format": "html"}, tmp_path)


def test_load_reports_corrupt_and_missing(tmp_path):
    """Missing, unreadable and malformed indexes degrade to empty lists."""
    missing = tmp_path / "missing"
    assert reports.load_reports(missing) == []
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "index.json").write_text("{", encoding="utf-8")
    assert reports.load_reports(bad) == []
    not_list = tmp_path / "not-list"
    not_list.mkdir()
    (not_list / "index.json").write_text("{}", encoding="utf-8")
    assert reports.load_reports(not_list) == []
    directory_index = tmp_path / "dir-index"
    (directory_index / "index.json").mkdir(parents=True)
    assert reports.load_reports(directory_index) == []


def test_generate_report_validation(tmp_path):
    """Invalid formats, values and commands are rejected before execution."""
    catalog = reports.catalog_index()
    with pytest.raises(TypeError, match="'values'"):
        _run(reports.generate_report("dns idn", [], fmt="html", reports_dir=tmp_path))
    with pytest.raises(ValueError, match="Unsupported"):
        _run(reports.generate_report("dns idn", {}, fmt="pdf", reports_dir=tmp_path))
    with pytest.raises(ValueError, match="Unknown command"):
        _run(reports.generate_report("nope", {}, fmt="html", reports_dir=tmp_path))
    with pytest.raises(ValueError, match="does not support"):
        _run(reports.generate_report("completion bash", {}, fmt="html", reports_dir=tmp_path))
    custom = [{"id": "save-less", "supports_output": True, "output_formats": ["html"], "supports_save": False}]
    with pytest.raises(ValueError, match="cannot save"):
        _run(reports.generate_report("save-less", {}, fmt="html", reports_dir=tmp_path, entries=custom))
    assert "dns idn" in catalog


def test_generate_report_success_failure_and_cleanup(tmp_path, monkeypatch):
    """Report generation writes files, records metadata and cleans failures."""
    captured = {}

    async def runner(command, values, **kwargs):
        captured.update({"command": command, "values": values, **kwargs})
        Path(kwargs["save_path"]).write_text("<h1>report</h1>", encoding="utf-8")
        return CommandResult(command, True, 0, 12.5, values=values)

    record = _run(reports.generate_report("dns idn", {"names": ["example.com"]}, fmt="html", title="  ", reports_dir=tmp_path, runner=runner, timeout=5))
    assert record["title"] == "dns idn report"
    assert record["format"] == "html"
    assert record["size"] == 15
    assert record["duration_ms"] == 12.5
    assert captured["output"] == "html"
    assert captured["timeout"] == 5
    assert captured["values"] == {"names": ["example.com"]}
    assert (tmp_path / record["filename"]).read_text(encoding="utf-8") == "<h1>report</h1>"

    async def failing_runner(command, values, **kwargs):
        Path(kwargs["save_path"]).write_text("partial", encoding="utf-8")
        return CommandResult(command, False, 2, 1.0, error="boom", values=values)

    with pytest.raises(reports.ReportError, match="boom") as failure:
        _run(reports.generate_report("dns idn", {"names": ["x"]}, fmt="json", reports_dir=tmp_path, runner=failing_runner))
    assert failure.value.result is not None
    assert list(tmp_path.glob("*.json")) == [tmp_path / "index.json"]

    async def silent_runner(command, values, **kwargs):
        return CommandResult(command, False, 1, 1.0, error=None, values=values)

    with pytest.raises(reports.ReportError, match="Report command failed"):
        _run(reports.generate_report("dns idn", {"names": ["x"]}, fmt="json", reports_dir=tmp_path, runner=silent_runner))

    async def no_file_runner(command, values, **kwargs):
        return CommandResult(command, True, 0, 1.0, values=values)

    with pytest.raises(reports.ReportError, match="did not write"):
        _run(reports.generate_report("dns idn", {"names": ["x"]}, fmt="json", reports_dir=tmp_path, runner=no_file_runner))

    async def saving_runner(command, values, **kwargs):
        Path(kwargs["save_path"]).write_text("{}", encoding="utf-8")
        return CommandResult(command, True, 0, 1.0, values=values)

    monkeypatch.setattr(reports, "save_reports", lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(OSError, match="disk full"):
        _run(reports.generate_report("dns idn", {"names": ["x"]}, fmt="json", reports_dir=tmp_path, runner=saving_runner))
    assert not [path for path in tmp_path.glob("*.json") if path.name != "index.json"]


def test_generate_report_formats_default_runner_and_delete(tmp_path, monkeypatch):
    """Every configured format maps to an extension; deletion removes files."""
    created = []

    async def fake_run(command, values, **kwargs):
        Path(kwargs["save_path"]).write_text("data", encoding="utf-8")
        created.append(kwargs["save_path"])
        return CommandResult(command, True, 0, 2.0, values=values)

    monkeypatch.setattr(reports, "run_command", fake_run)
    for fmt in reports.REPORT_FORMATS:
        record = _run(reports.generate_report("dns idn", {"names": ["example.com"]}, fmt=fmt, title="T" * 300, reports_dir=tmp_path))
        assert len(record["title"]) == 120
        assert Path(created[-1]).is_file()
    assert len(created) == len(reports.REPORT_FORMATS)

    first_id = reports.load_reports(tmp_path)[0]["id"]
    target = reports.find_report(first_id, tmp_path)
    assert target is not None
    assert reports.delete_report("bad", tmp_path) is False
    assert reports.delete_report("cccccccccccc", tmp_path) is False
    assert reports.delete_report(first_id, tmp_path) is True
    assert not (tmp_path / target["filename"]).exists()
    assert reports.find_report(first_id, tmp_path) is None
