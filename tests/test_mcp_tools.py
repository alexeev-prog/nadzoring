"""Tests for MCP runtime, tokens, allowlist, registry and tool execution."""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from nadzoring.config import NadzoringConfig
from nadzoring.mcp import runtime as runtime_module
from nadzoring.mcp import tokens as mcp_tokens
from nadzoring.mcp import tools as tools_module
from nadzoring.mcp.allowlist import (
    READ_ONLY_COMMAND_IDS,
    READ_ONLY_COMMAND_SET,
    validate_run_command_values,
)
from nadzoring.mcp.inputs_dns_network import DnsResolveInput
from nadzoring.mcp.runtime import ToolRuntime, timeout_from_input
from nadzoring.mcp.validation import EnvelopeValidationError, catalog_input_model, make_error
from nadzoring.utils.timeout import OperationTimeoutError
from nadzoring.web import tokens as web_tokens
from nadzoring.web.catalog import catalog_index
from nadzoring.web.runner import CommandResult


def _config(**overrides: Any) -> NadzoringConfig:
    """Create a small deterministic config."""
    base: dict[str, Any] = {
        "timeout": 30.0,
        "connect_timeout": 3.0,
        "read_timeout": 7.0,
    }
    base.update(overrides)
    return NadzoringConfig(**base)


def _param(
    name: str,
    *,
    kind: str = "option",
    type_kind: str = "str",
    required: bool = False,
    multiple: bool = False,
    hidden: bool = False,
    default: Any = None,
    **type_extra: Any,
) -> dict[str, Any]:
    """Build one catalog parameter dictionary."""
    return {
        "name": name,
        "kind": kind,
        "long_opt": f"--{name}" if kind == "option" else None,
        "required": required,
        "multiple": multiple,
        "nargs": -1 if multiple and kind == "argument" else 1,
        "hidden": hidden,
        "is_flag": type_kind == "bool" and not multiple,
        "default": default,
        "help": "",
        "type": {"kind": type_kind, **type_extra},
    }


def _entry(*params: dict[str, Any], command_id: str = "demo cmd") -> dict[str, Any]:
    """Build a synthetic catalog entry."""
    return {"id": command_id, "params": list(params)}


def _result(**overrides: Any) -> CommandResult:
    """Build a CommandResult with defaults."""
    base: dict[str, Any] = {
        "command": "dns resolve",
        "ok": True,
        "exit_code": 0,
        "duration_ms": 12.0,
        "stdout": "",
        "stderr": "",
        "data": None,
        "error": None,
        "timed_out": False,
        "values": {},
        "runtime": "python",
    }
    base.update(overrides)
    return CommandResult(**base)


def _spec(name: str) -> tools_module.ToolSpec:
    """Return one exposed tool spec by name."""
    for spec in tools_module.available_tool_specs(allow_mutating=True):
        if spec.name == name:
            return spec
    raise AssertionError(f"missing spec {name}")


@contextmanager
def _bound_role(role: str | None):
    """Bind an MCP request role and always restore the previous context."""
    token = mcp_tokens.bind_role(role)
    try:
        yield
    finally:
        mcp_tokens.reset_role(token)


def test_runtime_config_and_timeout_resolution(tmp_path: Path, monkeypatch):
    """Runtime resolves config, token store and CLI timeout precedence."""
    log_file = tmp_path / "events.jsonl"
    config = _config(web_log_file=str(log_file))
    runtime = ToolRuntime.from_config(config)
    assert runtime.allow_mutating is False
    assert runtime.tokens_file == web_tokens.tokens_path(log_file)
    custom_tokens = tmp_path / "tokens.json"
    custom = ToolRuntime.from_config(config, allow_mutating=True, tokens_file=custom_tokens)
    assert custom.allow_mutating is True
    assert custom.tokens_file == custom_tokens
    monkeypatch.setattr(runtime_module, "load_config", lambda: config)
    loaded = ToolRuntime.from_config()
    assert loaded.config is config

    generic = timeout_from_input(DnsResolveInput(domains=["example.com"], timeout=20), config)
    assert (generic.connect, generic.read, generic.lifetime) == (20, 20, 20)
    phases = timeout_from_input(
        DnsResolveInput(domains=["example.com"], timeout=20, connect_timeout=2, read_timeout=5),
        config,
    )
    assert (phases.connect, phases.read, phases.lifetime) == (2, 5, 20)
    defaults = timeout_from_input(DnsResolveInput(domains=["example.com"]), config)
    assert (defaults.connect, defaults.read, defaults.lifetime) == (3, 7, 30)


def test_mcp_tokens_purpose_and_roles(tmp_path: Path):
    """MCP token checks enforce purpose, role mapping and role context."""
    path = tmp_path / "api_tokens.json"
    web_record, web_secret = web_tokens.create_token({"name": "web", "role": "viewer"}, [])
    assert web_tokens.save_tokens([web_record], path) == path
    assert mcp_tokens.authenticate_mcp_token(path, web_secret) is None
    assert mcp_tokens.token_allows_mcp(web_record) is False
    assert mcp_tokens.token_allows_mcp({"purpose": "both"}) is True
    assert mcp_tokens.token_allows_mcp({}) is False

    mcp_record, mcp_secret = web_tokens.create_token(
        {"name": "mcp", "role": "operator", "purpose": "mcp"},
        [web_record],
    )
    both_record, both_secret = web_tokens.create_token(
        {"name": "both", "role": "admin", "purpose": "both"},
        [web_record, mcp_record],
    )
    web_tokens.save_tokens([web_record, mcp_record, both_record], path)
    assert mcp_tokens.authenticate_mcp_token(path, mcp_secret)["name"] == "mcp"
    assert mcp_tokens.authenticate_mcp_token(path, both_secret)["name"] == "both"

    assert mcp_tokens.role_allows_mutating("observer") is False
    assert mcp_tokens.role_allows_mutating("operator") is True
    assert mcp_tokens.role_allows_mutating("admin") is True
    assert mcp_tokens.role_allows_read_only("viewer") is True
    assert mcp_tokens.role_allows_read_only("nope") is False
    assert mcp_tokens.role_allows_tool("viewer", mutating=False) is True
    assert mcp_tokens.role_allows_tool("viewer", mutating=True) is False
    assert mcp_tokens.role_allows_tool("operator", mutating=True) is True

    assert mcp_tokens.current_role() is None
    token = mcp_tokens.bind_role("viewer")
    assert mcp_tokens.current_role() == "viewer"
    mcp_tokens.reset_role(token)
    assert mcp_tokens.current_role() is None


def test_allowlist_registry_is_fail_closed():
    """Allowlist covers existing read-only commands and excludes dangerous ones."""
    index = catalog_index()
    assert len(READ_ONLY_COMMAND_IDS) == len(READ_ONLY_COMMAND_SET)
    assert "network-base latency-trend" not in READ_ONLY_COMMAND_SET
    for command_id in READ_ONLY_COMMAND_IDS:
        entry = index[command_id]
        assert entry["long_running"] is False
        assert entry["dangerous"] is False
        assert entry["group"] not in {"monitor", "completion"}
        param_names = {param["name"] for param in entry["params"]}
        assert "no_history" not in param_names
    assert "dns whois" in READ_ONLY_COMMAND_SET
    assert "pentest headers" in READ_ONLY_COMMAND_SET
    assert "arp scan" in READ_ONLY_COMMAND_SET
    mutating_commands = {
        "crypto encrypt",
        "crypto decrypt",
        "crypto asym-encrypt",
        "crypto asym-decrypt",
        "crypto sign",
        "crypto verify",
        "crypto keygen",
        "crypto cert-create",
        "crypto ssh-keygen",
        "crypto random",
        "config init",
        "pipeline init",
        "pipeline validate",
        "pipeline import",
        "pipeline run",
        "pipeline export",
        "pipeline convert",
        "pipeline restore",
    }
    assert READ_ONLY_COMMAND_SET.isdisjoint(mutating_commands)
    not_exposed = {
        "core update",
        "thirdparty run",
        "completion bash",
        "dns monitor",
        "security watch-ssl",
        "arp monitor-spoofing",
        "monitor run",
        "isitup is-down",
        "is-down",
    }
    assert READ_ONLY_COMMAND_SET.isdisjoint(not_exposed)


def test_validate_run_command_values_rejects_forbidden_and_invalid_args():
    """run_command validation rejects hidden, unknown and invalid parameters."""
    optional = _entry(_param("flag", type_kind="bool"))
    assert validate_run_command_values(optional, None) == {"flag": False}
    entry = _entry(
        _param("target", required=True),
        _param("count", type_kind="int", min=1, max=5),
        _param("output", hidden=True),
        _param("secret_hidden", hidden=True),
        command_id="dns whois",
    )
    assert validate_run_command_values(entry, {"target": "example.com", "count": "2"}) == {
        "target": "example.com",
        "count": 2,
    }
    with pytest.raises(ValueError, match="not allowed"):
        validate_run_command_values(entry, {"target": "example.com", "output": "json"})
    with pytest.raises(ValueError, match="Unknown parameter"):
        validate_run_command_values(entry, {"target": "example.com", "extra": 1})
    with pytest.raises(ValueError, match="Unknown parameter"):
        validate_run_command_values(entry, {"target": "example.com", "secret_hidden": "x"})
    with pytest.raises(TypeError, match="'args' must be an object"):
        validate_run_command_values(entry, ["not", "mapping"])  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        validate_run_command_values(entry, {})


def test_tool_registry_and_metadata():
    """Registry exposes curated tools, run_command and gated mutating tools."""
    expected_curated = {
        "dns_resolve",
        "dns_reverse",
        "dns_check",
        "dns_trace",
        "network_base_ping",
        "network_base_http_ping",
        "network_base_port_scan",
        "network_base_tcp_ping",
        "network_base_traceroute",
        "network_base_connections",
        "network_base_interface",
        "network_base_domain_info",
        "http_status",
        "http_headers",
        "http_methods",
        "http_tls",
        "security_check_ssl",
        "security_check_headers",
        "security_check_email",
        "security_subdomains",
        "block_check",
        "block_status",
        "history_show",
        "history_summary",
        "history_trend",
        "isitup_is_down",
    }
    assert tools_module.CURATED_TOOL_NAMES == expected_curated
    assert len(tools_module.CURATED_TOOL_SPECS) == 26
    read_only = tools_module.available_tool_specs(allow_mutating=False)
    assert len(read_only) == 27
    assert {spec.name for spec in read_only} == expected_curated | {"run_command"}
    assert all(spec.mutating is False for spec in read_only)
    assert all(spec.annotations["readOnlyHint"] is True for spec in read_only)
    local_spec = _spec("history_show")
    assert local_spec.annotations["openWorldHint"] is False
    assert local_spec.open_world is False
    remote_spec = _spec("dns_resolve")
    assert remote_spec.annotations["openWorldHint"] is True

    with_mutating = tools_module.available_tool_specs(allow_mutating=True)
    assert len(with_mutating) == 44
    mutating = [spec for spec in with_mutating if spec.mutating]
    assert {spec.name for spec in mutating} == set(tools_module.MUTATING_TOOL_NAMES)
    assert all(spec.annotations["readOnlyHint"] is False for spec in mutating)
    assert all(spec.annotations["destructiveHint"] is True for spec in mutating)
    assert tools_module.mutating_tool_specs() is tools_module.mutating_tool_specs()

    catalog = tools_module.tool_catalog(allow_mutating=False)
    assert len(catalog) == 27
    assert all("input_schema" in item and "annotations" in item for item in catalog)
    assert len(tools_module.tool_catalog()) == 27
    enabled_catalog = tools_module.tool_catalog(allow_mutating=True)
    assert any(item["mutating"] for item in enabled_catalog)

    random_spec = _spec("crypto_random")
    with pytest.raises(ValidationError):
        random_spec.input_model.model_validate({"encoding": "invalid"})
    with pytest.raises(ValidationError):
        tools_module.RunCommandInput.model_validate({"command": ""})
    with pytest.raises(ValidationError):
        tools_module.RunCommandInput.model_validate({"command": "dns whois", "extra": 1})


def test_secret_redaction_helpers():
    """Secret inputs are collected and redacted from messages."""
    encrypt_model = catalog_input_model("crypto encrypt")
    model = encrypt_model.model_validate({"passphrase": "supersecret", "text": "hi"})
    assert tools_module._secret_values(model) == ["supersecret"]
    assert tools_module._redact_secrets("failed supersecret", model) == "failed [redacted]"
    short_model = encrypt_model.model_validate({"passphrase": "abc", "text": "hi"})
    assert tools_module._secret_values(short_model) == []
    with_secret_args = tools_module.RunCommandInput(
        command="security password-strength",
        args={"secret": "topsecret", "other": "plain"},
    )
    assert tools_module._secret_values(with_secret_args) == ["topsecret"]
    assert tools_module._redact_secrets("topsecret failed", with_secret_args) == "[redacted] failed"


def test_command_result_outcome_mapping():
    """Runner results map to outcome payloads, timeouts and redaction."""
    model = tools_module.RunCommandInput(command="dns whois", args={"secret": "topsecret"})
    success = tools_module._command_result_outcome(_result(data={"rows": []}), model)
    assert success == tools_module.ToolResult(data={"rows": []}, truncated=False, error_code=None, error_message="")
    stdout_only = tools_module._command_result_outcome(_result(stdout="raw output"), model)
    assert stdout_only.data == {"stdout": "raw output"}
    truncated_stdout = tools_module._command_result_outcome(
        _result(stdout="x\n... output truncated ...", data=[]),
        model,
    )
    assert truncated_stdout.truncated is True
    truncated_stderr = tools_module._command_result_outcome(
        _result(stderr="\n... output truncated ..."),
        model,
    )
    assert truncated_stderr.truncated is True
    timeout = tools_module._command_result_outcome(
        _result(ok=False, timed_out=True, error=None),
        model,
    )
    assert timeout.error_code == "timeout"
    assert timeout.error_message == "Command failed"
    failed = tools_module._command_result_outcome(
        _result(ok=False, timed_out=False, error="bad topsecret"),
        model,
    )
    assert failed.error_code == "command_failed"
    assert failed.error_message == "bad [redacted]"


def test_run_command_handler_validation_errors_redaction_and_success(monkeypatch):
    """run_command enforces allowlist, catalog lookup, arg validation and redaction."""
    runtime = ToolRuntime(config=_config(), allow_mutating=False)
    model = tools_module.RunCommandInput(command="not allowed")
    import asyncio

    result = asyncio.run(tools_module.invoke_tool(tools_module.RUN_COMMAND_TOOL, model, runtime))
    assert result["ok"] is False
    assert result["error"]["code"] == "not_allowed"

    monkeypatch.setattr(tools_module, "catalog_index", lambda: {})
    allowed_model = tools_module.RunCommandInput(command="dns whois")
    result = asyncio.run(tools_module.invoke_tool(tools_module.RUN_COMMAND_TOOL, allowed_model, runtime))
    assert result["error"]["code"] == "not_allowed"
    assert "Unknown catalogue command" in result["error"]["message"]

    entry = _entry(_param("secret", required=True), _param("target", required=True), command_id="dns whois")
    monkeypatch.setattr(tools_module, "catalog_index", lambda: {"dns whois": entry})
    bad_args = tools_module.RunCommandInput(command="dns whois", args={"target": "example.com", "bogus": 1})
    result = asyncio.run(tools_module.invoke_tool(tools_module.RUN_COMMAND_TOOL, bad_args, runtime))
    assert result["error"]["code"] == "invalid_arguments"
    assert "Unknown parameter" in result["error"]["message"]

    redact_entry = _entry(
        _param("target", required=True),
        _param("secret", required=True),
        command_id="dns whois",
    )
    monkeypatch.setattr(tools_module, "catalog_index", lambda: {"dns whois": redact_entry})

    async def _failing_runner(command: str, values: dict[str, Any], *, timeout: float) -> CommandResult:
        del command, values, timeout
        raise ValueError("bad topsecret")

    monkeypatch.setattr(tools_module, "run_command", _failing_runner)
    secret_model = tools_module.RunCommandInput(
        command="dns whois",
        args={"target": "example.com", "secret": "topsecret"},
    )
    result = asyncio.run(tools_module.invoke_tool(tools_module.RUN_COMMAND_TOOL, secret_model, runtime))
    assert result["error"]["code"] == "invalid_arguments"
    assert result["error"]["message"] == "bad [redacted]"

    calls: list[tuple[str, dict[str, Any], float]] = []

    async def _ok_runner(command: str, values: dict[str, Any], *, timeout: float) -> CommandResult:
        calls.append((command, values, timeout))
        return _result(data={"ok": True})

    monkeypatch.setattr(tools_module, "run_command", _ok_runner)
    ok_model = tools_module.RunCommandInput(command="dns whois", args={"target": "example.com", "secret": "x"})
    result = asyncio.run(tools_module.invoke_tool(tools_module.RUN_COMMAND_TOOL, ok_model, runtime))
    assert result["ok"] is True
    assert result["data"] == {"ok": True}
    assert calls[0][0] == "dns whois"
    assert calls[0][1]["target"] == "example.com"
    assert calls[0][1]["secret"] == "x"
    assert calls[0][2] == 30.0


def test_mutating_tool_gating_roles_and_outcomes(monkeypatch):
    """Mutating tools enforce opt-in, request role, model binding and redaction."""
    import asyncio

    spec = _spec("crypto_random")
    model = spec.input_model.model_validate({})
    disabled = ToolRuntime(config=_config(), allow_mutating=False)
    result = asyncio.run(tools_module.invoke_tool(spec, model, disabled))
    assert result["error"]["code"] == "not_allowed"
    with pytest.raises(tools_module.ToolCallError, match="disabled"):
        asyncio.run(tools_module._handle_mutating(spec, model, disabled))

    enabled = ToolRuntime(config=_config(), allow_mutating=True)
    with _bound_role("viewer"):
        result = asyncio.run(tools_module.invoke_tool(spec, model, enabled))
    assert mcp_tokens.current_role() is None
    assert result["error"]["code"] == "forbidden"

    no_command = tools_module.ToolSpec(
        name="no_command",
        description="broken",
        input_model=tools_module.RunCommandInput,
        mutating=True,
        command=None,
    )
    result = asyncio.run(tools_module.invoke_tool(no_command, model, enabled))
    assert result["error"]["code"] == "internal_error"

    calls: list[tuple[str, dict[str, Any], float]] = []

    async def _ok_runner(command: str, values: dict[str, Any], *, timeout: float) -> CommandResult:
        calls.append((command, values, timeout))
        return _result(data={"bytes": "abcd"})

    monkeypatch.setattr(tools_module, "run_command", _ok_runner)
    with _bound_role("operator"):
        result = asyncio.run(tools_module.invoke_tool(spec, model, enabled))
    assert mcp_tokens.current_role() is None
    assert result["ok"] is True
    assert result["data"] == {"bytes": "abcd"}
    assert calls[0][0] == "crypto random"
    assert calls[0][1] == model.model_dump(exclude_none=True)
    assert calls[0][2] == 30.0

    decrypt = _spec("crypto_decrypt")
    decrypt_model = decrypt.input_model.model_validate({"passphrase": "secretpass", "token": "payload"})

    async def _secret_error(command: str, values: dict[str, Any], *, timeout: float) -> CommandResult:
        del command, values, timeout
        raise ValueError("failed secretpass")

    monkeypatch.setattr(tools_module, "run_command", _secret_error)
    result = asyncio.run(tools_module.invoke_tool(decrypt, decrypt_model, enabled))
    assert result["error"]["code"] == "invalid_arguments"
    assert "secretpass" not in result["error"]["message"]
    assert "[redacted]" in result["error"]["message"]

    async def _failed_runner(command: str, values: dict[str, Any], *, timeout: float) -> CommandResult:
        del command, values, timeout
        return _result(ok=False, error="failed secretpass")

    monkeypatch.setattr(tools_module, "run_command", _failed_runner)
    result = asyncio.run(tools_module.invoke_tool(decrypt, decrypt_model, enabled))
    assert result["error"]["code"] == "command_failed"
    assert "secretpass" not in result["error"]["message"]


def test_domain_error_mapping_and_outcome_normalisation():
    """Domain errors map to stable codes and outcomes normalise consistently."""
    assert tools_module._domain_error_message([]) is None
    assert tools_module._domain_error_message([{"error": "one"}, {"ok": True}]) is None
    assert tools_module._domain_error_message([{"error": "one"}, {"error": "two"}]) == "one"
    assert tools_module._domain_error_message([{"error": "  "}]) is None
    assert tools_module._domain_error_message({"error": " bad "}) == "bad"
    assert tools_module._domain_error_message({"error": 5}) is None
    assert tools_module._item_error(type("Obj", (), {"error": "attr"})()) == "attr"

    assert tools_module._domain_error_code("Operation Timeout exceeded") == "timeout"
    assert tools_module._domain_error_code("timed out") == "timeout"
    assert tools_module._domain_error_code("connection refused") == "connection_refused"
    assert tools_module._domain_error_code("NXDOMAIN") == "not_found"
    assert tools_module._domain_error_code("no such host") == "not_found"
    assert tools_module._domain_error_code("does not exist") == "not_found"
    assert tools_module._domain_error_code("not found") == "not_found"
    assert tools_module._domain_error_code("No A records") == "not_found"
    assert tools_module._domain_error_code("some other issue") == "domain_error"

    normalised = tools_module._normalise_outcome(
        tools_module.ToolResult(data={"error": "refused"}),
    )
    assert normalised[1]["code"] == "connection_refused"
    normalised = tools_module._normalise_outcome(tools_module.ToolResult(data={"error": "timed out"}))
    assert normalised[1]["code"] == "timeout"
    normalised = tools_module._normalise_outcome(tools_module.ToolResult(data={"value": 1}))
    assert normalised == ({"value": 1}, None, False)
    normalised = tools_module._normalise_outcome(
        tools_module.ToolResult(data=None, error_code="timeout", error_message="slow", truncated=True),
    )
    assert normalised[1] == make_error("timeout", "slow")
    assert normalised[2] is True
    normalised = tools_module._normalise_outcome({"error": "No A records"})
    assert normalised[1]["code"] == "not_found"
    normalised = tools_module._normalise_outcome({"ok": True})
    assert normalised == ({"ok": True}, None, False)


def test_nested_dns_domain_errors_become_envelopes():
    """DNS resolve/check nested errors map to error envelopes when all queries fail."""
    import asyncio

    resolve_shape = [
        {
            "domain": "missing.example",
            "records": {
                "A": {"error": "Domain does not exist", "records": []},
                "AAAA": {"error": "Domain does not exist", "records": []},
            },
        },
    ]
    assert tools_module._domain_error_message(resolve_shape) == "Domain does not exist"
    mixed_shape = [
        {
            "domain": "example.com",
            "records": {
                "A": {"error": None, "records": ["93.184.216.34"]},
                "AAAA": {"error": "No records of requested type", "records": []},
            },
        },
    ]
    assert tools_module._domain_error_message(mixed_shape) is None
    check_shape = [{"domain": "missing.example", "records": {}, "errors": {"A": "Query timeout"}}]
    assert tools_module._domain_error_message(check_shape) == "Query timeout"
    partial_check = [{"domain": "example.com", "records": {"A": ["93.184.216.34"]}, "errors": {"AAAA": "No records"}}]
    assert tools_module._domain_error_message(partial_check) is None
    assert tools_module._domain_error_message([{"domain": "x", "records": {}, "errors": {"A": None}}]) is None
    assert tools_module._item_error(object()) is None

    class _Input(tools_module.McpInput):
        pass

    def _handler(_args: Any, _runtime: Any) -> Any:
        return resolve_shape

    spec = tools_module.ToolSpec(name="dns_demo", description="demo", input_model=_Input, handler=_handler)
    result = asyncio.run(tools_module.invoke_tool(spec, _Input(), ToolRuntime(config=_config())))
    assert result["ok"] is False
    assert result["error"]["code"] == "not_found"
    assert "Domain does not exist" in result["error"]["message"]


def test_invoke_tool_exception_mapping_and_unserialisable_result():
    """Unexpected failures and invalid results are mapped to error envelopes."""
    import asyncio

    runtime = ToolRuntime(config=_config(), allow_mutating=False)

    class _Input(tools_module.McpInput):
        pass

    def _make(handler: Any, *, name: str = "demo", mutating: bool = False) -> tools_module.ToolSpec:
        return tools_module.ToolSpec(
            name=name,
            description="demo",
            input_model=_Input,
            handler=handler,
            mutating=mutating,
        )

    async def _tool_error_handler(_args: Any, _runtime: Any) -> Any:
        raise tools_module.ToolCallError("invalid_arguments", "bad input")

    async def _envelope_error_handler(_args: Any, _runtime: Any) -> Any:
        raise EnvelopeValidationError("bad result")

    async def _timeout_handler(_args: Any, _runtime: Any) -> Any:
        raise OperationTimeoutError("too slow")

    async def _timeout_error_handler(_args: Any, _runtime: Any) -> Any:
        raise TimeoutError

    async     def _boom_handler(_args: Any, _runtime: Any) -> Any:
        raise RuntimeError("boom")

    def _value_error_handler(_args: Any, _runtime: Any) -> Any:
        raise ValueError("bad value")

    async def _invalid_handler(_args: Any, _runtime: Any) -> Any:
        return {"bad": object()}

    async def _async_ok(_args: Any, _runtime: Any) -> Any:
        return {"value": 1}

    cases = [
        (_tool_error_handler, "invalid_arguments"),
        (_envelope_error_handler, "invalid_result"),
        (_timeout_handler, "timeout"),
        (_timeout_error_handler, "timeout"),
        (_boom_handler, "internal_error"),
        (_value_error_handler, "invalid_arguments"),
        (_invalid_handler, "invalid_result"),
    ]
    for handler, expected_code in cases:
        result = asyncio.run(tools_module.invoke_tool(_make(handler), _Input(), runtime))
        assert result["ok"] is False
        assert result["error"]["code"] == expected_code
    ok_result = asyncio.run(tools_module.invoke_tool(_make(_async_ok), _Input(), runtime))
    assert ok_result["ok"] is True
    assert ok_result["data"] == {"value": 1}

    missing_handler = tools_module.ToolSpec(
        name="missing",
        description="missing",
        input_model=_Input,
    )
    result = asyncio.run(tools_module.invoke_tool(missing_handler, _Input(), runtime))
    assert result["error"]["code"] == "internal_error"

    def _sync_ok(_args: Any, _runtime: Any) -> Any:
        return {"value": 2}

    result = asyncio.run(tools_module.invoke_tool(_make(_sync_ok), _Input(), runtime))
    assert result["data"] == {"value": 2}

    with _bound_role("viewer"):
        result = asyncio.run(tools_module.invoke_tool(_make(_sync_ok), _Input(), runtime))
    assert mcp_tokens.current_role() is None
    assert result["ok"] is True
