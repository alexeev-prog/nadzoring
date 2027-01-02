"""Curated MCP tool registry, execution and result mapping."""

from __future__ import annotations

import inspect
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import lru_cache
from time import perf_counter
from types import MappingProxyType
from typing import Any, cast

from pydantic import BaseModel, Field

from nadzoring.mcp import adapters_core, adapters_web
from nadzoring.mcp.allowlist import READ_ONLY_COMMAND_SET, validate_run_command_values
from nadzoring.mcp.inputs_dns_network import (
    DnsCheckInput,
    DnsResolveInput,
    DnsReverseInput,
    DnsTraceInput,
    NetworkBaseConnectionsInput,
    NetworkBaseDomainInfoInput,
    NetworkBaseHttpPingInput,
    NetworkBaseInterfaceInput,
    NetworkBasePingInput,
    NetworkBasePortScanInput,
    NetworkBaseTcpPingInput,
    NetworkBaseTracerouteInput,
)
from nadzoring.mcp.inputs_web import (
    BlockCheckInput,
    BlockStatusInput,
    HistoryShowInput,
    HistorySummaryInput,
    HistoryTrendInput,
    HttpHeadersInput,
    HttpMethodsInput,
    HttpStatusInput,
    HttpTlsInput,
    IsitupIsDownInput,
    SecurityCheckEmailInput,
    SecurityCheckHeadersInput,
    SecurityCheckSslInput,
    SecuritySubdomainsInput,
)
from nadzoring.mcp.runtime import ToolRuntime
from nadzoring.mcp.tokens import current_role, role_allows_mutating
from nadzoring.mcp.validation import (
    EnvelopeValidationError,
    McpInput,
    build_envelope,
    catalog_input_model,
    make_error,
)
from nadzoring.utils.timeout import OperationTimeoutError
from nadzoring.web.catalog import catalog_index
from nadzoring.web.runner import CommandResult, run_command

_READ_ANNOTATIONS: Mapping[str, bool] = MappingProxyType({
    "readOnlyHint": True,
    "destructiveHint": False,
    "openWorldHint": True,
})
_LOCAL_ANNOTATIONS: Mapping[str, bool] = MappingProxyType({
    "readOnlyHint": True,
    "destructiveHint": False,
    "openWorldHint": False,
})
_MUTATING_ANNOTATIONS: Mapping[str, bool] = MappingProxyType({
    "readOnlyHint": False,
    "destructiveHint": True,
    "openWorldHint": True,
})
_SECRET_FIELDS: frozenset[str] = frozenset(("passphrase", "token", "private_key", "signature", "secret"))
_TRUNCATION_MARKER: str = "\n... output truncated ..."
_MAX_COMMAND_LENGTH: int = 128
_MUTATING_DEFINITIONS: tuple[tuple[str, str, str], ...] = (
    ("crypto_encrypt", "crypto encrypt", "Encrypt text, a file or stdin with an authenticated symmetric cipher."),
    ("crypto_decrypt", "crypto decrypt", "Decrypt a symmetric token."),
    ("crypto_asym_encrypt", "crypto asym-encrypt", "Encrypt data with hybrid RSA-OAEP and AES-256-GCM."),
    ("crypto_asym_decrypt", "crypto asym-decrypt", "Decrypt a hybrid asymmetric token with an RSA private key."),
    ("crypto_sign", "crypto sign", "Sign data with RSA-PSS, ECDSA or EdDSA."),
    ("crypto_verify", "crypto verify", "Verify a base64 signature against data and a public key."),
    ("crypto_keygen", "crypto keygen", "Generate an RSA, EC, Ed25519 or Ed448 key pair."),
    ("crypto_cert_create", "crypto cert-create", "Create a self-signed X.509 certificate."),
    ("crypto_ssh_keygen", "crypto ssh-keygen", "Generate an OpenSSH-formatted key pair."),
    ("crypto_random", "crypto random", "Generate cryptographically secure random bytes."),
    ("config_init", "config init", "Write a commented nadzoring.toml configuration template."),
    ("pipeline_init", "pipeline init", "Write a sample portable pipeline configuration file."),
    ("pipeline_validate", "pipeline validate", "Validate a pipeline configuration file."),
    ("pipeline_import", "pipeline import", "Import a portable pipeline file into the dashboard store."),
    ("pipeline_run", "pipeline run", "Execute a pipeline configuration file."),
    ("pipeline_export", "pipeline export", "Export a stored or file pipeline to a portable file."),
    ("pipeline_convert", "pipeline convert", "Convert a pipeline to GitHub Actions or GitLab CI/CD YAML."),
)
MUTATING_TOOL_NAMES: frozenset[str] = frozenset(name for name, _command, _description in _MUTATING_DEFINITIONS)


class ToolCallError(Exception):
    """Expected tool failure mapped to an error envelope."""

    def __init__(self, code: str, message: str) -> None:
        """Store the stable error code and human-readable message."""
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ToolResult:
    """Handler outcome carrying optional error metadata."""

    data: Any = None
    error_code: str | None = None
    error_message: str = ""
    truncated: bool = False


@dataclass(frozen=True)
class ToolSpec:
    """Metadata and handler for one MCP tool."""

    name: str
    description: str
    input_model: type[McpInput]
    handler: Callable[[Any, ToolRuntime], Any] | None = None
    command: str | None = None
    annotations: Mapping[str, bool] = _READ_ANNOTATIONS
    mutating: bool = False
    open_world: bool = True


class RunCommandInput(McpInput):
    """Arguments for the guarded ``run_command`` escape hatch."""

    command: str = Field(
        min_length=1,
        max_length=_MAX_COMMAND_LENGTH,
        description="Allowlisted read-only catalogue id such as 'dns whois' or 'networking ip-info'.",
    )
    args: dict[str, Any] | None = Field(
        default=None,
        description="Arguments keyed by catalogue parameter names.",
    )


def _curated_spec(
    name: str,
    description: str,
    input_model: type[McpInput],
    handler: Callable[[Any, ToolRuntime], Any],
    *,
    local: bool = False,
) -> ToolSpec:
    """Create a read-only curated tool spec."""
    annotations = _LOCAL_ANNOTATIONS if local else _READ_ANNOTATIONS
    return ToolSpec(
        name=name,
        description=description,
        input_model=input_model,
        handler=handler,
        annotations=annotations,
        open_world=not local,
    )


CURATED_TOOL_SPECS: tuple[ToolSpec, ...] = (
    _curated_spec(
        "dns_resolve", "Resolve DNS records for one or more domains.", DnsResolveInput, adapters_core.dns_resolve
    ),
    _curated_spec(
        "dns_reverse", "Reverse-resolve IP addresses to PTR hostnames.", DnsReverseInput, adapters_core.dns_reverse
    ),
    _curated_spec("dns_check", "Run detailed DNS validation for domains.", DnsCheckInput, adapters_core.dns_check),
    _curated_spec("dns_trace", "Trace the DNS delegation chain for a domain.", DnsTraceInput, adapters_core.dns_trace),
    _curated_spec(
        "network_base_ping",
        "Check ICMP reachability for addresses.",
        NetworkBasePingInput,
        adapters_core.network_base_ping,
    ),
    _curated_spec(
        "network_base_http_ping",
        "Measure HTTP timing and status for URLs.",
        NetworkBaseHttpPingInput,
        adapters_core.network_base_http_ping,
    ),
    _curated_spec(
        "network_base_port_scan",
        "Scan TCP or UDP ports on targets.",
        NetworkBasePortScanInput,
        adapters_core.network_base_port_scan,
    ),
    _curated_spec(
        "network_base_tcp_ping",
        "Measure TCP connect latency and loss.",
        NetworkBaseTcpPingInput,
        adapters_core.network_base_tcp_ping,
    ),
    _curated_spec(
        "network_base_traceroute",
        "Trace the network path to targets.",
        NetworkBaseTracerouteInput,
        adapters_core.network_base_traceroute,
    ),
    _curated_spec(
        "network_base_connections",
        "List active local TCP/UDP connections.",
        NetworkBaseConnectionsInput,
        adapters_core.network_base_connections,
        local=True,
    ),
    _curated_spec(
        "network_base_interface",
        "List local network interfaces.",
        NetworkBaseInterfaceInput,
        adapters_core.network_base_interface,
        local=True,
    ),
    _curated_spec(
        "network_base_domain_info",
        "Collect WHOIS, DNS and geolocation info for domains.",
        NetworkBaseDomainInfoInput,
        adapters_core.network_base_domain_info,
    ),
    _curated_spec(
        "http_status",
        "Fetch URLs and report status, timing and redirects.",
        HttpStatusInput,
        adapters_web.http_status_tool,
    ),
    _curated_spec(
        "http_headers",
        "List HTTP headers or analyse security headers.",
        HttpHeadersInput,
        adapters_web.http_headers_tool,
    ),
    _curated_spec(
        "http_methods",
        "Probe OPTIONS/HEAD/GET and report advertised methods.",
        HttpMethodsInput,
        adapters_web.http_methods_tool,
    ),
    _curated_spec(
        "http_tls", "Audit TLS version, cipher and certificate policy.", HttpTlsInput, adapters_web.http_tls_tool
    ),
    _curated_spec(
        "security_check_ssl",
        "Inspect SSL/TLS certificates for domains.",
        SecurityCheckSslInput,
        adapters_web.security_check_ssl,
    ),
    _curated_spec(
        "security_check_headers",
        "Analyse HTTP security headers for URLs.",
        SecurityCheckHeadersInput,
        adapters_web.security_check_headers,
    ),
    _curated_spec(
        "security_check_email",
        "Validate SPF, DKIM and DMARC records for domains.",
        SecurityCheckEmailInput,
        adapters_web.security_check_email,
    ),
    _curated_spec(
        "security_subdomains",
        "Discover subdomains via CT logs and optional brute-force.",
        SecuritySubdomainsInput,
        adapters_web.security_subdomains,
    ),
    _curated_spec(
        "block_check",
        "Run layered blocking diagnostics concurrently for targets within the timeout budget.",
        BlockCheckInput,
        adapters_web.block_check,
    ),
    _curated_spec(
        "block_status",
        "Return one-line blocking verdicts concurrently for targets within the timeout budget.",
        BlockStatusInput,
        adapters_web.block_status,
    ),
    _curated_spec(
        "history_show", "Show recent stored observations.", HistoryShowInput, adapters_web.history_show, local=True
    ),
    _curated_spec(
        "history_summary",
        "Aggregate stored observations per target.",
        HistorySummaryInput,
        adapters_web.history_summary_tool,
        local=True,
    ),
    _curated_spec(
        "history_trend",
        "Compare first and last values per target.",
        HistoryTrendInput,
        adapters_web.history_trend_tool,
        local=True,
    ),
    _curated_spec(
        "isitup_is_down",
        "Check availability and existing uptime history.",
        IsitupIsDownInput,
        adapters_web.isitup_is_down,
    ),
)
CURATED_TOOL_NAMES: frozenset[str] = frozenset(spec.name for spec in CURATED_TOOL_SPECS)
RUN_COMMAND_TOOL = ToolSpec(
    name="run_command",
    description=(
        "Execute an allowlisted read-only Nadzoring CLI command with catalogue-validated arguments. "
        "Mutating, long-running and hidden parameters are rejected."
    ),
    input_model=RunCommandInput,
    annotations=_READ_ANNOTATIONS,
    open_world=True,
)


@lru_cache(maxsize=1)
def mutating_tool_specs() -> tuple[ToolSpec, ...]:
    """Build gated mutating tool specs from the live CLI catalog."""
    return tuple(
        ToolSpec(
            name=name,
            description=description,
            input_model=catalog_input_model(command_id),
            command=command_id,
            annotations=_MUTATING_ANNOTATIONS,
            mutating=True,
            open_world=True,
        )
        for name, command_id, description in _MUTATING_DEFINITIONS
    )


def available_tool_specs(*, allow_mutating: bool) -> tuple[ToolSpec, ...]:
    """Return exposed tool specs for the configured safety mode.

    Args:
        allow_mutating: Whether gated mutating tool specs are included.

    Returns:
        Curated read-only tools, the guarded ``run_command`` tool and optional mutating tools.
    """
    tools = (*CURATED_TOOL_SPECS, RUN_COMMAND_TOOL)
    return (*tools, *mutating_tool_specs()) if allow_mutating else tools


def tool_catalog(*, allow_mutating: bool = False) -> list[dict[str, Any]]:
    """Return JSON-serialisable metadata for exposed tools.

    Args:
        allow_mutating: Whether gated mutating tools are included.

    Returns:
        List of tool metadata with schemas, annotations and mutating flags.
    """
    return [
        {
            "name": spec.name,
            "description": spec.description,
            "input_schema": spec.input_model.model_json_schema(),
            "annotations": dict(spec.annotations),
            "mutating": spec.mutating,
        }
        for spec in available_tool_specs(allow_mutating=allow_mutating)
    ]


def _secret_values(model: BaseModel) -> list[str]:
    """Collect secret argument values for redaction."""
    values: list[str] = []
    for name in _SECRET_FIELDS:
        value = getattr(model, name, None)
        if isinstance(value, str) and len(value) >= 4:
            values.append(value)
    args = getattr(model, "args", None)
    if isinstance(args, Mapping):
        for key, value in args.items():
            if key in _SECRET_FIELDS and isinstance(value, str) and len(value) >= 4:
                values.append(value)
    return values


def _redact_secrets(message: str, model: BaseModel) -> str:
    """Replace secret argument values inside an error message."""
    redacted = message
    for value in _secret_values(model):
        redacted = redacted.replace(value, "[redacted]")
    return redacted


def _command_result_outcome(result: CommandResult, model: BaseModel) -> ToolResult:
    """Map a runner result to a tool outcome envelope payload."""
    truncated = _TRUNCATION_MARKER in result.stdout or _TRUNCATION_MARKER in result.stderr
    data = result.data
    if data is None:
        data = {"stdout": result.stdout}
    if result.ok:
        return ToolResult(data=data, truncated=truncated)
    code = "timeout" if result.timed_out else "command_failed"
    message = _redact_secrets(result.error or "Command failed", model)
    return ToolResult(data=data, error_code=code, error_message=message, truncated=truncated)


async def _handle_run_command(model: RunCommandInput, runtime: ToolRuntime) -> ToolResult:
    """Validate and execute an allowlisted command through the web runner."""
    command = model.command.strip()
    if command not in READ_ONLY_COMMAND_SET:
        raise ToolCallError("not_allowed", f"Command is not exposed through run_command: {command}")
    entry = catalog_index().get(command)
    if entry is None:
        raise ToolCallError("not_allowed", f"Unknown catalogue command: {command}")
    try:
        values = validate_run_command_values(entry, model.args)
        result = await run_command(command, values, timeout=runtime.config.timeout)
    except (TypeError, ValueError) as exc:
        raise ToolCallError("invalid_arguments", _redact_secrets(str(exc), model)) from exc
    return _command_result_outcome(result, model)


async def _handle_mutating(spec: ToolSpec, model: BaseModel, runtime: ToolRuntime) -> ToolResult:
    """Execute a gated mutating CLI tool through the web runner."""
    if not runtime.allow_mutating:
        raise ToolCallError("not_allowed", f"{spec.name} is disabled; enable --allow-write or [mcp].allow_mutating")
    command = spec.command
    if command is None:
        raise ToolCallError("internal_error", f"Tool {spec.name} has no command binding")
    values = model.model_dump(exclude_none=True)
    try:
        result = await run_command(command, values, timeout=runtime.config.timeout)
    except (TypeError, ValueError) as exc:
        raise ToolCallError("invalid_arguments", _redact_secrets(str(exc), model)) from exc
    return _command_result_outcome(result, model)


def _records_domain_error(records: Any) -> str | None:
    """Return the shared error when every DNS record query failed."""
    if not isinstance(records, Mapping) or not records:
        return None
    results = [entry for entry in records.values() if isinstance(entry, Mapping) and "error" in entry]
    errors = [_item_error(entry) for entry in results]
    if results and all(error is not None for error in errors):
        return errors[0]
    return None


def _errors_map_domain_error(item: Mapping[str, Any], records: Any) -> str | None:
    """Return an error from a detailed DNS check result without records."""
    errors_map = item.get("errors")
    if not isinstance(errors_map, Mapping) or not errors_map:
        return None
    has_records = isinstance(records, Mapping) and any(
        isinstance(entry, list) and bool(entry) for entry in records.values()
    )
    if has_records:
        return None
    for error_value in errors_map.values():
        if isinstance(error_value, str) and error_value.strip():
            return error_value.strip()
    return None


def _nested_domain_error(item: Mapping[str, Any]) -> str | None:
    """Extract an error from nested DNS resolve and detailed check results."""
    records = item.get("records")
    return _records_domain_error(records) or _errors_map_domain_error(item, records)


def _item_error(item: Any) -> str | None:
    """Extract an error message from a mapping or object item."""
    raw = item.get("error") if isinstance(item, Mapping) else getattr(item, "error", None)
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    if isinstance(item, Mapping):
        return _nested_domain_error(item)
    return None


def _domain_error_message(data: Any) -> str | None:
    """Return a domain error when the result is failed or all failed."""
    if isinstance(data, list):
        if not data:
            return None
        errors = [_item_error(item) for item in data]
        if any(error is None for error in errors):
            return None
        return errors[0]
    return _item_error(data)


def _domain_error_code(message: str) -> str:
    """Map a domain error message to a stable error code."""
    lowered = message.lower()
    if "timeout" in lowered or "timed out" in lowered:
        return "timeout"
    if "refused" in lowered:
        return "connection_refused"
    if "not found" in lowered or "no such host" in lowered or "nxdomain" in lowered or "does not exist" in lowered:
        return "not_found"
    if lowered.startswith("no ") and "record" in lowered:
        return "not_found"
    return "domain_error"


def _normalise_outcome(outcome: Any) -> tuple[Any, dict[str, str] | None, bool]:
    """Convert a handler outcome into data, optional error and truncation flag."""
    if isinstance(outcome, ToolResult):
        if outcome.error_code is not None:
            return (
                outcome.data,
                make_error(outcome.error_code, outcome.error_message),
                outcome.truncated,
            )
        message = _domain_error_message(outcome.data)
        error = make_error(_domain_error_code(message), message) if message else None
        return outcome.data, error, outcome.truncated
    message = _domain_error_message(outcome)
    error = make_error(_domain_error_code(message), message) if message else None
    return outcome, error, False


def _check_mutating_access(spec: ToolSpec, runtime: ToolRuntime) -> None:
    """Enforce mutating gating and request role before execution."""
    if spec.mutating:
        if not runtime.allow_mutating:
            raise ToolCallError("not_allowed", f"{spec.name} is disabled; enable --allow-write or [mcp].allow_mutating")
        role = current_role()
        if role is not None and not role_allows_mutating(role):
            raise ToolCallError("forbidden", f"Role '{role}' cannot call mutating tool {spec.name}")


async def _call_handler(spec: ToolSpec, args: McpInput, runtime: ToolRuntime) -> Any:
    """Invoke the concrete handler for a tool spec."""
    if spec.mutating:
        return await _handle_mutating(spec, args, runtime)
    if spec.handler is None:
        raise ToolCallError("internal_error", f"Tool {spec.name} has no handler")
    outcome = spec.handler(args, runtime)
    return await outcome if inspect.isawaitable(outcome) else outcome


async def _dispatch_tool(spec: ToolSpec, args: McpInput, runtime: ToolRuntime) -> Any:
    """Route a tool call to the guarded run_command or the spec handler."""
    if spec.name == RUN_COMMAND_TOOL.name and spec.handler is None:
        return await _handle_run_command(cast(RunCommandInput, args), runtime)
    return await _call_handler(spec, args, runtime)


def _exception_error(exc: Exception, model: BaseModel) -> dict[str, str]:
    """Map an execution exception to a stable MCP error envelope."""
    if isinstance(exc, ToolCallError):
        return make_error(exc.code, exc.message)
    if isinstance(exc, EnvelopeValidationError):
        return make_error("invalid_result", str(exc))
    if isinstance(exc, OperationTimeoutError | TimeoutError):
        return make_error("timeout", str(exc) or "Operation timed out")
    if isinstance(exc, ValueError):
        return make_error("invalid_arguments", _redact_secrets(str(exc) or "Invalid arguments", model))
    return make_error("internal_error", "Tool execution failed")


async def invoke_tool(spec: ToolSpec, args: McpInput, runtime: ToolRuntime) -> dict[str, Any]:
    """Execute one tool and return a validated result envelope.

    Args:
        spec: Tool metadata and handler.
        args: Validated tool input model.
        runtime: Shared configuration for timeouts, exposure and token storage.

    Returns:
        Bounded envelope mapping ``{ok, data, error, meta}`` with stable error codes.
    """
    start = perf_counter()
    data: Any = None
    error: dict[str, str] | None = None
    truncated = False
    try:
        _check_mutating_access(spec, runtime)
        outcome = await _dispatch_tool(spec, args, runtime)
        data, error, truncated = _normalise_outcome(outcome)
    except Exception as exc:
        error = _exception_error(exc, args)
    duration_ms = (perf_counter() - start) * 1000
    try:
        return build_envelope(spec.name, data, duration_ms=duration_ms, error=error, truncated=truncated)
    except EnvelopeValidationError:
        fallback = make_error("invalid_result", "Tool result could not be serialised")
        return build_envelope(spec.name, None, duration_ms=duration_ms, error=fallback)
