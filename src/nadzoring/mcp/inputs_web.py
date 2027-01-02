"""Pydantic input models for HTTP, security, blocking, history and availability MCP tools."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import AfterValidator, Field

from nadzoring.mcp.validation import McpInput, TimedInput, validate_existing_file, validate_path_text

_TEXT_LIMIT = 4096
_DOMAIN_LIMIT = 253
_URL_LIMIT = 2048
_METHOD_LIMIT = 16
_DEFAULT_TLS_PORT = 443
_MAX_PORT = 65535
_MAX_EXPIRY_DAYS = 3650
_DEFAULT_THREADS = 20
_MAX_THREADS = 200
_MAX_HOURS = 8760
_DEFAULT_LIMIT = 50

NonEmpty = Annotated[str, Field(min_length=1, max_length=_TEXT_LIMIT)]
Target = Annotated[str, Field(min_length=1, max_length=_DOMAIN_LIMIT)]
Url = Annotated[str, Field(min_length=1, max_length=_URL_LIMIT)]
PathText = Annotated[str, AfterValidator(validate_path_text)]
ExistingFile = Annotated[str, AfterValidator(validate_existing_file)]


class HttpStatusInput(TimedInput):
    """Arguments for ``http_status``."""

    urls: list[Url] = Field(min_length=1, description="URLs to request.")
    method: str = Field(default="GET", min_length=1, max_length=_METHOD_LIMIT, pattern=r"^[A-Za-z]+$")
    no_redirects: bool = Field(default=False, description="Do not follow redirects.")
    no_verify: bool = Field(default=False, description="Disable TLS verification.")


class HttpHeadersInput(TimedInput):
    """Arguments for ``http_headers``."""

    urls: list[Url] = Field(min_length=1, description="URLs to inspect.")
    security: bool = Field(default=False, description="Analyse security headers instead of listing all headers.")
    no_verify: bool = Field(default=False, description="Disable TLS verification.")


class HttpMethodsInput(TimedInput):
    """Arguments for ``http_methods``."""

    urls: list[Url] = Field(min_length=1, description="URLs to probe.")
    no_verify: bool = Field(default=False, description="Disable TLS verification.")


class HttpTlsInput(TimedInput):
    """Arguments for ``http_tls``."""

    host: Target = Field(description="Hostname to audit.")
    port: int = Field(default=_DEFAULT_TLS_PORT, ge=1, le=_MAX_PORT, description="TLS port.")


class SecurityCheckSslInput(TimedInput):
    """Arguments for ``security_check_ssl``."""

    domains: list[Target] = Field(min_length=1, description="Domains to inspect.")
    days_before: int = Field(default=7, ge=0, le=_MAX_EXPIRY_DAYS, description="Expiry warning window in days.")
    no_verify: bool = Field(default=False, description="Disable certificate verification.")
    full: bool = Field(default=False, description="Return full certificate details.")


class SecurityCheckHeadersInput(TimedInput):
    """Arguments for ``security_check_headers``."""

    urls: list[Url] = Field(min_length=1, description="URLs to inspect.")
    no_verify: bool = Field(default=False, description="Disable TLS verification.")


class SecurityCheckEmailInput(McpInput):
    """Arguments for ``security_check_email``."""

    domains: list[Target] = Field(min_length=1, description="Domains to validate.")


class SecuritySubdomainsInput(TimedInput):
    """Arguments for ``security_subdomains``."""

    domain: Target = Field(description="Root domain.")
    wordlist: ExistingFile | None = Field(default=None, description="Optional custom wordlist file.")
    threads: int = Field(default=_DEFAULT_THREADS, ge=1, le=_MAX_THREADS, description="Concurrent DNS workers.")
    no_bruteforce: bool = Field(default=False, description="Use certificate transparency logs only.")


class BlockCheckInput(TimedInput):
    """Arguments for ``block_check``."""

    targets: list[Target] = Field(
        min_length=1,
        description="Targets to diagnose concurrently within the timeout budget.",
    )
    port: int | None = Field(default=None, ge=1, le=_MAX_PORT, description="Override target TCP port.")
    no_http: bool = Field(default=False, description="Skip the HTTP block-page probe.")
    no_quic: bool = Field(default=False, description="Skip the QUIC probe.")
    check_registry_layer: bool = Field(default=False, description="Query the public registry mirror.")
    control_resolvers: list[NonEmpty] | None = Field(default=None, description="Control resolver IPs.")
    no_doh: bool = Field(default=False, description="Disable DNS-over-HTTPS control.")
    sni_control: NonEmpty | None = Field(default=None, description="Neutral SNI for TLS control.")
    summary_only: bool = Field(default=False, description="Return summary rows only.")


class BlockStatusInput(TimedInput):
    """Arguments for ``block_status``."""

    targets: list[Target] = Field(
        min_length=1,
        description="Targets to diagnose concurrently within the timeout budget.",
    )
    port: int | None = Field(default=None, ge=1, le=_MAX_PORT, description="Override target TCP port.")
    check_registry_layer: bool = Field(default=False, description="Query the public registry mirror.")
    control_resolvers: list[NonEmpty] | None = Field(default=None, description="Control resolver IPs.")


class HistoryShowInput(McpInput):
    """Arguments for ``history_show``."""

    file: PathText | None = Field(default=None, description="History JSONL path override.")
    hours: float | None = Field(default=None, gt=0, le=_MAX_HOURS, description="Look-back window in hours.")
    kind: NonEmpty | None = Field(default=None, description="Observation kind filter.")
    target: NonEmpty | None = Field(default=None, description="Exact target filter.")
    limit: int = Field(default=_DEFAULT_LIMIT, ge=1, le=1000, description="Maximum records to return.")


class HistorySummaryInput(McpInput):
    """Arguments for ``history_summary``."""

    file: PathText | None = Field(default=None, description="History JSONL path override.")
    hours: float | None = Field(default=None, gt=0, le=_MAX_HOURS, description="Look-back window in hours.")
    kind: NonEmpty | None = Field(default=None, description="Observation kind filter.")
    target: NonEmpty | None = Field(default=None, description="Exact target filter.")


class HistoryTrendInput(McpInput):
    """Arguments for ``history_trend``."""

    file: PathText | None = Field(default=None, description="History JSONL path override.")
    hours: float | None = Field(default=None, gt=0, le=_MAX_HOURS, description="Look-back window in hours.")
    kind: NonEmpty | None = Field(default=None, description="Observation kind filter.")
    target: NonEmpty | None = Field(default=None, description="Exact target filter.")
    metric: Literal["latency", "success"] = Field(default="latency", description="Metric to compare.")


class IsitupIsDownInput(TimedInput):
    """Arguments for ``isitup_is_down``."""

    targets: list[Url | Target] = Field(min_length=1, description="URLs or domains to check.")
    hours: float = Field(default=24.0, gt=0, le=_MAX_HOURS, description="Uptime look-back window.")
    history_file: PathText | None = Field(default=None, description="History JSONL path override.")
    no_history: bool = Field(default=False, description="Do not read local history.")
