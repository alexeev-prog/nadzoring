"""Pydantic input models for DNS and network-base MCP tools."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field, field_validator

from nadzoring.mcp.port_spec import parse_port_spec
from nadzoring.mcp.validation import McpInput, TimedInput

_TEXT_LIMIT = 4096
_DOMAIN_LIMIT = 253
_URL_LIMIT = 2048
_DEFAULT_SCAN_WORKERS = 50
_MAX_SCAN_WORKERS = 500
_DEFAULT_TCP_PORT = 443
_MAX_PORT = 65535
_DEFAULT_MAX_HOPS = 30
_MAX_HOPS = 64
_DEFAULT_PER_HOP_TIMEOUT = 2.0

NonEmpty = Annotated[str, Field(min_length=1, max_length=_TEXT_LIMIT)]
Target = Annotated[str, Field(min_length=1, max_length=_DOMAIN_LIMIT)]
Url = Annotated[str, Field(min_length=1, max_length=_URL_LIMIT)]
RecordType = Literal["A", "AAAA", "CNAME", "MX", "NS", "TXT", "ALL"]


class DnsResolveInput(TimedInput):
    """Arguments for ``dns_resolve``."""

    domains: list[Target] = Field(min_length=1, description="Domains to resolve.")
    record_types: list[RecordType] = Field(default=["A"], min_length=1, description="DNS record types to query.")
    nameserver: NonEmpty | None = Field(default=None, description="Optional nameserver IP.")
    show_ttl: bool = Field(default=False, description="Include TTL values.")


class DnsReverseInput(McpInput):
    """Arguments for ``dns_reverse``."""

    ip_addresses: list[NonEmpty] = Field(min_length=1, description="IP addresses to reverse-resolve.")
    nameserver: NonEmpty | None = Field(default=None, description="Optional nameserver IP.")


class DnsCheckInput(TimedInput):
    """Arguments for ``dns_check``."""

    domains: list[Target] = Field(min_length=1, description="Domains to check.")
    record_types: list[RecordType] = Field(
        default=["ALL"],
        min_length=1,
        description="Record types to validate.",
    )
    nameserver: NonEmpty | None = Field(default=None, description="Optional nameserver IP.")


class DnsTraceInput(TimedInput):
    """Arguments for ``dns_trace``."""

    domain: Target = Field(description="Domain whose delegation chain to trace.")
    nameserver: NonEmpty | None = Field(default=None, description="Starting nameserver IP.")


class NetworkBasePingInput(McpInput):
    """Arguments for ``network_base_ping``."""

    addresses: list[NonEmpty] = Field(min_length=1, description="Hostnames or IP addresses to ping.")


class NetworkBaseHttpPingInput(TimedInput):
    """Arguments for ``network_base_http_ping``."""

    urls: list[Url] = Field(min_length=1, description="URLs to probe.")
    no_ssl_verify: bool = Field(default=False, description="Disable TLS certificate verification.")
    no_redirects: bool = Field(default=False, description="Do not follow redirects.")
    show_headers: bool = Field(default=False, description="Include response headers.")


class NetworkBasePortScanInput(TimedInput):
    """Arguments for ``network_base_port_scan``."""

    targets: list[Target] = Field(min_length=1, description="Target hosts.")
    mode: Literal["fast", "full", "custom"] = Field(default="fast", description="Scan mode.")
    ports: NonEmpty | None = Field(default=None, description="Custom ports or ranges such as 22,80 or 1-1024.")
    protocol: Literal["tcp", "udp"] = Field(default="tcp", description="Transport protocol.")
    workers: int = Field(default=_DEFAULT_SCAN_WORKERS, ge=1, le=_MAX_SCAN_WORKERS, description="Concurrent workers.")
    show_closed: bool = Field(default=False, description="Include closed ports.")
    no_banner: bool = Field(default=False, description="Disable banner grabbing.")

    @field_validator("ports")
    @classmethod
    def _validate_ports(cls, value: str | None) -> str | None:
        """Validate custom port list syntax before execution."""
        if value is not None:
            parse_port_spec("custom", value)
        return value


class NetworkBaseTcpPingInput(TimedInput):
    """Arguments for ``network_base_tcp_ping``."""

    hosts: list[Target] = Field(min_length=1, description="Hosts to probe.")
    port: int = Field(default=_DEFAULT_TCP_PORT, ge=1, le=_MAX_PORT, description="TCP port.")
    samples: int = Field(default=4, ge=1, le=100, description="Connection samples.")


class NetworkBaseTracerouteInput(TimedInput):
    """Arguments for ``network_base_traceroute``."""

    targets: list[Target] = Field(min_length=1, description="Target hosts.")
    max_hops: int = Field(default=_DEFAULT_MAX_HOPS, ge=1, le=_MAX_HOPS, description="Maximum hops.")
    per_hop_timeout: float = Field(
        default=_DEFAULT_PER_HOP_TIMEOUT,
        gt=0,
        le=60,
        description="Per-hop timeout in seconds.",
    )


class NetworkBaseConnectionsInput(McpInput):
    """Arguments for ``network_base_connections``."""

    protocol: Literal["tcp", "udp", "all"] = Field(default="all", description="Protocol filter.")
    state_filter: NonEmpty | None = Field(default=None, description="Connection state substring filter.")
    no_process: bool = Field(default=False, description="Omit process information.")


class NetworkBaseInterfaceInput(McpInput):
    """Arguments for ``network_base_interface``."""


class NetworkBaseDomainInfoInput(McpInput):
    """Arguments for ``network_base_domain_info``."""

    domains: list[Target] = Field(min_length=1, description="Domains to inspect.")
