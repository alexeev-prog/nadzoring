"""Shared types for RKN blocking diagnostics.

The module intentionally contains no policy logic.  Every network probe
returns a structured report with an explicit ``status`` and ``reason`` so
that callers can distinguish observed evidence from guesses.
"""

from typing import Literal, TypedDict

type LayerStatus = Literal["ok", "blocked", "suspicious", "listed", "inconclusive", "skipped", "error"]
"""Outcome of a single diagnostic layer."""

type Confidence = Literal["high", "medium", "low"]
"""Confidence attached to an inference derived from a probe."""

type Verdict = Literal[
    "not_blocked",
    "network_down",
    "dns_blocked",
    "dns_sinkholed",
    "dns_divergent",
    "ip_blocked",
    "tls_sni_blocked",
    "tls_intercepted",
    "tls_failed",
    "http_blockpage",
    "http_legal_block",
    "quic_blocked",
    "registry_listed",
    "partial_block",
    "inconclusive",
    "error",
]
"""High-level diagnosis produced by the orchestrator."""

type LayerName = Literal["network", "dns", "tcp", "tls", "http", "quic", "registry", "provider"]
"""Names of the diagnostic layers."""


class LayerReport(TypedDict):
    """One line of the layered report.

    Attributes:
        layer: Diagnostic layer that produced the observation.
        status: Layer outcome.
        reason: Stable machine-readable reason token.
        detail: Human-readable evidence summary.
        error: Error text for failed probes, otherwise ``None``.
        confidence: How strongly the evidence supports the status.
        duration_ms: Wall-clock duration of the layer probe in milliseconds.
    """

    layer: LayerName
    status: LayerStatus
    reason: str
    detail: str
    error: str | None
    confidence: Confidence
    duration_ms: float | None


class DnsProbe(TypedDict):
    """Result of resolving a name through one DNS path.

    Attributes:
        source: Resolver description (``system``, ``udp:1.1.1.1``, ``doh``).
        records: Resolved A/AAAA addresses.
        status: ``ok``, ``nxdomain``, ``no_records``, ``timeout`` or ``error``.
        error: Error text when the lookup failed.
        duration_ms: Lookup duration in milliseconds.
    """

    source: str
    records: list[str]
    status: str
    error: str | None
    duration_ms: float | None


class DnsCheckReport(TypedDict):
    """Layered DNS filtering report."""

    layer: LayerReport
    domain: str
    system: DnsProbe
    control: DnsProbe
    doh: DnsProbe
    sinkhole_ips: list[str]
    shared_ips: list[str]
    transport_ips: list[str]


class TcpAttempt(TypedDict):
    """Single TCP connection attempt."""

    address: str
    port: int
    status: str
    duration_ms: float | None
    error: str | None


class TcpCheckReport(TypedDict):
    """Layered TCP reachability report."""

    layer: LayerReport
    target: str
    port: int
    addresses: list[str]
    attempts: list[TcpAttempt]


class TlsAttempt(TypedDict):
    """Single TLS handshake attempt.

    Attributes:
        address: IP address that was contacted.
        port: TCP port.
        sni: Server name sent in ClientHello, or ``None`` when SNI was omitted.
        status: ``ok``, ``reset``, ``timeout``, ``alert``, ``eof``,
            ``tcp_error`` or ``error``.
        tls_version: Negotiated TLS version on success.
        cipher: Negotiated cipher suite on success.
        certificate: Parsed peer certificate summary.
        duration_ms: Handshake duration in milliseconds.
        error: Error text when the handshake failed.
    """

    address: str
    port: int
    sni: str | None
    status: str
    tls_version: str | None
    cipher: str | None
    certificate: dict[str, str] | None
    duration_ms: float | None
    error: str | None


class TlsCheckReport(TypedDict):
    """Layered TLS/SNI report.

    ``without_sni`` contains control handshakes to the same address with
    SNI omitted.  A successful control handshake combined with a reset or
    timeout on the real SNI is the canonical DPI-on-SNI signature.
    """

    layer: LayerReport
    target: str
    port: int
    with_sni: list[TlsAttempt]
    without_sni: list[TlsAttempt]
    certificate_mismatch: bool


class HttpAttempt(TypedDict):
    """Single HTTP probe result."""

    url: str
    status: str
    status_code: int | None
    final_url: str | None
    block_page: bool
    markers: list[str]
    server: str | None
    content_type: str | None
    body_preview: str
    duration_ms: float | None
    error: str | None


class HttpCheckReport(TypedDict):
    """Layered HTTP report covering HTTPS and plain HTTP."""

    layer: LayerReport
    target: str
    https: HttpAttempt
    http: HttpAttempt


class QuicAttempt(TypedDict):
    """Single QUIC/UDP-443 probe result."""

    address: str
    port: int
    status: str
    duration_ms: float | None
    error: str | None


class QuicCheckReport(TypedDict):
    """Layered QUIC reachability report."""

    layer: LayerReport
    target: str
    port: int
    attempts: list[QuicAttempt]


class ProviderInfo(TypedDict):
    """Public connectivity context for the current network."""

    layer: LayerReport
    public_ip: str | None
    asn: str | None
    organization: str | None
    city: str | None
    region: str | None
    country: str | None
    local_ip: str | None
    gateway: str | None
    source: str | None
    error: str | None


class RegistryCheckReport(TypedDict):
    """Result of checking a domain against a public registry mirror."""

    layer: LayerReport
    domain: str
    listed: bool | None
    dpi_listed: bool | None
    matched: list[str]
    source: str
    official: bool
    checked_domains: int
    error: str | None


class BlockReport(TypedDict):
    """Full diagnosis for one target."""

    target: str
    host: str
    port: int
    verdict: Verdict
    reason: str
    detail: str
    confidence: Confidence
    layers: list[LayerReport]


class BlockingMethod(TypedDict):
    """Documented blocking technique and its observable signature."""

    id: str
    layer: str
    method: str
    protocols: str
    signature: str
    detection: str
    confidence: str
    notes: str
