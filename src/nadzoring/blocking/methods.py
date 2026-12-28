"""Catalogue of blocking techniques and their observable signatures.

The catalogue is diagnostic documentation, not an evasion guide.  Each entry
describes what a probe can observe and how confident that observation is.
Some 2026 behavioural techniques are reported by independent researchers
rather than published as an official specification; those entries say so.
"""

from nadzoring.blocking.models import BlockingMethod


def _entry(
    identifier: str,
    layer: str,
    method_name: str,
    protocols: str,
    signature: str,
    detection: str,
    confidence: str,
    notes: str,
) -> BlockingMethod:
    """Build one documented blocking method entry."""
    return BlockingMethod(
        id=identifier,
        layer=layer,
        method=method_name,
        protocols=protocols,
        signature=signature,
        detection=detection,
        confidence=confidence,
        notes=notes,
    )


METHODS: tuple[BlockingMethod, ...] = (
    _entry(
        identifier="dns_nxdomain",
        layer="dns",
        method_name="Registry DNS filtering (NXDOMAIN / SERVFAIL)",
        protocols="DNS over UDP/TCP 53",
        signature="The system resolver returns NXDOMAIN or SERVFAIL for a name that resolves through DoH/DoT.",
        detection="Compare the system resolver with a DNS-over-HTTPS control path; a failed system answer "
        "combined with a successful control answer is the signature.",
        confidence="high",
        notes="Operators without DPI are recommended to filter DNS answers. Cached answers and split-horizon "
        "DNS can delay or mimic the effect.",
    ),
    _entry(
        identifier="dns_sinkhole",
        layer="dns",
        method_name="DNS sinkhole to a block-page or private address",
        protocols="DNS",
        signature="A blocked name resolves to 0.0.0.0, 127.0.0.1, a private range, or a known block-page "
        "network such as 78.17.32.0/19 or 109.70.27.0/24.",
        detection="Compare system and control answers and test every returned address against sinkhole and "
        "block-page networks.",
        confidence="high",
        notes="Some legitimate split-horizon services return private addresses; only a difference from the "
        "control path is suspicious.",
    ),
    _entry(
        identifier="dns_hijack",
        layer="dns",
        method_name="Transparent DNS interception",
        protocols="UDP/TCP 53, DoH, DoT",
        signature="Queries sent to public resolvers are answered by the ISP resolver, so changing the resolver "
        "does not change the answer.",
        detection="Query several public resolvers over UDP 53 and compare them with DoH; identical ISP-style "
        "answers from unrelated resolvers indicate interception.",
        confidence="medium",
        notes="UDP 53 is easy to intercept; encrypted DNS is a separate path and may itself be filtered.",
    ),
    _entry(
        identifier="ip_blackhole",
        layer="tcp",
        method_name="IP null-routing or address blackholing",
        protocols="IP, TCP, UDP, ICMP",
        signature="TCP SYN to a listed address receives no response (timeout) or ICMP unreachable, while other "
        "addresses of the same service work.",
        detection="Probe every resolved address separately and compare with a control address on the same port.",
        confidence="medium",
        notes="A down server or a host firewall produces the same result; several agreeing addresses and a "
        "working control raise confidence.",
    ),
    _entry(
        identifier="tcp_rst",
        layer="tcp",
        method_name="TCP RST injection",
        protocols="TCP",
        signature="The connection is reset during or immediately after the handshake; the reset may target a "
        "specific IP and port.",
        detection="Record reset versus timeout versus connected outcomes per address in the TCP layer.",
        confidence="medium",
        notes="RST injection is less common than DPI on higher layers because shared CDN addresses make "
        "IP-level blocking noisy.",
    ),
    _entry(
        identifier="sni_dpi",
        layer="tls",
        method_name="DPI on the TLS ClientHello SNI",
        protocols="TLS 1.2/1.3 over TCP 443",
        signature="TCP connects, but the handshake is reset or silently dropped after ClientHello carrying a "
        "restricted SNI; a handshake to the same IP without that SNI succeeds.",
        detection="Compare a real-SNI handshake with a no-SNI (or neutral-SNI) handshake to the same address. "
        "TCP success plus TLS reset/timeout plus control success is the canonical signature.",
        confidence="high",
        notes="This is the most common modern web-blocking mechanism in Russian fixed and mobile networks.",
    ),
    _entry(
        identifier="http_host_filter",
        layer="http",
        method_name="Plaintext HTTP Host header filtering",
        protocols="HTTP/1.1 over TCP 80",
        signature="A request with a restricted Host header is reset, redirected, or answered with a block page; "
        "HTTPS to the same host may behave differently.",
        detection="Probe plain HTTP and HTTPS separately and compare the final URL and body markers.",
        confidence="high",
        notes="Plain HTTP exposes the hostname in every request, so no DPI beyond header inspection is needed.",
    ),
    _entry(
        identifier="http_blockpage",
        layer="http",
        method_name="ISP block page",
        protocols="HTTP/HTTPS",
        signature="HTTP 200 or 403 with text such as «доступ ограничен», a redirect to blocked.rkn.gov.ru, or a "
        "response served from a known block-page network.",
        detection="Follow redirects, inspect the final host and a bounded body preview for block-page markers.",
        confidence="medium",
        notes="Marker matching can produce false positives on pages that discuss blocking; the final host and "
        "status code are stronger evidence.",
    ),
    _entry(
        identifier="http_451",
        layer="http",
        method_name="HTTP 451 legal block",
        protocols="HTTP",
        signature="The server returns 451 Unavailable For Legal Reasons.",
        detection="Read the status code directly.",
        confidence="high",
        notes="RFC 7725 defines the code; it is rare in ISP interception but unambiguous when present.",
    ),
    _entry(
        identifier="quic_udp443",
        layer="quic",
        method_name="QUIC / HTTP/3 restriction",
        protocols="QUIC over UDP 443",
        signature="No Version Negotiation or handshake response is received; TCP/443 may still work. A timeout "
        "is weak evidence because servers may ignore invalid probes.",
        detection="Send a QUIC long-header probe with a reserved version. Version Negotiation proves UDP/443 is "
        "passing; a timeout is reported as suspicious, not as proof.",
        confidence="low",
        notes="HTTP/3 can be disabled independently of HTTPS blocking, and some operators filter UDP/443 "
        "selectively.",
    ),
    _entry(
        identifier="tls_mitm",
        layer="tls",
        method_name="TLS interception with a substitute certificate",
        protocols="TLS",
        signature="The handshake completes, but the certificate does not cover the requested host or is issued "
        "by a local or unknown CA.",
        detection="Compare certificate SAN/CN with the target host and inspect the issuer chain.",
        confidence="medium",
        notes="Corporate TLS inspection produces the same signature; it is not necessarily state filtering.",
    ),
    _entry(
        identifier="throttling",
        layer="behavior",
        method_name="Protocol or flow throttling",
        protocols="TCP, TLS, QUIC",
        signature="Connections complete, but throughput collapses for specific CDNs, protocols, or long-lived "
        "flows; latency and parallel-session behaviour change.",
        detection="Measure time-to-first-byte and throughput over repeated probes and compare with a control "
        "host. This is statistical evidence, not a binary verdict.",
        confidence="low",
        notes="Congestion, peering, and CDN routing can look identical without repeated measurements.",
    ),
    _entry(
        identifier="tls_fingerprint",
        layer="behavior",
        method_name="TLS fingerprint and behavioural filtering",
        protocols="TLS",
        signature="Handshakes or parallel sessions with a browser-like fingerprint are dropped after repeated "
        "attempts; independent 2026 reports describe combined IP, SNI, and fingerprint checks.",
        detection="Repeat handshakes and vary timing or client profile; compare outcomes. This is reported "
        "research, not an official specification.",
        confidence="low",
        notes="False positives are likely; treat it as a hypothesis when simpler layers are clean.",
    ),
    _entry(
        identifier="ech_opaque",
        layer="tls",
        method_name="Encrypted Client Hello hides the SNI",
        protocols="TLS 1.3 with ECH",
        signature="The SNI is not visible on the wire, so SNI-based filtering cannot match it; filtering may "
        "shift to IP, DNS, certificate, or flow behaviour.",
        detection="Inspect the handshake outcome and IP-level behaviour; the absence of an SNI signal does not "
        "mean the path is unfiltered.",
        confidence="low",
        notes="ECH deployment is uneven and middleboxes may react to the extension itself.",
    ),
    _entry(
        identifier="port_filter",
        layer="transport",
        method_name="Service-port filtering",
        protocols="TCP 25/22/3389, UDP 443/51820",
        signature="SYN timeout or reset on a service port while other ports work; may be operator policy or a "
        "host firewall.",
        detection="Probe common service ports and compare open, closed, and filtered outcomes.",
        confidence="low",
        notes="A closed port is not a block; only timeouts and resets on otherwise working paths are suspicious.",
    ),
    _entry(
        identifier="icmp_filter",
        layer="transport",
        method_name="ICMP filtering",
        protocols="ICMP",
        signature="No echo reply, while TCP works.",
        detection="Ping the target and compare with TCP reachability.",
        confidence="low",
        notes="Many servers and networks drop ICMP by default; this is contextual information, not a web-block "
        "verdict.",
    ),
    _entry(
        identifier="registry_entry",
        layer="registry",
        method_name="Registry listing",
        protocols="Any",
        signature="The domain or IP appears in a registry mirror; enforcement depends on the ISP and its update "
        "cycle.",
        detection="Check a public mirror such as reestr.rublacklist.net and treat the result as non-official.",
        confidence="medium",
        notes="Listing is a legal restriction, not proof of local blocking; the official registry has no public "
        "query API.",
    ),
)


def list_methods(layer: str | None = None) -> list[BlockingMethod]:
    """Return documented blocking methods, optionally filtered by layer.

    Args:
        layer: Case-insensitive layer name (``dns``, ``tls``, ``http``,
            ``quic``, ``tcp``, ``transport``, ``behavior``, ``registry``).

    Returns:
        Matching catalogue entries in declaration order.
    """
    if layer is None:
        return list(METHODS)
    selected = layer.strip().lower()
    return [method for method in METHODS if method["layer"].lower() == selected]
