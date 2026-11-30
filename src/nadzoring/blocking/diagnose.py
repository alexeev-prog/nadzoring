"""Layer-by-layer blocking diagnosis orchestrator."""

from typing import Any

from nadzoring.blocking.constants import (
    DEFAULT_CONTROL_RESOLVERS,
    DEFAULT_MAX_ADDRESSES,
)
from nadzoring.blocking.dns import check_dns
from nadzoring.blocking.http import check_http
from nadzoring.blocking.models import (
    BlockReport,
    Confidence,
    LayerName,
    LayerReport,
    LayerStatus,
    Verdict,
)
from nadzoring.blocking.normalize import build_url, normalize_target
from nadzoring.blocking.provider import detect_provider
from nadzoring.blocking.quic import check_quic
from nadzoring.blocking.registry import check_registry
from nadzoring.blocking.tcp import check_tcp, resolve_addresses
from nadzoring.blocking.tls import check_tls
from nadzoring.utils.timeout import TimeoutConfig

_NETWORK_CONTROL_IP: str = "1.1.1.1"
_NETWORK_CONTROL_PORT: int = 443


def _skipped(layer: LayerName, reason: str, detail: str) -> LayerReport:
    """Build a layer that was skipped because a prerequisite failed."""
    return {
        "layer": layer,
        "status": "skipped",
        "reason": reason,
        "detail": detail,
        "error": None,
        "confidence": "high",
        "duration_ms": 0.0,
    }


def _find(layers: list[LayerReport], name: LayerName) -> LayerReport | None:
    """Return a layer report by name."""
    return next((layer for layer in layers if layer["layer"] == name), None)


def _summary_status(verdict: Verdict) -> LayerStatus:
    """Map a verdict to a display status."""
    if verdict == "not_blocked":
        return "ok"
    if verdict == "registry_listed":
        return "listed"
    if verdict in {"dns_divergent", "tls_intercepted", "partial_block"}:
        return "suspicious"
    if verdict in {"inconclusive", "error", "network_down"}:
        return "inconclusive" if verdict == "inconclusive" else "error"
    return "blocked"


def _combine_details(primary: LayerReport, layers: list[LayerReport]) -> str:
    """Append a compact layer summary to the primary evidence."""
    parts = [f"{primary['detail']}"]
    for layer in layers:
        if layer is primary or layer["status"] == "skipped":
            continue
        parts.append(f"{layer['layer']}: {layer['status']} ({layer['reason']})")
    return " | ".join(parts)


def _tls_outcome(tls: LayerReport) -> tuple[Verdict, LayerReport] | None:
    """Map a TLS layer to a verdict when it carries a blocking signal."""
    if tls["status"] == "blocked":
        if tls["reason"] in {"tls_sni_filter", "tls_sni_rejected"}:
            return "tls_sni_blocked", tls
        return "tls_failed", tls
    if tls["reason"] == "tls_certificate_mismatch":
        return "tls_intercepted", tls
    return None


def _http_outcome(http: LayerReport | None) -> tuple[Verdict, LayerReport] | None:
    """Map an HTTP layer to a verdict when it reports a block."""
    if http is None or http["status"] != "blocked":
        return None
    if http["reason"] == "http_legal_block":
        return "http_legal_block", http
    return "http_blockpage", http


def _core_verdict(
    layers: list[LayerReport],
    *,
    dns_blocked: bool,
) -> tuple[Verdict, LayerReport, Confidence] | None:
    """Evaluate network, TCP and DNS-only blocking signals."""
    network = _find(layers, "network")
    if network is not None and network["status"] in {"blocked", "error"}:
        return "network_down", network, network["confidence"]
    tcp = _find(layers, "tcp")
    if tcp is not None and tcp["status"] == "blocked":
        return "ip_blocked", tcp, tcp["confidence"]
    if dns_blocked:
        dns = _find(layers, "dns")
        if dns is not None:
            return "dns_blocked", dns, dns["confidence"]
    return None


def _application_verdict(
    layers: list[LayerReport],
    *,
    transport_ok: bool,
) -> tuple[Verdict, LayerReport, Confidence] | None:
    """Evaluate TLS, HTTP, QUIC, DNS-divergence and registry signals."""
    tls = _find(layers, "tls")
    if tls is not None:
        tls_result = _tls_outcome(tls)
        if tls_result is not None:
            return tls_result[0], tls_result[1], tls_result[1]["confidence"]
    http_result = _http_outcome(_find(layers, "http"))
    if http_result is not None:
        return http_result[0], http_result[1], http_result[1]["confidence"]
    quic = _find(layers, "quic")
    if quic is not None and quic["status"] == "suspicious" and transport_ok:
        return "partial_block", quic, quic["confidence"]
    dns = _find(layers, "dns")
    if dns is not None and dns["status"] == "suspicious":
        return "dns_divergent", dns, dns["confidence"]
    registry = _find(layers, "registry")
    if registry is not None and registry["status"] == "listed":
        return "registry_listed", registry, registry["confidence"]
    return None


def _fallback_verdict(
    layers: list[LayerReport],
    *,
    transport_ok: bool,
) -> tuple[Verdict, LayerReport, Confidence]:
    """Choose a verdict when no layer produced a definitive signal."""
    http = _find(layers, "http")
    if transport_ok or (http is not None and http["status"] == "ok"):
        primary = _find(layers, "tls") or _find(layers, "tcp") or layers[0]
        return "not_blocked", primary, "high"
    suspicious = next((layer for layer in layers if layer["status"] == "suspicious"), None)
    if suspicious is not None:
        return "inconclusive", suspicious, "low"
    if all(layer["status"] in {"ok", "skipped"} for layer in layers):
        return "not_blocked", layers[0], "medium"
    return "inconclusive", layers[0], "low"


def _verdict(
    layers: list[LayerReport],
    *,
    dns_blocked: bool,
    transport_ok: bool,
) -> tuple[Verdict, LayerReport, Confidence]:
    """Choose the primary verdict and its supporting layer.

    Args:
        layers: Completed layer reports.
        dns_blocked: Whether DNS filtering was observed.
        transport_ok: Whether at least one TCP connection succeeded.

    Returns:
        Tuple of verdict, primary layer and confidence.
    """
    for outcome in (
        _core_verdict(layers, dns_blocked=dns_blocked),
        _application_verdict(layers, transport_ok=transport_ok),
    ):
        if outcome is not None:
            return outcome
    return _fallback_verdict(layers, transport_ok=transport_ok)


def diagnose(
    target: str,
    *,
    port: int | None = None,
    timeout_config: TimeoutConfig | None = None,
    check_http_layer: bool = True,
    check_quic_layer: bool = True,
    check_registry_layer: bool = False,
    use_doh: bool = True,
    control_resolvers: tuple[str, ...] = DEFAULT_CONTROL_RESOLVERS,
    control_sni: str | None = None,
    max_addresses: int = DEFAULT_MAX_ADDRESSES,
) -> BlockReport:
    """Run the layered blocking diagnosis for one target.

    Layers are evaluated from bottom to top: DNS, TCP, TLS/SNI, HTTP, QUIC,
    and optionally registry listing.  Transport probes use addresses from the
    control DNS path when the system resolver is filtered, so a DNS-only block
    is not confused with an IP-level block.

    Args:
        target: Hostname, IP literal or URL.
        port: Override the TCP port from the target.
        timeout_config: Unified timeout configuration.
        check_http_layer: Run the HTTP block-page probe.
        check_quic_layer: Run the QUIC/UDP-443 probe.
        check_registry_layer: Query the public registry mirror.
        use_doh: Use DNS-over-HTTPS as the primary control resolver.
        control_resolvers: Public UDP resolvers used as a fallback.
        control_sni: Optional neutral SNI for the TLS control handshake.
        max_addresses: Maximum number of addresses probed per layer.

    Returns:
        Complete report with a verdict and the evidence that produced it.
        Invalid input and expected network failures are returned as an
        ``error`` verdict, never raised.
    """
    config = timeout_config or TimeoutConfig()
    try:
        normalized = normalize_target(target, default_port=port)
    except ValueError as exc:
        layer: LayerReport = {
            "layer": "dns",
            "status": "error",
            "reason": "invalid_target",
            "detail": str(exc),
            "error": str(exc),
            "confidence": "high",
            "duration_ms": 0.0,
        }
        return {
            "target": target,
            "host": target,
            "port": port or 443,
            "verdict": "error",
            "reason": "invalid_target",
            "detail": str(exc),
            "confidence": "high",
            "layers": [layer],
        }

    selected_port = port or normalized.port
    layers: list[LayerReport] = []
    dns = check_dns(
        normalized.host,
        timeout_config=config,
        control_resolvers=control_resolvers,
        use_doh=use_doh,
    )
    layers.append(dns["layer"])

    addresses = dns["transport_ips"] or resolve_addresses(normalized.host, selected_port, config, max_addresses)
    if not addresses:
        control = check_tcp(_NETWORK_CONTROL_IP, _NETWORK_CONTROL_PORT, timeout_config=config, max_addresses=1)
        if control["layer"]["status"] == "ok":
            network_layer: LayerReport = {
                "layer": "network",
                "status": "ok",
                "reason": "network_reachable",
                "detail": f"Control connection to {_NETWORK_CONTROL_IP}:{_NETWORK_CONTROL_PORT} succeeded.",
                "error": None,
                "confidence": "high",
                "duration_ms": control["layer"]["duration_ms"],
            }
        else:
            network_layer = {
                "layer": "network",
                "status": "blocked" if control["layer"]["status"] == "blocked" else "error",
                "reason": "network_unreachable",
                "detail": f"Control connection to {_NETWORK_CONTROL_IP}:{_NETWORK_CONTROL_PORT} failed: "
                f"{control['layer']['detail']}",
                "error": control["layer"]["error"],
                "confidence": "medium",
                "duration_ms": control["layer"]["duration_ms"],
            }
        layers.append(network_layer)

    tcp = check_tcp(
        normalized.host,
        selected_port,
        timeout_config=config,
        addresses=addresses,
        max_addresses=max_addresses,
    )
    layers.append(tcp["layer"])
    connected = [attempt["address"] for attempt in tcp["attempts"] if attempt["status"] == "connected"]
    transport_ok = bool(connected)

    if connected:
        tls = check_tls(
            normalized.host,
            selected_port,
            timeout_config=config,
            addresses=connected,
            control_sni=control_sni,
            max_addresses=max_addresses,
        )
    else:
        tls = {
            "layer": _skipped("tls", "tls_skipped", "TLS probe skipped because no TCP connection succeeded."),
            "target": normalized.host,
            "port": selected_port,
            "with_sni": [],
            "without_sni": [],
            "certificate_mismatch": False,
        }
    layers.append(tls["layer"])

    if check_http_layer and connected:
        http_url = build_url(normalized, scheme="https", port=selected_port)
        http = check_http(http_url, timeout_config=config)
    else:
        http = {
            "layer": _skipped("http", "http_skipped", "HTTP probe skipped because no TCP connection succeeded."),
            "target": normalized.host,
            "https": {
                "url": build_url(normalized, scheme="https", port=selected_port),
                "status": "error",
                "status_code": None,
                "final_url": None,
                "block_page": False,
                "markers": [],
                "server": None,
                "content_type": None,
                "body_preview": "",
                "duration_ms": None,
                "error": "skipped",
            },
            "http": {
                "url": build_url(normalized, scheme="http", port=80),
                "status": "error",
                "status_code": None,
                "final_url": None,
                "block_page": False,
                "markers": [],
                "server": None,
                "content_type": None,
                "body_preview": "",
                "duration_ms": None,
                "error": "skipped",
            },
        }
    layers.append(http["layer"])

    if check_quic_layer and connected:
        quic = check_quic(
            normalized.host,
            selected_port,
            timeout_config=config,
            addresses=connected,
            max_addresses=max_addresses,
        )
    else:
        quic = {
            "layer": _skipped("quic", "quic_skipped", "QUIC probe skipped."),
            "target": normalized.host,
            "port": selected_port,
            "attempts": [],
        }
    layers.append(quic["layer"])

    if check_registry_layer:
        registry = check_registry(normalized.host, timeout_config=config)
        layers.append(registry["layer"])

    verdict, primary, confidence = _verdict(
        layers,
        dns_blocked=dns["layer"]["status"] == "blocked",
        transport_ok=transport_ok,
    )
    detail = _combine_details(primary, layers)
    return {
        "target": target,
        "host": normalized.host,
        "port": selected_port,
        "verdict": verdict,
        "reason": primary["reason"],
        "detail": detail,
        "confidence": confidence,
        "layers": layers,
    }


def report_to_rows(report: BlockReport, *, include_layers: bool = True) -> list[dict[str, Any]]:
    """Flatten a report into table-friendly rows.

    Args:
        report: Report returned by :func:`diagnose`.
        include_layers: Include one row per diagnostic layer in addition to
            the summary row.

    Returns:
        List of rows with stable keys for table, JSON and CSV output.
    """
    rows: list[dict[str, Any]] = [
        {
            "target": report["target"],
            "layer": "summary",
            "status": _summary_status(report["verdict"]),
            "reason": report["verdict"],
            "detail": report["detail"],
            "confidence": report["confidence"],
            "duration_ms": round(
                sum(layer["duration_ms"] or 0.0 for layer in report["layers"]),
                2,
            ),
        }
    ]
    if include_layers:
        rows.extend(
            {
                "target": report["target"],
                "layer": layer["layer"],
                "status": layer["status"],
                "reason": layer["reason"],
                "detail": layer["detail"],
                "confidence": layer["confidence"],
                "duration_ms": layer["duration_ms"],
            }
            for layer in report["layers"]
        )
    return rows


def diagnose_many(
    targets: tuple[str, ...],
    **kwargs: Any,
) -> list[BlockReport]:
    """Run :func:`diagnose` for several targets sequentially.

    Args:
        targets: Hostnames, IP literals or URLs.
        **kwargs: Keyword arguments forwarded to :func:`diagnose`.

    Returns:
        Reports in the same order as *targets*.
    """
    return [diagnose(target, **kwargs) for target in targets]


def provider_row() -> dict[str, Any]:
    """Return a provider row for CLI and JSON output."""
    info = detect_provider()
    return {
        "target": info["public_ip"] or "unknown",
        "layer": "provider",
        "status": info["layer"]["status"],
        "reason": info["layer"]["reason"],
        "detail": info["layer"]["detail"],
        "confidence": info["layer"]["confidence"],
        "duration_ms": info["layer"]["duration_ms"],
    }
