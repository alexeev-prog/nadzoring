"""Layer-by-layer blocking diagnosis orchestrator."""

from typing import Any

from nadzoring.blocking.budget import bounded_timeout, deadline_for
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
_DEFAULT_PORT: int = 443


def _skipped(layer: LayerName, reason: str, detail: str) -> LayerReport:
    """Build a layer that was skipped because a prerequisite failed."""
    return LayerReport(
        layer=layer,
        status="skipped",
        reason=reason,
        detail=detail,
        error=None,
        confidence="high",
        duration_ms=float(0),
    )


def _find(layers: list[LayerReport], name: LayerName) -> LayerReport | None:
    """Return a layer report by name."""
    return next((layer for layer in layers if layer["layer"] == name), None)


def _status(layer: LayerReport) -> LayerStatus:
    """Return the status of a layer report."""
    return layer["status"]


def _confidence(layer: LayerReport) -> Confidence:
    """Return the confidence of a layer report."""
    return layer["confidence"]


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
    if _status(tls) == "blocked":
        if tls["reason"] in {"tls_sni_filter", "tls_sni_rejected"}:
            return "tls_sni_blocked", tls
        return "tls_failed", tls
    if tls["reason"] == "tls_certificate_mismatch":
        return "tls_intercepted", tls
    return None


def _http_outcome(http: LayerReport | None) -> tuple[Verdict, LayerReport] | None:
    """Map an HTTP layer to a verdict when it reports a block."""
    if http is None or _status(http) != "blocked":
        return None
    if http["reason"] == "http_legal_block":
        return "http_legal_block", http
    return "http_blockpage", http


def _network_layer(config: TimeoutConfig) -> LayerReport:
    """Build the synthetic network reachability layer."""
    control_layer = check_tcp(
        _NETWORK_CONTROL_IP,
        _NETWORK_CONTROL_PORT,
        timeout_config=config,
        max_addresses=1,
    )["layer"]
    if _status(control_layer) == "ok":
        return LayerReport(
            layer="network",
            status="ok",
            reason="network_reachable",
            detail=f"Control connection to {_NETWORK_CONTROL_IP}:{_NETWORK_CONTROL_PORT} succeeded.",
            error=None,
            confidence="high",
            duration_ms=control_layer["duration_ms"],
        )
    return LayerReport(
        layer="network",
        status="blocked" if _status(control_layer) == "blocked" else "error",
        reason="network_unreachable",
        detail=(
            f"Control connection to {_NETWORK_CONTROL_IP}:{_NETWORK_CONTROL_PORT} failed: "
            f"{control_layer['detail']}"
        ),
        error=control_layer["error"],
        confidence="medium",
        duration_ms=control_layer["duration_ms"],
    )


def _core_verdict(
    layers: list[LayerReport],
    *,
    dns_blocked: bool,
) -> tuple[Verdict, LayerReport, Confidence] | None:
    """Evaluate network, TCP and DNS-only blocking signals."""
    network = _find(layers, "network")
    if network is not None and _status(network) in {"blocked", "error"}:
        return "network_down", network, _confidence(network)
    tcp = _find(layers, "tcp")
    if tcp is not None and _status(tcp) == "blocked":
        return "ip_blocked", tcp, _confidence(tcp)
    if dns_blocked:
        dns = _find(layers, "dns")
        if dns is not None:
            return "dns_blocked", dns, _confidence(dns)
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
            return tls_result[0], tls_result[1], _confidence(tls_result[1])
    http_result = _http_outcome(_find(layers, "http"))
    if http_result is not None:
        return http_result[0], http_result[1], _confidence(http_result[1])
    quic = _find(layers, "quic")
    if quic is not None and _status(quic) == "suspicious" and transport_ok:
        return "partial_block", quic, _confidence(quic)
    dns = _find(layers, "dns")
    if dns is not None and _status(dns) == "suspicious":
        return "dns_divergent", dns, _confidence(dns)
    registry = _find(layers, "registry")
    if registry is not None and _status(registry) == "listed":
        return "registry_listed", registry, _confidence(registry)
    return None


def _fallback_verdict(
    layers: list[LayerReport],
    *,
    transport_ok: bool,
) -> tuple[Verdict, LayerReport, Confidence]:
    """Choose a verdict when no layer produced a definitive signal."""
    http = _find(layers, "http")
    if transport_ok or (http is not None and _status(http) == "ok"):
        primary = _find(layers, "tls") or _find(layers, "tcp") or layers[0]
        return "not_blocked", primary, "high"
    suspicious = next((layer for layer in layers if _status(layer) == "suspicious"), None)
    if suspicious is not None:
        return "inconclusive", suspicious, "low"
    if all(_status(layer) in {"ok", "skipped"} for layer in layers):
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
        return {
            "target": target,
            "host": target,
            "port": port or _DEFAULT_PORT,
            "verdict": "error",
            "reason": "invalid_target",
            "detail": str(exc),
            "confidence": "high",
            "layers": [
                LayerReport(
                    layer="dns",
                    status="error",
                    reason="invalid_target",
                    detail=str(exc),
                    error=str(exc),
                    confidence="high",
                    duration_ms=float(0),
                ),
            ],
        }

    selected_port = port or normalized.port
    deadline = deadline_for(config)
    layers: list[LayerReport] = []
    dns = check_dns(
        normalized.host,
        timeout_config=bounded_timeout(config, deadline),
        control_resolvers=control_resolvers,
        use_doh=use_doh,
    )
    layers.append(dns["layer"])

    addresses = dns["transport_ips"] or resolve_addresses(
        normalized.host,
        selected_port,
        bounded_timeout(config, deadline),
        max_addresses,
    )
    if not addresses:
        layers.append(_network_layer(bounded_timeout(config, deadline)))

    tcp = check_tcp(
        normalized.host,
        selected_port,
        timeout_config=bounded_timeout(config, deadline),
        addresses=addresses,
        max_addresses=max_addresses,
    )
    layers.append(tcp["layer"])
    connected = [attempt["address"] for attempt in tcp["attempts"] if attempt["status"] == "connected"]
    transport_ok = bool(connected)

    if connected:
        layers.append(
            check_tls(
                normalized.host,
                selected_port,
                timeout_config=bounded_timeout(config, deadline),
                addresses=connected,
                control_sni=control_sni,
                max_addresses=max_addresses,
            )["layer"],
        )
    else:
        layers.append(
            _skipped("tls", "tls_skipped", "TLS probe skipped because no TCP connection succeeded."),
        )

    if check_http_layer and connected:
        http_url = build_url(normalized, scheme="https", port=selected_port)
        layers.append(check_http(http_url, timeout_config=bounded_timeout(config, deadline))["layer"])
    else:
        layers.append(
            _skipped("http", "http_skipped", "HTTP probe skipped because no TCP connection succeeded."),
        )

    if check_quic_layer and connected:
        layers.append(
            check_quic(
                normalized.host,
                selected_port,
                timeout_config=bounded_timeout(config, deadline),
                addresses=connected,
                max_addresses=max_addresses,
            )["layer"],
        )
    else:
        layers.append(
            _skipped("quic", "quic_skipped", "QUIC probe skipped."),
        )

    if check_registry_layer:
        layers.append(check_registry(normalized.host, timeout_config=bounded_timeout(config, deadline))["layer"])

    verdict, primary, confidence = _verdict(
        layers,
        dns_blocked=_status(dns["layer"]) == "blocked",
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
                sum(layer["duration_ms"] or float(0) for layer in report["layers"]),
                2,
            ),
        }
    ]
    if include_layers:
        rows.extend(
            {
                "target": report["target"],
                "layer": layer["layer"],
                "status": _status(layer),
                "reason": layer["reason"],
                "detail": layer["detail"],
                "confidence": _confidence(layer),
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
    layer = info["layer"]
    return {
        "target": info["public_ip"] or "unknown",
        "layer": "provider",
        "status": _status(layer),
        "reason": layer["reason"],
        "detail": layer["detail"],
        "confidence": _confidence(layer),
        "duration_ms": layer["duration_ms"],
    }
