"""End-to-end site trace: DNS delegation, network path and blocking layers."""

from __future__ import annotations

from typing import Any

from nadzoring.blocking.diagnose import diagnose
from nadzoring.dns_lookup.trace import trace_dns
from nadzoring.network_base.traceroute import TraceHop, traceroute
from nadzoring.utils.timeout import TimeoutConfig


def _dns_rows(target: str, config: TimeoutConfig) -> list[dict[str, Any]]:
    """Run a DNS delegation trace and flatten it into rows."""
    trace = trace_dns(target, timeout_config=config)
    rows: list[dict[str, Any]] = []
    for index, hop in enumerate(trace.get("hops", [])):
        records = hop.get("records") or []
        rows.append({
            "stage": "dns",
            "step": index + 1,
            "node": hop.get("nameserver", "unknown"),
            "status": "error" if hop.get("error") else "ok",
            "detail": "\n".join(str(item) for item in records) or hop.get("error") or "no records",
        })
    if not rows:
        rows.append({
            "stage": "dns",
            "step": 0,
            "node": target,
            "status": "error",
            "detail": trace.get("error") or "no DNS hops",
        })
    return rows


def _path_rows(target: str, hops: list[TraceHop]) -> list[dict[str, Any]]:
    """Flatten traceroute hops into rows."""
    rows: list[dict[str, Any]] = []
    for hop in hops:
        rtts = [round(value, 2) for value in hop.rtt_ms if value is not None]
        node = hop.ip or "*"
        if hop.host and hop.ip and hop.host != hop.ip:
            node = f"{hop.host} ({hop.ip})"
        rows.append({
            "stage": "path",
            "step": hop.hop,
            "node": node,
            "status": "ok" if hop.ip else "timeout",
            "detail": ", ".join(f"{value} ms" for value in rtts) or "*",
        })
    if not rows:
        rows.append({
            "stage": "path",
            "step": 0,
            "node": target,
            "status": "error",
            "detail": "traceroute produced no hops",
        })
    return rows


def _layer_rows(target: str, config: TimeoutConfig) -> list[dict[str, Any]]:
    """Run the layered blocking diagnosis and flatten it into rows."""
    report = diagnose(target, timeout_config=config, check_quic_layer=False)
    rows = [
        {
            "stage": "layer",
            "step": layer["layer"],
            "node": target,
            "status": layer["status"],
            "detail": f"{layer['reason']}: {layer['detail']}",
        }
        for layer in report["layers"]
    ]
    blocked = [layer for layer in report["layers"] if layer["status"] in {"blocked", "suspicious", "listed"}]
    failing = blocked[0]["layer"] if blocked else "none"
    rows.append({
        "stage": "summary",
        "step": "verdict",
        "node": target,
        "status": report["verdict"],
        "detail": f"first failing layer: {failing}",
    })
    return rows


def trace_site(
    target: str,
    *,
    max_hops: int = 20,
    per_hop_timeout: float = 1.0,
    use_sudo: bool = False,
    timeout_config: TimeoutConfig | None = None,
) -> list[dict[str, Any]]:
    """Combine DNS tracing, traceroute and layered block diagnosis.

    Args:
        target: Hostname or URL.
        max_hops: Maximum traceroute hops.
        per_hop_timeout: Per-hop timeout in seconds.
        use_sudo: Run traceroute with sudo on Linux.
        timeout_config: Unified timeout configuration.

    Returns:
        Rows with ``stage``, ``step``, ``node``, ``status`` and ``detail``.
    """
    config = timeout_config or TimeoutConfig()
    value = target.strip()
    rows = _dns_rows(value, config)
    hops = traceroute(
        value,
        max_hops=max_hops,
        per_hop_timeout=per_hop_timeout,
        use_sudo=use_sudo,
    )
    rows.extend(_path_rows(value, hops))
    rows.extend(_layer_rows(value, config))
    return rows
