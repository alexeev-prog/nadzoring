"""MTR-style repeated traceroute with per-hop statistics."""

from __future__ import annotations

from typing import Any

from nadzoring.network_base.traceroute import TraceHop, traceroute
from nadzoring.utils.timeout import TimeoutConfig, timeout_context


def _hop_entry(per_hop: dict[int, dict[str, Any]], hop: TraceHop) -> dict[str, Any]:
    """Return or create the aggregate entry for one hop."""
    return per_hop.setdefault(
        hop.hop,
        {
            "hop": hop.hop,
            "host": hop.host or "*",
            "ip": hop.ip or "*",
            "sent": 0,
            "received": 0,
            "rtts": [],
        },
    )


def _update_hop(per_hop: dict[int, dict[str, Any]], hop: TraceHop) -> None:
    """Accumulate one observed hop into aggregate statistics."""
    entry = _hop_entry(per_hop, hop)
    if hop.host:
        entry["host"] = hop.host
    if hop.ip:
        entry["ip"] = hop.ip
    entry["sent"] += 1
    values = [value for value in hop.rtt_ms if value is not None]
    if values:
        entry["received"] += 1
        entry["rtts"].extend(values)


def _hop_row(target: str, hop_number: int, entry: dict[str, Any]) -> dict[str, Any]:
    """Build one output row for an aggregated hop."""
    rtts: list[float] = entry["rtts"]
    sent: int = entry["sent"]
    received: int = entry["received"]
    loss = round((sent - received) / sent * 100, 1) if sent else 0
    return {
        "target": target,
        "hop": hop_number,
        "host": entry["host"],
        "ip": entry["ip"],
        "loss_pct": loss,
        "best_ms": round(min(rtts), 2) if rtts else "—",
        "avg_ms": round(sum(rtts) / len(rtts), 2) if rtts else "—",
        "worst_ms": round(max(rtts), 2) if rtts else "—",
    }


def _hop_rows(target: str, rounds: list[list[TraceHop]]) -> list[dict[str, Any]]:
    """Aggregate repeated traces into per-hop statistics."""
    per_hop: dict[int, dict[str, Any]] = {}
    for hops in rounds:
        for hop in hops:
            _update_hop(per_hop, hop)
    return [_hop_row(target, hop_number, per_hop[hop_number]) for hop_number in sorted(per_hop)]


def mtr(
    target: str,
    *,
    cycles: int = 5,
    max_hops: int = 30,
    per_hop_timeout: float = 1.0,
    use_sudo: bool = False,
    timeout_config: TimeoutConfig | None = None,
) -> list[dict[str, Any]]:
    """Run repeated traceroutes and aggregate loss and latency per hop.

    Args:
        target: Hostname or IP address.
        cycles: Number of traceroute rounds.
        max_hops: Maximum hops per round.
        per_hop_timeout: Per-hop timeout in seconds.
        use_sudo: Run traceroute with sudo on Linux.
        timeout_config: Optional lifetime and read timeout configuration.

    Returns:
        One row per hop with loss percentage and best/average/worst RTT.
    """
    timeout = timeout_config or TimeoutConfig()
    hop_timeout = min(per_hop_timeout, timeout.read)
    with timeout_context(timeout):
        rounds = [
            traceroute(
                target,
                max_hops=max_hops,
                per_hop_timeout=hop_timeout,
                use_sudo=use_sudo,
            )
            for _ in range(max(1, cycles))
        ]
    return _hop_rows(target, rounds)
