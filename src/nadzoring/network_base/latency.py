"""TCP latency sampling and aggregation.

TCP connect timing works without raw sockets or elevated privileges, which
makes it suitable for unprivileged monitoring.
"""

from __future__ import annotations

import socket
from time import perf_counter
from typing import Any

from nadzoring.history import LatencySummary, summarize_latency
from nadzoring.utils.timeout import TimeoutConfig


def measure_tcp_latency(
    host: str,
    *,
    port: int = 443,
    samples: int = 10,
    timeout_config: TimeoutConfig | None = None,
) -> dict[str, Any]:
    """Measure TCP connect latency to a host and port.

    Args:
        host: Hostname or IP address.
        port: TCP port.
        samples: Number of connection attempts.
        timeout_config: Unified timeout configuration.

    Returns:
        Report with ``host``, ``port``, ``sent``, ``received``, ``loss_pct``,
        ``samples_ms``, ``summary`` (or ``None``), ``status`` and ``error``.
    """
    config = timeout_config or TimeoutConfig()
    total = max(1, samples)
    values: list[float] = []
    errors: list[str] = []

    for _ in range(total):
        start = perf_counter()
        try:
            with socket.create_connection((host, port), timeout=config.connect):
                values.append(round((perf_counter() - start) * 1000, 2))
        except OSError as exc:
            errors.append(str(exc))

    summary: LatencySummary | None = summarize_latency(values)
    loss_pct = round((total - len(values)) / total * 100, 1)
    if not values:
        status = "down"
    elif loss_pct > 0:
        status = "degraded"
    else:
        status = "ok"
    return {
        "host": host,
        "port": port,
        "sent": total,
        "received": len(values),
        "loss_pct": loss_pct,
        "samples_ms": values,
        "summary": summary.as_dict() if summary is not None else None,
        "status": status,
        "error": errors[-1] if errors and not values else None,
    }
