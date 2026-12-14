"""Download bandwidth measurement over HTTP(S)."""

from __future__ import annotations

from time import perf_counter
from typing import Any
from urllib.parse import urlparse

import requests

from nadzoring.utils.timeout import TimeoutConfig

_DEFAULT_MAX_BYTES: int = 5_000_000
_DEFAULT_MAX_SECONDS: float = 10.0


def _normalize_url(target: str) -> str:
    """Ensure the target has an HTTP scheme."""
    if target.startswith(("http://", "https://")):
        return target
    return f"https://{target}"


def measure_download(
    target: str,
    *,
    max_bytes: int = _DEFAULT_MAX_BYTES,
    max_seconds: float = _DEFAULT_MAX_SECONDS,
    timeout_config: TimeoutConfig | None = None,
    verify_ssl: bool = True,
) -> dict[str, Any]:
    """Measure download throughput by streaming a bounded response.

    The transfer stops after ``max_bytes`` or ``max_seconds``; this keeps the
    probe cheap and usable on metered connections.

    Args:
        target: URL or hostname to download from.
        max_bytes: Maximum number of bytes to read.
        max_seconds: Maximum wall-clock duration.
        timeout_config: Unified timeout configuration.
        verify_ssl: Verify the TLS certificate.

    Returns:
        Report with ``url``, ``bytes``, ``seconds``, ``mbps``, ``mb_per_s``,
        ``status`` and ``error``.
    """
    config = timeout_config or TimeoutConfig()
    url = _normalize_url(target.strip())
    host = urlparse(url).hostname
    report: dict[str, Any] = {
        "url": url,
        "host": host,
        "bytes": 0,
        "seconds": 0.0,
        "mbps": 0.0,
        "mb_per_s": 0.0,
        "status": "error",
        "error": None,
    }
    if not host:
        report["error"] = "Invalid target"
        return report

    try:
        received, elapsed = _stream_download(url, max_bytes, max_seconds, config, verify_ssl=verify_ssl)
    except requests.RequestException as exc:
        report["error"] = f"Download failed: {exc.__class__.__name__}"
        return report

    elapsed = max(elapsed, 1e-6)
    report.update({
        "bytes": received,
        "seconds": round(elapsed, 3),
        "mbps": round(received * 8 / 1_000_000 / elapsed, 2),
        "mb_per_s": round(received / 1_000_000 / elapsed, 2),
        "status": "ok" if received else "empty",
    })
    if not received:
        report["error"] = "No data received"
    return report


def _stream_download(
    url: str,
    max_bytes: int,
    max_seconds: float,
    config: TimeoutConfig,
    *,
    verify_ssl: bool,
) -> tuple[int, float]:
    """Stream a response until the byte or time budget is exhausted."""
    start = perf_counter()
    with requests.get(
        url,
        stream=True,
        timeout=(config.connect, config.read),
        verify=verify_ssl,
        allow_redirects=True,
    ) as response:
        response.raise_for_status()
        received = _consume(response, start, max_bytes, max_seconds)
    return received, perf_counter() - start


def _consume(response: Any, start: float, max_bytes: int, max_seconds: float) -> int:
    """Consume chunks until a budget limit is reached."""
    received = 0
    for chunk in response.iter_content(chunk_size=65536):
        if not chunk:
            continue
        received += len(chunk)
        if received >= max_bytes or (perf_counter() - start) >= max_seconds:
            break
    return received
