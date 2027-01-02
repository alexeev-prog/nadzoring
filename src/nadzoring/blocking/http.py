"""HTTP block-page and plaintext Host filtering detection."""

import warnings
from ipaddress import ip_address
from logging import Logger
from time import perf_counter
from urllib.parse import urlparse

import requests

from nadzoring.blocking.budget import bounded_timeout, deadline_for
from nadzoring.blocking.constants import (
    _BLOCK_PAGE_NETWORKS,
    BLOCK_PAGE_HOSTS,
    BLOCK_PAGE_MARKERS,
    HTTP_USER_AGENT,
    MAX_HTTP_BODY,
)
from nadzoring.blocking.models import (
    HttpAttempt,
    HttpCheckReport,
    LayerReport,
)
from nadzoring.blocking.normalize import build_url, normalize_target
from nadzoring.logger import get_logger
from nadzoring.utils.timeout import (
    OperationTimeoutError,
    TimeoutConfig,
    timeout_context,
)

logger: Logger = get_logger(__name__)

_CHUNK_SIZE: int = 8192
_LEGAL_BLOCK_CODE: int = 451
_BODY_PREVIEW_LIMIT: int = 512
_HTTPS_PORT: int = 443
_HTTP_PORT: int = 80
_BLOCK_STATUSES: frozenset[int] = frozenset((403, 451))


def _elapsed_ms(start: float) -> float:
    """Return rounded elapsed milliseconds since *start*."""
    return round((perf_counter() - start) * 1000, 2)


def _request_error_prefix(exc: Exception) -> str:
    """Return the error prefix used for a request exception."""
    if isinstance(exc, requests.exceptions.SSLError):
        return "TLS error"
    if isinstance(exc, requests.exceptions.Timeout):
        return "Timeout"
    if isinstance(exc, requests.exceptions.ConnectionError):
        return "Connection error"
    if isinstance(exc, requests.exceptions.RequestException):
        return "Request error"
    return "Response error"


def _empty_attempt(url: str, error: str, duration_ms: float | None = None) -> HttpAttempt:
    """Build an empty failed HTTP attempt."""
    return {
        "url": url,
        "status": "error",
        "status_code": None,
        "final_url": None,
        "block_page": False,
        "markers": [],
        "server": None,
        "content_type": None,
        "body_preview": "",
        "duration_ms": duration_ms,
        "error": error,
    }


def _is_block_host(url: str | None) -> bool:
    """Return ``True`` when a URL points at a known block-page host or network."""
    if not url:
        return False
    host = (urlparse(url).hostname or "").lower()
    if not host:
        return False
    if any(host == candidate or host.endswith(f".{candidate}") for candidate in BLOCK_PAGE_HOSTS):
        return True
    try:
        address = ip_address(host)
    except ValueError:
        return False
    return any(address in network for network in _BLOCK_PAGE_NETWORKS if network.version == address.version)


def _decode_body(response: requests.Response, content: bytes) -> str:
    """Decode a response body, preferring an explicit charset and falling back to detection."""
    encoding = response.encoding
    if not encoding or encoding.lower() in {"iso-8859-1", "ascii"}:
        encoding = response.apparent_encoding or "utf-8"
    try:
        return content.decode(encoding, errors="replace")
    except LookupError:
        return content.decode("utf-8", errors="replace")


def _find_markers(text: str) -> list[str]:
    """Return block-page markers present in *text*."""
    lowered = text.lower()
    return [marker for marker in BLOCK_PAGE_MARKERS if marker in lowered]


def _request(url: str, timeout_config: TimeoutConfig) -> requests.Response:
    """Issue the HTTP request with certificate verification disabled."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return requests.get(
            url,
            timeout=(timeout_config.connect, timeout_config.read),
            verify=False,
            allow_redirects=True,
            stream=True,
            headers={"User-Agent": HTTP_USER_AGENT},
        )


def _process_response(response: requests.Response, url: str, start: float) -> HttpAttempt:
    """Read a bounded body and classify the response."""
    chunks: list[bytes] = []
    size = 0
    for chunk in response.iter_content(chunk_size=_CHUNK_SIZE):
        if not chunk:
            continue
        chunks.append(chunk)
        size += len(chunk)
        if size >= MAX_HTTP_BODY:
            break
    content = b"".join(chunks)[:MAX_HTTP_BODY]
    body = _decode_body(response, content)
    markers = _find_markers(body)
    content_type = response.headers.get("Content-Type", "")
    final_url = str(response.url)
    block_host = _is_block_host(final_url)
    legal = response.status_code == _LEGAL_BLOCK_CODE
    block_page = legal or block_host or (bool(markers) and response.status_code in _BLOCK_STATUSES)
    if legal:
        status = "legal_block"
    elif block_page:
        status = "blocked"
    else:
        status = "ok"
    return {
        "url": url,
        "status": status,
        "status_code": response.status_code,
        "final_url": final_url,
        "block_page": block_page,
        "markers": markers,
        "server": response.headers.get("Server"),
        "content_type": content_type or None,
        "body_preview": body[:_BODY_PREVIEW_LIMIT],
        "duration_ms": _elapsed_ms(start),
        "error": None,
    }


def _fetch(url: str, timeout_config: TimeoutConfig) -> HttpAttempt:
    """Fetch a URL and classify the response.

    Args:
        url: URL to request.
        timeout_config: Unified timeout configuration.

    Returns:
        Structured HTTP attempt.  Expected request failures are returned in
        the ``error`` field.
    """
    start = perf_counter()
    response: requests.Response | None = None
    try:
        response = _request(url, timeout_config)
        return _process_response(response, url, start)
    except OperationTimeoutError:
        raise
    except (requests.exceptions.RequestException, OSError, ValueError) as exc:
        return _empty_attempt(url, f"{_request_error_prefix(exc)}: {exc}", _elapsed_ms(start))
    finally:
        if response is not None:
            response.close()


def _layer(status: str, reason: str, detail: str, confidence: str, duration_ms: float | None = None) -> LayerReport:
    """Build an HTTP layer report."""
    return {
        "layer": "http",
        "status": status,  # type: ignore[typeddict-item]
        "reason": reason,
        "detail": detail,
        "error": detail if status in {"blocked", "suspicious", "error", "inconclusive"} else None,
        "confidence": confidence,  # type: ignore[typeddict-item]
        "duration_ms": duration_ms,
    }


def _classify(https: HttpAttempt, http: HttpAttempt) -> LayerReport:
    """Infer HTTP-layer status from HTTPS and plain HTTP attempts."""
    if https["status"] == "legal_block" or http["status"] == "legal_block":
        return _layer(
            "blocked",
            "http_legal_block",
            "Server returned HTTP 451 Unavailable For Legal Reasons, a legal-block marker.",
            "high",
        )
    if https["status"] == "blocked" or http["status"] == "blocked":
        markers = sorted(set(https["markers"] + http["markers"]))
        markers_text = ", ".join(markers)
        evidence = f"Block-page markers: {markers_text}" if markers else "Response points to a block-page host."
        return _layer(
            "blocked",
            "http_blockpage",
            f"{evidence}. HTTPS: {https['status']}; HTTP: {http['status']}.",
            "medium",
        )
    if https["status"] == "ok":
        return _layer("ok", "http_ok", f"HTTPS returned HTTP {https['status_code']}.", "high")
    if http["status"] == "ok":
        return _layer(
            "suspicious",
            "http_https_failed",
            f"Plain HTTP works (HTTP {http['status_code']}) but HTTPS failed: {https['error']}. "
            "This is consistent with TLS-layer filtering.",
            "medium",
        )
    return _layer(
        "inconclusive",
        "http_unreachable",
        f"Both HTTPS and HTTP probes failed. HTTPS: {https['error']}; HTTP: {http['error']}.",
        "low",
    )


def check_http(
    target: str,
    *,
    timeout_config: TimeoutConfig | None = None,
    check_plain_http: bool = True,
) -> HttpCheckReport:
    """Probe a target over HTTPS and plain HTTP for block pages.

    The probe follows redirects and inspects the final URL plus a bounded
    body preview.  Certificate verification is disabled because ISP block
    pages often use self-signed certificates; this is a diagnostic probe,
    not a trust decision.

    Args:
        target: Hostname or URL.
        timeout_config: Unified timeout configuration.
        check_plain_http: Also probe port 80 over plain HTTP.

    Returns:
        Structured HTTP report.  Expected failures are returned, not raised.
    """
    config = timeout_config or TimeoutConfig()
    start = perf_counter()
    try:
        normalized = normalize_target(target)
    except ValueError as exc:
        https = _empty_attempt(target, str(exc))
        http = _empty_attempt(target, str(exc))
        layer = _layer("error", "http_invalid_target", str(exc), "high")
        return {"layer": layer, "target": target, "https": https, "http": http}

    https_port = normalized.port if normalized.scheme == "https" else _HTTPS_PORT
    https_url = build_url(normalized, scheme="https", port=https_port)
    http_url = build_url(normalized, scheme="http", port=_HTTP_PORT)
    deadline = deadline_for(config)

    try:
        with timeout_context(config):
            https = _fetch(https_url, bounded_timeout(config, deadline))
            http = (
                _fetch(http_url, bounded_timeout(config, deadline))
                if check_plain_http
                else _empty_attempt(http_url, "plain HTTP probe disabled")
            )
    except OperationTimeoutError:
        duration = _elapsed_ms(start)
        layer = _layer("error", "http_timeout", "HTTP probe exceeded its lifetime timeout.", "high", duration)
        return {
            "layer": layer,
            "target": target,
            "https": _empty_attempt(https_url, "lifetime timeout"),
            "http": _empty_attempt(http_url, "lifetime timeout"),
        }

    layer = _classify(https, http)
    layer["duration_ms"] = _elapsed_ms(start)
    return {"layer": layer, "target": target, "https": https, "http": http}
