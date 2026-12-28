"""HTTP/HTTPS response timing and diagnostics."""

import socket
import time
from dataclasses import dataclass, field
from urllib.parse import ParseResult, urlparse

from requests import Response, Session
from requests.exceptions import RequestException

from nadzoring.utils.timeout import (
    OperationTimeoutError,
    TimeoutConfig,
    timeout_context,
)

_CONTROL_CHAR_LIMIT: int = 32
_DELETE_CHAR_CODE: int = 127


@dataclass
class HttpPingResult:
    """Result of a single HTTP ping operation."""

    url: str
    final_url: str | None
    status_code: int | None
    dns_ms: float | None
    ttfb_ms: float | None
    total_ms: float | None
    content_length: int | None
    headers: dict[str, str] = field(default_factory=dict)
    error: str | None = None


def _measure_dns(hostname: str) -> float | None:
    """
    Measure DNS resolution time in milliseconds.

    Args:
        hostname: Hostname to resolve.

    Returns:
        Resolution time in milliseconds, or None if resolution failed.

    """
    start: float = time.perf_counter()
    try:
        socket.gethostbyname(hostname)
    except socket.gaierror:
        return None
    return round((time.perf_counter() - start) * 1000, 2)


def _target_text_error(target: str) -> str | None:
    """Validate raw URL text before parsing."""
    if not target:
        return "Invalid URL: value is empty"
    if any(character.isspace() for character in target):
        return "Invalid URL: whitespace is not allowed"
    if any(ord(character) < _CONTROL_CHAR_LIMIT or ord(character) == _DELETE_CHAR_CODE for character in target):
        return "Invalid URL: control characters are not allowed"
    return None


def _parsed_url_error(parsed: ParseResult) -> str | None:
    """Validate a parsed URL's scheme, hostname and port."""
    if parsed.scheme not in {"http", "https"}:
        return "Invalid URL: only http and https schemes are supported"
    if not parsed.hostname:
        return "Invalid URL: hostname is required"
    try:
        bool(parsed.port)
    except ValueError:
        return "Invalid URL: port is invalid"
    if parsed.hostname and "%" in parsed.hostname:
        return "Invalid URL: malformed hostname"
    if ":" not in parsed.hostname:
        try:
            parsed.hostname.encode("idna")
        except UnicodeError:
            return "Invalid URL: hostname is invalid"
    return None


def _validate_url(raw_url: str) -> tuple[str, str | None]:
    """Normalise and validate a target URL before issuing a request."""
    target = str(raw_url or "").strip()
    text_error = _target_text_error(target)
    if text_error is not None:
        return target, text_error
    if "://" not in target:
        target = f"http://{target}"
    try:
        parsed = urlparse(target)
    except ValueError:
        return target, "Invalid URL: malformed URL"
    return target, _parsed_url_error(parsed)


def _error_result(url: str, dns_ms: float | None, error: str) -> HttpPingResult:
    """Build an unsuccessful HTTP ping result with consistent fields."""
    return HttpPingResult(
        url=url,
        final_url=None,
        status_code=None,
        dns_ms=dns_ms,
        ttfb_ms=None,
        total_ms=None,
        content_length=None,
        error=error,
    )


def _response_result(
    response: Response,
    url: str,
    start: float,
    *,
    include_headers: bool,
    dns_ms: float | None,
) -> HttpPingResult:
    """Build a ping result from an active response."""
    ttfb_ms: float = round((time.perf_counter() - start) * 1000, 2)
    content: bytes = response.content
    total_ms: float = round((time.perf_counter() - start) * 1000, 2)
    headers: dict[str, str] = dict(response.headers) if include_headers else {}
    final = str(response.url)
    return HttpPingResult(
        url=url,
        final_url=None if final == url else final,
        status_code=response.status_code,
        dns_ms=dns_ms,
        ttfb_ms=ttfb_ms,
        total_ms=total_ms,
        content_length=len(content),
        headers=headers,
    )


def _perform_request(
    session: Session,
    url: str,
    timeout_config: TimeoutConfig,
    *,
    verify_ssl: bool,
    follow_redirects: bool,
    include_headers: bool,
    dns_ms: float | None,
) -> HttpPingResult:
    """Measure one request and convert lifetime expiry to a result."""
    start: float = time.perf_counter()
    try:
        with (
            timeout_context(timeout_config),
            session.get(
                url,
                stream=True,
                timeout=(timeout_config.connect, timeout_config.read),
                verify=verify_ssl,
                allow_redirects=follow_redirects,
            ) as response,
        ):
            return _response_result(
                response,
                url,
                start,
                include_headers=include_headers,
                dns_ms=dns_ms,
            )
    except OperationTimeoutError as exc:
        return _error_result(url, dns_ms, str(exc))


def http_ping(
    url: str,
    timeout_config: TimeoutConfig | None = None,
    *,
    verify_ssl: bool = True,
    follow_redirects: bool = True,
    include_headers: bool = True,
) -> HttpPingResult:
    """
    Perform an HTTP request and collect detailed timing metrics.

    Measures DNS resolution time separately, then tracks time-to-first-byte
    (TTFB) and total download duration using streaming response mode.

    Args:
        url: Target URL to probe. HTTP scheme is added if missing.
        timeout_config: Unified timeout config. If is ``None``, set default timeouts.
        verify_ssl: Whether to verify SSL certificates. Defaults to True.
        follow_redirects: Whether to follow HTTP redirects. Defaults to True.
        include_headers: Whether to include response headers. Defaults to True.

    Returns:
        HttpPingResult with timing breakdown and response metadata. Invalid
        URLs and request failures are returned as error results rather than
        raising exceptions.

    Examples:
        >>> result = http_ping("https://example.com")
        >>> result.status_code
        200

    """
    if timeout_config is None:
        timeout_config = TimeoutConfig()

    url, invalid_reason = _validate_url(url)
    if invalid_reason is not None:
        return _error_result(url, None, invalid_reason)

    parsed: ParseResult = urlparse(url)
    hostname: str = parsed.hostname or ""

    dns_ms: float | None = _measure_dns(hostname) if hostname else None

    session = Session()

    try:
        return _perform_request(
            session,
            url,
            timeout_config,
            verify_ssl=verify_ssl,
            follow_redirects=follow_redirects,
            include_headers=include_headers,
            dns_ms=dns_ms,
        )
    except (RequestException, UnicodeError, ValueError, AssertionError, OSError) as exc:
        return _error_result(url, dns_ms, str(exc))
    finally:
        session.close()
