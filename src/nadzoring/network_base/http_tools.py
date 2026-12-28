"""HTTP inspection helpers: status, headers, methods and sitemaps."""

from __future__ import annotations

from typing import Any
from urllib.parse import urljoin
from xml.etree import ElementTree as ET

import requests

from nadzoring.utils.timeout import (
    OperationTimeoutError,
    TimeoutConfig,
    timeout_context,
)

_MAX_SITEMAP_BYTES: int = 2_000_000
_MAX_SITEMAP_URLS: int = 50
_HTTP_ERROR_THRESHOLD: int = 400


def normalize_url(url: str) -> str:
    """Ensure a URL has a scheme, defaulting to HTTPS."""
    value = url.strip()
    return value if value.startswith(("http://", "https://")) else f"https://{value}"


def http_status(
    url: str,
    *,
    method: str = "GET",
    follow_redirects: bool = True,
    verify_ssl: bool = True,
    timeout_config: TimeoutConfig | None = None,
) -> dict[str, Any]:
    """Fetch a URL and report its status, timing and redirect chain.

    Args:
        url: Target URL or hostname.
        method: HTTP method to use.
        follow_redirects: Follow redirects when ``True``.
        verify_ssl: Verify the TLS certificate.
        timeout_config: Unified timeout configuration.

    Returns:
        Report with ``url``, ``method``, ``status_code``, ``reason``,
        ``final_url``, ``redirects``, ``size_bytes``, ``elapsed_ms`` and
        ``error``.
    """
    config = timeout_config or TimeoutConfig()
    target = normalize_url(url)
    report: dict[str, Any] = {
        "url": target,
        "method": method.upper(),
        "status_code": None,
        "reason": None,
        "final_url": None,
        "redirects": [],
        "size_bytes": None,
        "elapsed_ms": None,
        "error": None,
    }
    try:
        with timeout_context(config):
            response = requests.request(
                method.upper(),
                target,
                timeout=(config.connect, config.read),
                verify=verify_ssl,
                allow_redirects=follow_redirects,
            )
    except OperationTimeoutError:
        report["error"] = "Operation exceeded lifetime timeout"
        return report
    except requests.RequestException as exc:
        report["error"] = exc.__class__.__name__
        return report

    history = [
        {"status_code": item.status_code, "location": item.headers.get("Location", "")} for item in response.history
    ]
    report.update({
        "status_code": response.status_code,
        "reason": response.reason,
        "final_url": str(response.url),
        "redirects": history,
        "size_bytes": len(response.content),
        "elapsed_ms": round(response.elapsed.total_seconds() * 1000, 2),
    })
    return report


def http_headers(
    url: str,
    *,
    verify_ssl: bool = True,
    timeout_config: TimeoutConfig | None = None,
) -> dict[str, Any]:
    """Fetch all response headers for a URL.

    Args:
        url: Target URL or hostname.
        verify_ssl: Verify the TLS certificate.
        timeout_config: Unified timeout configuration.

    Returns:
        Report with ``url``, ``status_code``, ``final_url``, ``headers`` and
        ``error``.
    """
    config = timeout_config or TimeoutConfig()
    target = normalize_url(url)
    report: dict[str, Any] = {
        "url": target,
        "status_code": None,
        "final_url": None,
        "headers": {},
        "error": None,
    }
    try:
        with timeout_context(config):
            response = requests.get(
                target,
                timeout=(config.connect, config.read),
                verify=verify_ssl,
                allow_redirects=True,
            )
    except OperationTimeoutError:
        report["error"] = "Operation exceeded lifetime timeout"
        return report
    except requests.RequestException as exc:
        report["error"] = exc.__class__.__name__
        return report

    report.update({
        "status_code": response.status_code,
        "final_url": str(response.url),
        "headers": dict(response.headers),
    })
    return report


def http_methods(
    url: str,
    *,
    verify_ssl: bool = True,
    timeout_config: TimeoutConfig | None = None,
) -> dict[str, Any]:
    """Probe OPTIONS, HEAD and GET support for a URL.

    Args:
        url: Target URL or hostname.
        verify_ssl: Verify the TLS certificate.
        timeout_config: Unified timeout configuration.

    Returns:
        Report with ``url``, ``allow`` (from the OPTIONS response),
        ``probed`` (method to status code) and ``error``.
    """
    config = timeout_config or TimeoutConfig()
    target = normalize_url(url)
    report: dict[str, Any] = {
        "url": target,
        "allow": [],
        "probed": {},
        "error": None,
    }
    session = requests.Session()
    try:
        with timeout_context(config):
            probed, allow = _probe_all_methods(session, target, config, verify_ssl=verify_ssl)
        report["probed"] = probed
        report["allow"] = allow
    except OperationTimeoutError:
        report["error"] = "Operation exceeded lifetime timeout"
    finally:
        session.close()
    return report


def _probe_one_method(
    session: requests.Session,
    method: str,
    target: str,
    config: TimeoutConfig,
    *,
    verify_ssl: bool,
) -> tuple[str, int, list[str]]:
    """Probe one HTTP method and return its status and Allow header."""
    try:
        response = session.request(
            method,
            target,
            timeout=(config.connect, config.read),
            verify=verify_ssl,
            allow_redirects=False,
        )
    except requests.RequestException as exc:
        return method, -1, [exc.__class__.__name__]
    allow: list[str] = []
    if method == "OPTIONS":
        allow_header = response.headers.get("Allow", "")
        allow_tokens = allow_header.split(",")
        allow = [token.strip().upper() for token in allow_tokens if token.strip()]
    return method, response.status_code, allow


def _probe_all_methods(
    session: requests.Session,
    target: str,
    config: TimeoutConfig,
    *,
    verify_ssl: bool,
) -> tuple[dict[str, int | str], list[str]]:
    """Probe OPTIONS, HEAD and GET and collect results."""
    probed: dict[str, int | str] = {}
    allow: list[str] = []
    for method in ("OPTIONS", "HEAD", "GET"):
        name, status, methods = _probe_one_method(session, method, target, config, verify_ssl=verify_ssl)
        probed[name] = status if status >= 0 else methods[0]
        if methods and status >= 0:
            allow = methods
    return probed, allow


def _xml_locs(text: str) -> tuple[list[str], list[str]]:
    """Extract ``<loc>`` values and child sitemap URLs from XML text."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return [], []
    namespace = ""
    if root.tag.startswith("{"):
        prefix = root.tag.split("}", 1)[0]
        namespace = f"{prefix}}}"
    urls: list[str] = []
    sitemaps: list[str] = []
    for element in root.iter():
        if element.tag == f"{namespace}loc" and element.text:
            value = element.text.strip()
            if value:
                urls.append(value)
    if root.tag == f"{namespace}sitemapindex":
        sitemaps, urls = urls, []
    return urls, sitemaps


def http_sitemap(
    url: str,
    *,
    max_urls: int = _MAX_SITEMAP_URLS,
    verify_ssl: bool = True,
    timeout_config: TimeoutConfig | None = None,
) -> list[dict[str, Any]]:
    """Read a sitemap and check every listed URL.

    A plain hostname is expanded to ``/sitemap.xml``.  Sitemap indexes are
    followed one level deep.

    Args:
        url: Sitemap URL or site root.
        max_urls: Maximum number of URLs to check.
        verify_ssl: Verify TLS certificates.
        timeout_config: Unified timeout configuration.

    Returns:
        One row per URL with its HTTP status.
    """
    config = timeout_config or TimeoutConfig()
    target = normalize_url(url)
    sitemap_url = target if target.endswith(".xml") else f"{target.rstrip('/')}/sitemap.xml"
    rows: list[dict[str, Any]] = []
    try:
        response = requests.get(
            sitemap_url,
            timeout=(config.connect, config.read),
            verify=verify_ssl,
        )
        response.raise_for_status()
    except requests.RequestException as exc:
        return [{"sitemap": sitemap_url, "url": "—", "status": "error", "detail": exc.__class__.__name__}]

    urls, child_sitemaps = _xml_locs(response.text[:_MAX_SITEMAP_BYTES])
    for child in child_sitemaps[:5]:
        try:
            child_response = requests.get(
                urljoin(sitemap_url, child),
                timeout=(config.connect, config.read),
                verify=verify_ssl,
            )
            child_response.raise_for_status()
        except requests.RequestException:
            continue
        child_urls, _ = _xml_locs(child_response.text[:_MAX_SITEMAP_BYTES])
        urls.extend(child_urls)

    seen: set[str] = set()
    for page_url in urls:
        if page_url in seen:
            continue
        seen.add(page_url)
        if len(rows) >= max_urls:
            break
        try:
            page = requests.head(
                page_url,
                timeout=(config.connect, config.read),
                verify=verify_ssl,
                allow_redirects=True,
            )
            status = page.status_code
        except requests.RequestException as exc:
            rows.append({
                "sitemap": sitemap_url,
                "url": page_url,
                "status": "error",
                "detail": exc.__class__.__name__,
            })
            continue
        rows.append({
            "sitemap": sitemap_url,
            "url": page_url,
            "status": status,
            "detail": "ok" if status < _HTTP_ERROR_THRESHOLD else "http error",
        })
    if not rows:
        rows.append({"sitemap": sitemap_url, "url": "—", "status": "empty", "detail": "no URLs found"})
    return rows
