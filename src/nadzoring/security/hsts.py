"""HSTS header analysis and preload readiness checks."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

import requests

from nadzoring.utils.timeout import (
    OperationTimeoutError,
    TimeoutConfig,
    timeout_context,
)

_PRELOAD_MIN_MAX_AGE: int = 31536000


def _normalize_url(url: str) -> str:
    """Ensure the URL has a scheme, defaulting to HTTPS."""
    if url.startswith(("http://", "https://")):
        return url
    return f"https://{url}"


def _parse_hsts(value: str) -> dict[str, Any]:
    """Parse a Strict-Transport-Security header value.

    Args:
        value: Raw header value.

    Returns:
        Dictionary with ``max_age``, ``include_subdomains``, ``preload`` and
        ``directives``.
    """
    result: dict[str, Any] = {
        "max_age": None,
        "include_subdomains": False,
        "preload": False,
        "directives": [],
    }
    directives = [item.strip() for item in value.split(";") if item.strip()]
    result["directives"] = directives
    for directive in directives:
        name, _, raw = directive.partition("=")
        key = name.strip().lower()
        if key == "max-age":
            try:
                result["max_age"] = int(raw.strip().strip('"'))
            except ValueError:
                result["max_age"] = None
        elif key == "includesubdomains":
            result["include_subdomains"] = True
        elif key == "preload":
            result["preload"] = True
    return result


def _http_redirects_to_https(base: str, config: TimeoutConfig) -> bool | None:
    """Check whether plain HTTP redirects to HTTPS."""
    parsed = urlparse(base)
    if not parsed.hostname:
        return None
    plain = f"http://{parsed.hostname}"
    if parsed.port:
        plain = f"{plain}:{parsed.port}"
    try:
        response = requests.get(
            plain,
            timeout=(config.connect, config.read),
            allow_redirects=False,
        )
    except requests.RequestException:
        return None
    location = response.headers.get("Location", "")
    return response.status_code in {301, 302, 307, 308} and location.startswith("https://")


def check_hsts(
    url: str,
    *,
    timeout_config: TimeoutConfig | None = None,
    verify_ssl: bool = True,
) -> dict[str, Any]:
    """Fetch a URL and evaluate its HSTS header.

    Args:
        url: Target URL or hostname.
        timeout_config: Unified timeout configuration.
        verify_ssl: Verify the TLS certificate.

    Returns:
        Report with ``url``, ``status_code``, ``header``, ``max_age``,
        ``include_subdomains``, ``preload``, ``preload_ready``,
        ``https_redirect`` and ``error``.
    """
    config = timeout_config or TimeoutConfig()
    target = _normalize_url(url)
    report: dict[str, Any] = {
        "url": target,
        "status_code": None,
        "header": None,
        "max_age": None,
        "include_subdomains": False,
        "preload": False,
        "preload_ready": False,
        "https_redirect": None,
        "status": "error",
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
    except requests.RequestException:
        report["error"] = "Request failed"
        return report

    report["url"] = str(response.url)
    report["status_code"] = response.status_code
    header = response.headers.get("Strict-Transport-Security")
    report["header"] = header
    if header:
        parsed = _parse_hsts(header)
        report.update({
            "max_age": parsed["max_age"],
            "include_subdomains": parsed["include_subdomains"],
            "preload": parsed["preload"],
        })
        max_age = parsed["max_age"]
        report["preload_ready"] = bool(
            isinstance(max_age, int)
            and max_age >= _PRELOAD_MIN_MAX_AGE
            and parsed["include_subdomains"]
            and parsed["preload"],
        )
        report["status"] = "ok" if isinstance(max_age, int) and max_age > 0 else "weak"
    else:
        report["status"] = "missing"

    report["https_redirect"] = _http_redirects_to_https(str(response.url), config)
    return report


def hsts_rows(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten an HSTS report into table rows.

    Args:
        report: Value returned by :func:`check_hsts`.

    Returns:
        One row per relevant attribute.
    """
    rows = [
        {"attribute": "status", "value": report.get("status", "error")},
        {"attribute": "status_code", "value": report.get("status_code") or "—"},
        {"attribute": "header", "value": report.get("header") or "—"},
        {"attribute": "max_age", "value": "—" if report.get("max_age") is None else report.get("max_age")},
        {"attribute": "include_subdomains", "value": "yes" if report.get("include_subdomains") else "no"},
        {"attribute": "preload", "value": "yes" if report.get("preload") else "no"},
        {"attribute": "preload_ready", "value": "yes" if report.get("preload_ready") else "no"},
        {"attribute": "https_redirect", "value": "yes" if report.get("https_redirect") else "no"},
    ]
    if report.get("error"):
        rows.append({"attribute": "error", "value": report["error"]})
    return rows
