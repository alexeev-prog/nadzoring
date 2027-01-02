"""HTTP inspection command group."""

from __future__ import annotations

from functools import partial
from typing import Any

import click

from nadzoring.config import active_config
from nadzoring.network_base.http_tools import (
    http_headers,
    http_methods,
    http_sitemap,
    http_status,
)
from nadzoring.security.crypto import CryptoPolicy, audit_tls
from nadzoring.security.http_headers import check_http_security_headers
from nadzoring.utils.decorators import common_cli_options
from nadzoring.utils.parallel import run_parallel
from nadzoring.utils.timeout import TimeoutConfig

_DEFAULT_MAX_URLS: int = 50
_DEFAULT_TLS_PORT: int = 443


@click.group(name="http")
def http_group() -> None:
    """HTTP status, headers, methods and sitemap inspection."""


def _status_row(
    url: str,
    timeout_config: TimeoutConfig,
    method: str,
    *,
    no_redirects: bool,
    no_verify: bool,
) -> dict[str, Any]:
    """Fetch one URL and build its status row."""
    report = http_status(
        url,
        method=method,
        follow_redirects=not no_redirects,
        verify_ssl=not no_verify,
        timeout_config=timeout_config,
    )
    redirects = report.get("redirects") or []
    return {
        "url": report["url"],
        "method": report["method"],
        "status_code": report["status_code"] or report["error"] or "error",
        "final_url": report["final_url"] or "—",
        "redirects": len(redirects),
        "size_bytes": "—" if report["size_bytes"] is None else report["size_bytes"],
        "elapsed_ms": "—" if report["elapsed_ms"] is None else report["elapsed_ms"],
    }


@http_group.command(name="status")
@common_cli_options(include_quiet=True, include_timeout=True, include_watch=True)
@click.argument("urls", nargs=-1, required=True)
@click.option("--method", "-X", default="GET", show_default=True, help="HTTP method.")
@click.option("--no-redirects", is_flag=True, help="Do not follow redirects.")
@click.option("--no-verify", is_flag=True, help="Disable TLS verification.")
def http_status_command(
    urls: tuple[str, ...],
    method: str,
    timeout_config: TimeoutConfig,
    *,
    no_redirects: bool,
    no_verify: bool,
) -> list[dict[str, Any]]:
    """Fetch URLs and report status, timing and redirects."""
    checker = partial(_status_row, method=method, no_redirects=no_redirects, no_verify=no_verify)
    return run_parallel(checker, urls, timeout_config)


def _headers_rows(
    url: str,
    timeout_config: TimeoutConfig,
    *,
    security: bool,
    no_verify: bool,
) -> list[dict[str, Any]]:
    """Inspect one URL and build its header rows."""
    if security:
        analysis = check_http_security_headers(
            url,
            timeout_config=timeout_config,
            verify_ssl=not no_verify,
        )
        return [{
            "url": analysis["url"],
            "status_code": analysis["status_code"] or analysis["error"] or "error",
            "score": analysis["score"],
            "missing": ", ".join(analysis["missing"]),
            "deprecated": ", ".join(analysis["deprecated"]),
        }]
    report = http_headers(url, verify_ssl=not no_verify, timeout_config=timeout_config)
    if report["error"]:
        return [{"url": report["url"], "header": "error", "value": report["error"]}]
    rows = [{"url": report["final_url"], "header": ":status", "value": report["status_code"]}]
    rows.extend(
        {"url": report["final_url"], "header": header, "value": value}
        for header, value in report["headers"].items()
    )
    return rows


@http_group.command(name="headers")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("urls", nargs=-1, required=True)
@click.option("--security", is_flag=True, help="Also analyse security headers and score.")
@click.option("--no-verify", is_flag=True, help="Disable TLS verification.")
def http_headers_command(
    urls: tuple[str, ...],
    timeout_config: TimeoutConfig,
    *,
    security: bool,
    no_verify: bool,
) -> list[dict[str, Any]]:
    """List all response headers, or security-header analysis with --security."""
    checker = partial(_headers_rows, security=security, no_verify=no_verify)
    groups = run_parallel(checker, urls, timeout_config)
    return [row for rows in groups for row in rows]


def _methods_row(url: str, timeout_config: TimeoutConfig, *, no_verify: bool) -> dict[str, Any]:
    """Probe methods for one URL and build its row."""
    report = http_methods(url, verify_ssl=not no_verify, timeout_config=timeout_config)
    probed = report.get("probed", {})
    return {
        "url": report["url"],
        "allow": ", ".join(report.get("allow", [])) or "—",
        "options": probed.get("OPTIONS", "—"),
        "head": probed.get("HEAD", "—"),
        "get": probed.get("GET", "—"),
        "error": report.get("error") or "",
    }


@http_group.command(name="methods")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("urls", nargs=-1, required=True)
@click.option("--no-verify", is_flag=True, help="Disable TLS verification.")
def http_methods_command(
    urls: tuple[str, ...],
    timeout_config: TimeoutConfig,
    *,
    no_verify: bool,
) -> list[dict[str, Any]]:
    """Probe OPTIONS/HEAD/GET and report the advertised Allow header."""
    checker = partial(_methods_row, no_verify=no_verify)
    return run_parallel(checker, urls, timeout_config)


def _sitemap_rows(
    url: str,
    timeout_config: TimeoutConfig,
    *,
    max_urls: int,
    no_verify: bool,
) -> list[dict[str, Any]]:
    """Read one sitemap and return its rows."""
    return http_sitemap(
        url,
        max_urls=max_urls,
        verify_ssl=not no_verify,
        timeout_config=timeout_config,
    )


@http_group.command(name="sitemap")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("urls", nargs=-1, required=True)
@click.option(
    "--max-urls",
    type=int,
    default=_DEFAULT_MAX_URLS,
    show_default=True,
    help="Maximum URLs to check per sitemap.",
)
@click.option("--no-verify", is_flag=True, help="Disable TLS verification.")
def http_sitemap_command(
    urls: tuple[str, ...],
    max_urls: int,
    timeout_config: TimeoutConfig,
    *,
    no_verify: bool,
) -> list[dict[str, Any]]:
    """Read sitemap.xml files and check the listed URLs."""
    checker = partial(_sitemap_rows, max_urls=max_urls, no_verify=no_verify)
    groups = run_parallel(checker, urls, timeout_config)
    return [row for rows in groups for row in rows]


@http_group.command(name="tls")
@common_cli_options(include_timeout=True)
@click.option("--port", type=int, default=_DEFAULT_TLS_PORT, show_default=True, help="TLS port.")
@click.argument("host")
def http_tls_command(host: str, port: int, timeout_config: TimeoutConfig) -> list[dict[str, Any]]:
    """Audit TLS version, cipher and certificate policy for a host."""
    policy = CryptoPolicy.from_config(active_config())
    return [audit_tls(host, port, timeout_config=timeout_config, policy=policy)]
