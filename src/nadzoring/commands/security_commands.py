"""Security-related CLI commands."""

import sys
from datetime import UTC, datetime
from functools import partial
from logging import Logger
from typing import Any, Never

import click
from tqdm import tqdm

from nadzoring.config import active_config
from nadzoring.logger import get_logger
from nadzoring.security.caa import caa_rows, check_caa
from nadzoring.security.check_website_ssl_cert import (
    check_ssl_certificate_safe,
    check_ssl_expiry_with_fallback,
)
from nadzoring.security.ct_log import ct_log_certificates, ct_log_rows
from nadzoring.security.dane import check_dane, dane_rows
from nadzoring.security.email_security import check_email_security
from nadzoring.security.hash_tools import hash_file, hash_text
from nadzoring.security.hsts import check_hsts, hsts_rows
from nadzoring.security.http_headers import check_http_security_headers
from nadzoring.security.open_ports import check_open_ports
from nadzoring.security.owasp import OwaspRuntimeContext, audit_owasp_2026, owasp_rows
from nadzoring.security.password_strength import analyze_secret, password_rows
from nadzoring.security.ssl_monitor import SSLMonitor
from nadzoring.security.subdomain_scan import scan_subdomains
from nadzoring.utils.decorators import common_cli_options
from nadzoring.utils.timeout import TimeoutConfig

logger: Logger = get_logger(__name__)

_DEFAULT_SUBDOMAIN_THREADS: int = 20
_DEFAULT_WATCH_INTERVAL: int = 3600
_DEFAULT_CT_LOG_LIMIT: int = 50
_DEFAULT_OPEN_PORT_WORKERS: int = 50


def _format_ssl_result(
    domain: str,
    days_before: int,
    timeout_config: TimeoutConfig,
    *,
    no_verify: bool,
    full: bool,
) -> dict[str, Any]:
    """Check and format one domain's certificate."""
    if no_verify:
        result: dict[str, Any] = check_ssl_expiry_with_fallback(domain, days_before, timeout_config=timeout_config)
    else:
        result = check_ssl_certificate_safe(domain, days_before, verify=True, timeout_config=timeout_config)

    if full:
        return result
    filtered: dict[str, Any] = {
        "domain": result["domain"],
        "status": result.get("status", "unknown"),
        "remaining_days": result.get("remaining_days"),
        "expiry_date": result.get("expiry_date"),
        "verification": result.get("verification"),
        "issuer_cn": result.get("issuer", {}).get("CN", "Unknown"),
        "subject_cn": result.get("subject", {}).get("CN", "Unknown"),
        "key": (
            "{algorithm}/{curve_or_size}".format(
                algorithm=result.get("public_key", {}).get("algorithm", "?"),
                curve_or_size=(
                    result.get("public_key", {}).get("curve")
                    or str(result.get("public_key", {}).get("key_size", "?"))
                ),
            )
            if result.get("public_key")
            else None
        ),
        "domain_match": result.get("domain_match"),
        "protocols_supported": ", ".join(result.get("protocols", {}).get("supported", [])) or None,
        "has_outdated_protocols": result.get("protocols", {}).get("has_outdated"),
    }
    warning = result.get("warning")
    if warning is not None:
        filtered["warning"] = warning
    error = result.get("error")
    if error is not None:
        filtered["error"] = error
    return {key: value for key, value in filtered.items() if value is not None}


def _print_ssl_alert(domain: str, message: str, *, quiet: bool) -> None:
    """Print a certificate monitoring alert unless quiet."""
    if not quiet:
        timestamp = datetime.now(tz=UTC).strftime("%H:%M:%S")
        click.secho(f"⚠  [{timestamp}] {domain}: {message}", fg="yellow")


@click.group(name="security")
def security_group() -> None:
    """Security network commands."""


@security_group.command(name="check-ssl")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("domains", nargs=-1, required=True)
@click.option(
    "--days-before",
    "-d",
    type=int,
    default=7,
    show_default=True,
    help="Days before expiry to flag as warning",
)
@click.option(
    "--no-verify",
    is_flag=True,
    help="Disable SSL certificate verification",
)
@click.option(
    "--full",
    is_flag=True,
    help="Show full certificate details",
)
def check_ssl_command(
    domains: tuple[str, ...],
    days_before: int,
    timeout_config: TimeoutConfig,
    *,
    no_verify: bool,
    full: bool,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Check SSL/TLS certificate for one or more domains."""
    results: list[dict[str, Any]] = []
    total: int = len(domains)

    pbar: tqdm[Never] | None = None if quiet else tqdm(total=total, desc="Checking SSL certificates", unit="domain")

    for domain in domains:
        try:
            results.append(
                _format_ssl_result(
                    domain,
                    days_before,
                    timeout_config,
                    no_verify=no_verify,
                    full=full,
                )
            )
        except Exception as exc:
            results.append({
                "domain": domain,
                "status": "error",
                "error": str(exc),
            })

        if pbar:
            pbar.set_description(f"Checking {domain}")
            pbar.update(1)

    if pbar:
        pbar.close()

    return results


@security_group.command(name="check-headers")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("urls", nargs=-1, required=True)
@click.option(
    "--no-verify",
    is_flag=True,
    help="Disable SSL certificate verification",
)
def check_headers_command(
    urls: tuple[str, ...],
    timeout_config: TimeoutConfig,
    *,
    no_verify: bool,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Check HTTP security headers for one or more URLs."""
    results: list[dict[str, Any]] = []
    total: int = len(urls)

    pbar: tqdm[Never] | None = None if quiet else tqdm(total=total, desc="Checking security headers", unit="url")

    for url in urls:
        result: dict[str, Any] = check_http_security_headers(
            url,
            timeout_config=timeout_config,
            verify_ssl=not no_verify,
        )
        results.append(result)

        if pbar:
            pbar.set_description(f"Checking {url}")
            pbar.update(1)

    if pbar:
        pbar.close()

    return results


@security_group.command(name="check-email")
@common_cli_options(include_quiet=True)
@click.argument("domains", nargs=-1, required=True)
def check_email_command(
    domains: tuple[str, ...],
    *,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Check email security (SPF, DKIM, DMARC) for one or more domains."""
    results: list[dict[str, Any]] = []
    total: int = len(domains)

    pbar: tqdm[Never] | None = None if quiet else tqdm(total=total, desc="Checking email security", unit="domain")

    for domain in domains:
        result: dict[str, Any] = check_email_security(domain)
        results.append(result)

        if pbar:
            pbar.set_description(f"Checking {domain}")
            pbar.update(1)

    if pbar:
        pbar.close()

    return results


@security_group.command(name="subdomains")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("domain", required=True)
@click.option(
    "--wordlist",
    type=click.Path(exists=True),
    help="Custom wordlist file for subdomain brute-force",
)
@click.option(
    "--threads",
    type=int,
    default=_DEFAULT_SUBDOMAIN_THREADS,
    show_default=True,
    help="Number of concurrent threads",
)
@click.option(
    "--no-bruteforce",
    is_flag=True,
    help="Skip DNS brute-force, use CT logs only",
)
def subdomains_command(
    domain: str,
    wordlist: str | None,
    threads: int,
    timeout_config: TimeoutConfig,
    *,
    no_bruteforce: bool,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Discover subdomains via CT logs and brute-force DNS for a domain."""
    if not quiet:
        click.echo(f"Discovering subdomains for {domain}...", err=True)

    wordlist_arg: str | None = "" if no_bruteforce else wordlist

    return scan_subdomains(
        domain,
        wordlist_path=wordlist_arg,
        max_threads=threads,
        timeout_config=timeout_config,
    )


@security_group.command(name="watch-ssl")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("domains", nargs=-1, required=True)
@click.option(
    "--interval",
    "-i",
    type=int,
    default=_DEFAULT_WATCH_INTERVAL,
    show_default=True,
    help="Check interval in seconds",
)
@click.option(
    "--cycles",
    "-c",
    type=int,
    default=0,
    show_default=True,
    help="Number of cycles to run (0 = infinite)",
)
@click.option(
    "--days-before",
    "-d",
    type=int,
    default=7,
    show_default=True,
    help="Days before expiry to alert",
)
def watch_ssl_command(
    domains: tuple[str, ...],
    interval: int,
    cycles: int,
    days_before: int,
    timeout_config: TimeoutConfig,
    *,
    quiet: bool,
) -> list[dict[str, Any]]:
    """Monitor SSL certificates continuously for changes and expiry."""
    monitor = SSLMonitor(
        list(domains),
        interval,
        days_before,
        timeout_config=timeout_config,
    )

    monitor.set_alert_callback(partial(_print_ssl_alert, quiet=quiet))

    if not quiet:
        click.echo(
            f"Monitoring SSL for {len(domains)} domain(s). Press Ctrl+C to stop.",
            err=True,
        )

    try:
        if cycles > 0:
            results: list[dict[str, Any]] = monitor.run_cycles(cycles)
        else:
            monitor.run()
            results = monitor.history()
    except KeyboardInterrupt:
        if not quiet:
            click.echo("\nMonitoring stopped by user.", err=True)
        results = monitor.history()

    return results


@security_group.command(name="check-caa")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("domains", nargs=-1, required=True)
def check_caa_command(
    domains: tuple[str, ...],
    timeout_config: TimeoutConfig,
) -> list[dict[str, Any]]:
    """Validate CAA records for one or more domains."""
    rows: list[dict[str, Any]] = []
    for domain in domains:
        rows.extend(caa_rows(check_caa(domain, timeout_config=timeout_config)))
    return rows


@security_group.command(name="check-hsts")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("urls", nargs=-1, required=True)
@click.option("--no-verify", is_flag=True, help="Disable TLS verification.")
def check_hsts_command(
    urls: tuple[str, ...],
    timeout_config: TimeoutConfig,
    *,
    no_verify: bool,
) -> list[dict[str, Any]]:
    """Check Strict-Transport-Security and HSTS preload readiness."""
    rows: list[dict[str, Any]] = []
    for url in urls:
        report = check_hsts(url, timeout_config=timeout_config, verify_ssl=not no_verify)
        rows.extend({"url": report["url"], **row} for row in hsts_rows(report))
    return rows


@security_group.command(name="ct-log")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("domains", nargs=-1, required=True)
@click.option(
    "--limit",
    "-l",
    type=int,
    default=_DEFAULT_CT_LOG_LIMIT,
    show_default=True,
    help="Maximum certificates per domain.",
)
def ct_log_command(
    domains: tuple[str, ...],
    limit: int,
    timeout_config: TimeoutConfig,
) -> list[dict[str, Any]]:
    """List certificates issued for a domain in Certificate Transparency logs."""
    rows: list[dict[str, Any]] = []
    for domain in domains:
        report = ct_log_certificates(domain, limit=limit, timeout_config=timeout_config)
        rows.extend(ct_log_rows(report))
    return rows


@security_group.command(name="check-open-ports")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("hosts", nargs=-1, required=True)
@click.option("--ports", default=None, help="Comma-separated port list (default: common ports).")
@click.option(
    "--workers",
    type=int,
    default=_DEFAULT_OPEN_PORT_WORKERS,
    show_default=True,
    help="Concurrent scan workers.",
)
@click.option("--no-banner", is_flag=True, help="Skip banner detection on open ports.")
def check_open_ports_command(
    hosts: tuple[str, ...],
    ports: str | None,
    workers: int,
    timeout_config: TimeoutConfig,
    *,
    no_banner: bool,
) -> list[dict[str, Any]]:
    """Find open ports and identify the services behind them."""
    selected: list[int] | None = None
    if ports:
        try:
            selected = [int(part.strip()) for part in ports.split(",") if part.strip()]
        except ValueError as exc:
            raise click.BadParameter("Ports must be comma-separated integers") from exc
    rows: list[dict[str, Any]] = []
    for host in hosts:
        rows.extend(
            check_open_ports(
                host,
                ports=selected,
                timeout_config=timeout_config,
                max_workers=workers,
                grab_banner=not no_banner,
            )
        )
    if not rows:
        return [{"target": ", ".join(hosts), "ip": "—", "port": "—", "service": "no open ports"}]
    return rows


@security_group.command(name="check-dane")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("domains", nargs=-1, required=True)
def check_dane_command(
    domains: tuple[str, ...],
    timeout_config: TimeoutConfig,
) -> list[dict[str, Any]]:
    """Check TLSA records used by DANE for common service ports."""
    rows: list[dict[str, Any]] = []
    for domain in domains:
        rows.extend(dane_rows(check_dane(domain, timeout_config=timeout_config)))
    return rows


@security_group.command(name="password-strength")
@common_cli_options(include_quiet=True)
@click.argument("secret", required=False)
@click.option("--stdin", "read_stdin", is_flag=True, help="Read the secret from standard input.")
def password_strength_command(secret: str | None, *, read_stdin: bool) -> list[dict[str, Any]]:
    """Assess password strength offline; hashes are recognised, never cracked."""
    if read_stdin or secret is None:
        secret = sys.stdin.read().strip()
    if not secret:
        raise click.UsageError("Provide a password argument or use --stdin")
    return password_rows(analyze_secret(secret))


@security_group.command(name="hash")
@common_cli_options()
@click.option("--file", "file_path", type=click.Path(dir_okay=False), default=None, help="Hash a file instead of text.")
@click.option("--algorithm", type=click.Choice(["sha256", "sha384", "sha512"]), default="sha256", show_default=True)
@click.argument("value", required=False)
def security_hash_command(value: str | None, file_path: str | None, algorithm: str) -> list[dict[str, Any]]:
    """Compute a cryptographic hash for text or a file."""
    try:
        if file_path:
            return [hash_file(file_path, algorithm=algorithm)]
        if value is None:
            raise click.ClickException("Provide a value or --file to hash")
        return [hash_text(value, algorithm=algorithm)]
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc


@security_group.command(name="owasp")
@common_cli_options(include_quiet=True)
@click.option(
    "--path",
    "project_root",
    type=click.Path(file_okay=False),
    default=None,
    help="Package source root to audit (defaults to the installed nadzoring package).",
)
@click.option(
    "--framework",
    type=click.Choice(["all", "web", "genai", "llm", "agentic"]),
    default="all",
    show_default=True,
    help="Framework track: web (Top 10:2025), GenAI LLM/Agentic 2026 or all.",
)
@click.option("--strict", is_flag=True, help="Exit with an error when any control fails.")
def owasp_command(project_root: str | None, framework: str, *, strict: bool) -> list[dict[str, Any]]:
    """Self-audit the project and dashboard against OWASP 2026 (Web + GenAI/Agentic)."""
    report = audit_owasp_2026(
        project_root,
        runtime=OwaspRuntimeContext(crypto_mode=active_config().security_crypto_mode),
        framework=framework,
    )
    if strict and report["status"] == "fail":
        raise click.ClickException("OWASP 2026 audit found failing controls")
    return owasp_rows(report)
