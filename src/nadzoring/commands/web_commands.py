"""CLI commands for the local web dashboard and its authentication."""

from __future__ import annotations

import ipaddress
import sys
from pathlib import Path
from typing import Any

import click

from nadzoring.config import active_config
from nadzoring.utils.decorators import common_cli_options

_MAX_PORT: int = 65535
_MIN_SESSION_HOURS: float = 0.01
_MAX_SESSION_HOURS: float = 720


def _is_loopback(host: str) -> bool:
    """Return whether a bind address is loopback-only."""
    if host in {"localhost", ""}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _auth_path(value: str | None) -> Path:
    """Resolve an explicit, configured or default auth-store path."""
    from nadzoring.web.auth import default_auth_path

    configured = value or active_config().web_auth_file
    return Path(configured).expanduser() if configured else default_auth_path()


@click.group(name="web")
def web_group() -> None:
    """Local web dashboard, authentication and deployment helpers."""


@web_group.group(name="auth")
def auth_group() -> None:
    """Manage dashboard login, password and TOTP authentication."""


@auth_group.command(name="setup")
@common_cli_options()
@click.option("--username", default="admin", show_default=True, help="Dashboard login name.")
@click.option("--auth-file", type=click.Path(dir_okay=False), default=None, help="Credential store path.")
@click.option("--force", is_flag=True, help="Overwrite an existing credential store.")
@click.option("--no-totp", is_flag=True, help="Disable TOTP and use password-only login.")
@click.option("--password-stdin", is_flag=True, help="Read the password from standard input.")
def auth_setup(
    username: str,
    auth_file: str | None,
    *,
    force: bool,
    no_totp: bool,
    password_stdin: bool,
) -> list[dict[str, Any]]:
    """Create a password and TOTP credential store for the dashboard."""
    from nadzoring.web.auth import setup_auth, totp_uri

    path = _auth_path(auth_file)
    if path.exists() and not force:
        raise click.ClickException(f"Authentication store already exists: {path}. Use --force to overwrite.")
    if password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
        if not password:
            raise click.ClickException("No password was provided on standard input.")
    else:
        password = click.prompt("Password", hide_input=True, confirmation_prompt=True)
    try:
        config, secret = setup_auth(username, password, path=path, enable_totp=not no_totp)
    except (ValueError, OSError) as exc:
        raise click.ClickException(f"Cannot create authentication store: {exc}") from exc
    row: dict[str, Any] = {
        "status": "configured",
        "username": config.username,
        "auth_file": str(path),
        "totp_enabled": config.totp_enabled,
    }
    if secret:
        row["totp_secret"] = secret
        row["otp_uri"] = totp_uri(secret, config.username)
    return [row]


@auth_group.command(name="status")
@common_cli_options()
@click.option("--auth-file", type=click.Path(dir_okay=False), default=None, help="Credential store path.")
def auth_status(auth_file: str | None) -> list[dict[str, Any]]:
    """Show whether dashboard authentication is configured and valid."""
    from nadzoring.web.auth import AuthError, load_auth

    path = _auth_path(auth_file)
    row: dict[str, Any] = {
        "auth_file": str(path),
        "exists": path.exists(),
        "valid": False,
        "username": None,
        "totp_enabled": False,
    }
    if not path.exists():
        return [row]
    try:
        config = load_auth(path)
    except AuthError as exc:
        row["error"] = str(exc)
        return [row]
    if config is not None:
        row.update({
            "valid": True,
            "username": config.username,
            "totp_enabled": config.totp_enabled,
        })
    return [row]


def _validate_remote_bind(
    auth_file: Path,
    host: str,
    *,
    allow_remote: bool,
    insecure_remote: bool,
    debug: bool,
    quiet: bool,
) -> None:
    """Refuse unsafe remote bindings and validate the credential store."""
    if _is_loopback(host):
        return
    if not allow_remote and not insecure_remote:
        raise click.ClickException(
            "Refusing to bind a non-loopback address without --allow-remote; "
            "the dashboard can execute local commands.",
        )
    if debug and not insecure_remote:
        raise click.ClickException(
            "--debug disables authentication and is only allowed on loopback; "
            "pass --insecure-remote to override (unsafe).",
        )
    auth_configured = not debug and auth_file.is_file()
    if not auth_configured and not insecure_remote:
        raise click.ClickException(
            "Refusing a remote bind without authentication. Run `nadzoring web auth setup` "
            "first or pass --insecure-remote to override (unsafe).",
        )
    if not auth_configured:
        if not quiet:
            click.secho(
                "Warning: the dashboard is reachable from the network and has no authentication.",
                fg="yellow",
                err=True,
            )
        return
    from nadzoring.web.auth import AuthError, load_auth

    try:
        loaded = load_auth(auth_file)
    except AuthError as exc:
        raise click.ClickException(f"Invalid authentication store: {exc}") from exc
    if loaded is None and not insecure_remote:
        raise click.ClickException("Authentication store is missing; cannot allow remote access.")


def _serve_mode(auth_file: Path, *, debug: bool) -> str:
    """Return the startup banner mode label."""
    if debug:
        return "debug mode, authentication disabled"
    if auth_file.is_file():
        return "authentication enabled"
    return "local, no authentication"


@web_group.command(name="serve")
@common_cli_options(include_quiet=True)
@click.option("--host", default=None, help="Bind address (default: [web].host or 127.0.0.1).")
@click.option("--port", type=click.IntRange(1, _MAX_PORT), default=None, help="Bind port (default: 8765).")
@click.option("--open", "open_browser", is_flag=True, help="Open the dashboard in the default browser.")
@click.option(
    "--allow-remote",
    is_flag=True,
    help="Allow binding to a non-loopback address; requires configured authentication.",
)
@click.option(
    "--insecure-remote",
    is_flag=True,
    help="Allow a non-loopback bind even without authentication (unsafe).",
)
@click.option("--auth-file", type=click.Path(dir_okay=False), default=None, help="Credential store path.")
@click.option("--reports-dir", type=click.Path(file_okay=False), default=None, help="Report storage directory.")
@click.option("--log-file", type=click.Path(dir_okay=False), default=None, help="Dashboard event log path.")
@click.option(
    "--session-hours",
    type=click.FloatRange(_MIN_SESSION_HOURS, _MAX_SESSION_HOURS),
    default=None,
    help="Authenticated session lifetime in hours.",
)
@click.option(
    "--cookie-secure/--no-cookie-secure",
    default=None,
    help="Mark session cookies Secure (enable behind HTTPS).",
)
@click.option(
    "--debug",
    is_flag=True,
    help="Run without authentication (developer mode; loopback only unless --insecure-remote).",
)
def serve_command(host: str | None, port: int | None, **options: Any) -> list[dict[str, Any]]:
    """Start the local dashboard server."""
    from nadzoring.web.server import run_server, settings_from_config

    config = active_config()
    resolved_host = host or config.web_host
    resolved_port = port or config.web_port
    debug = bool(options.get("debug"))
    quiet = bool(options.get("quiet"))
    settings = settings_from_config(
        config,
        auth_file=options.get("auth_file"),
        reports_dir=options.get("reports_dir"),
        log_file=options.get("log_file"),
        session_hours=options.get("session_hours"),
        cookie_secure=options.get("cookie_secure"),
        disable_auth=debug,
    )
    _validate_remote_bind(
        settings.auth_file,
        resolved_host,
        allow_remote=bool(options.get("allow_remote")),
        insecure_remote=bool(options.get("insecure_remote")),
        debug=debug,
        quiet=quiet,
    )
    if not quiet:
        mode = _serve_mode(settings.auth_file, debug=debug)
        click.echo(f"Nadzoring dashboard: http://{resolved_host}:{resolved_port} ({mode})")
    open_browser = bool(options.get("open_browser"))
    run_server(resolved_host, resolved_port, open_browser=open_browser, settings=settings)
    return []
