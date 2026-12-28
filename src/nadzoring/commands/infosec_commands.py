"""Information-security command group."""

from __future__ import annotations

from typing import Any

import click

from nadzoring.config import SUPPORTED_HASHES, active_config
from nadzoring.security.crypto import CryptoPolicy, audit_tls
from nadzoring.security.hash_tools import hash_file, hash_text
from nadzoring.utils.decorators import common_cli_options
from nadzoring.utils.timeout import TimeoutConfig

_DEFAULT_TLS_PORT: int = 443


@click.group(name="infosec")
def infosec_group() -> None:
    """Cryptographic policy, TLS posture and offline hashing commands."""


@infosec_group.command(name="policy")
@common_cli_options()
def policy_command() -> list[dict[str, Any]]:
    """Show the effective cryptographic security policy."""
    return [CryptoPolicy.from_config(active_config()).to_dict()]


def _hash_row(value: str | None, file_path: str | None, algorithm: str) -> list[dict[str, Any]]:
    """Hash text or a file and wrap errors as Click exceptions."""
    try:
        if file_path:
            return [hash_file(file_path, algorithm=algorithm)]
        if value is None:
            raise click.ClickException("Provide a value or --file to hash")
        return [hash_text(value, algorithm=algorithm)]
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc


@infosec_group.command(name="hash")
@common_cli_options()
@click.option("--file", "file_path", type=click.Path(dir_okay=False), default=None, help="Hash a file instead of text.")
@click.option(
    "--algorithm",
    type=click.Choice(SUPPORTED_HASHES),
    default="sha256",
    show_default=True,
    help="Hash algorithm.",
)
@click.argument("value", required=False)
def hash_command(value: str | None, file_path: str | None, algorithm: str) -> list[dict[str, Any]]:
    """Compute a SHA-2 family digest for text or a file."""
    return _hash_row(value, file_path, algorithm)


@infosec_group.command(name="crypto-audit")
@common_cli_options(include_timeout=True)
@click.option("--port", type=int, default=_DEFAULT_TLS_PORT, show_default=True, help="TLS port.")
@click.argument("host")
def crypto_audit_command(host: str, port: int, timeout_config: TimeoutConfig) -> list[dict[str, Any]]:
    """Audit a TLS endpoint against the configured cryptographic policy."""
    policy = CryptoPolicy.from_config(active_config())
    return [audit_tls(host, port, timeout_config=timeout_config, policy=policy)]
