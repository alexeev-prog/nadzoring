"""CLI commands for inspecting and creating the user configuration."""

from __future__ import annotations

from typing import Any

import click

from nadzoring.config import (
    active_config,
    config_as_dict,
    resolve_config_path,
    write_default_config,
)
from nadzoring.utils.decorators import common_cli_options


@click.group(name="config")
def config_group() -> None:
    """Inspect or create ``nadzoring.toml``."""


@config_group.command(name="show")
@common_cli_options()
def show_config() -> list[dict[str, Any]]:
    """Show the effective configuration and its source."""
    return [config_as_dict(active_config())]


@config_group.command(name="path")
@common_cli_options()
def config_path() -> list[dict[str, Any]]:
    """Print the resolved configuration file path."""
    resolved = resolve_config_path()
    return [{"path": str(resolved), "exists": resolved.exists()}]


@config_group.command(name="init")
@common_cli_options()
@click.option(
    "--path",
    "target_path",
    type=click.Path(dir_okay=False),
    default=None,
    help="Destination path (defaults to the XDG config directory).",
)
@click.option("--force", is_flag=True, help="Overwrite an existing file.")
def init_config(target_path: str | None, *, force: bool) -> list[dict[str, Any]]:
    """Write a commented configuration template."""
    try:
        written = write_default_config(target_path, overwrite=force)
    except FileExistsError as exc:
        raise click.ClickException(f"Configuration already exists: {exc}") from exc
    except OSError as exc:
        raise click.ClickException(f"Cannot write configuration: {exc}") from exc
    return [{"path": str(written), "status": "written"}]
