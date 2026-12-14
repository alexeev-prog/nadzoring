"""User configuration loaded from ``nadzoring.toml``.

The configuration file is optional.  Missing or malformed files never stop a
command: the loader falls back to built-in defaults and logs a warning.  The
path resolution order is:

1. An explicit path passed on the command line (``--config``).
2. The ``NADZORING_CONFIG`` environment variable.
3. ``$XDG_CONFIG_HOME/nadzoring/nadzoring.toml``.
4. ``~/.config/nadzoring/nadzoring.toml``.

Only a small, stable set of options is read.  Unknown keys are ignored so the
file can grow without breaking older releases.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass
from logging import Logger
from pathlib import Path
from typing import Any, cast

import click

from nadzoring.logger import get_logger

logger: Logger = get_logger(__name__)

CONFIG_ENV_VAR: str = "NADZORING_CONFIG"
PROXY_ENV_VAR: str = "NADZORING_PROXY"
CONFIG_FILENAME: str = "nadzoring.toml"

DEFAULT_CONNECT_TIMEOUT: float = 5.0
DEFAULT_READ_TIMEOUT: float = 10.0
DEFAULT_LIFETIME_TIMEOUT: float = 30.0
DEFAULT_MONITOR_INTERVAL: float = 60.0

DEFAULT_RESOLVERS: tuple[str, ...] = ()

CONFIG_TEMPLATE: str = """\
# Nadzoring user configuration.
# Every key is optional; omitted values use the built-in defaults.

[cli]
# Default output format: table, json, csv, html, html_table, yaml, markdown.
output = "table"
# Disable ANSI colours in tables.
no_color = false
# Default proxy URL, for example "socks5://127.0.0.1:1080".
# proxy = "socks5://127.0.0.1:1080"

[timeouts]
# Lifetime timeout for a whole command, in seconds.
timeout = 30.0
# Connection timeout, in seconds.
connect = 5.0
# Read timeout, in seconds.
read = 10.0

[dns]
# Optional default nameserver used when a command accepts --nameserver.
# When omitted, the system resolver is used.
# nameservers = ["8.8.8.8", "1.1.1.1"]

[monitor]
# Default delay between monitoring cycles, in seconds.
interval = 60.0
# Optional webhook called when a monitoring probe degrades or fails.
# webhook_url = "https://example.com/alerts"
# Optional history file; defaults to the XDG state directory.
# history_file = "~/.local/state/nadzoring/history.jsonl"
"""


@dataclass(frozen=True)
class NadzoringConfig:
    """Resolved user configuration.

    Attributes:
        output: Default output format for CLI commands.
        no_color: Disable coloured output by default.
        proxy: Default proxy URL applied to every command.
        timeout: Default lifetime timeout in seconds.
        connect_timeout: Default connection timeout in seconds.
        read_timeout: Default read timeout in seconds.
        nameservers: Default DNS nameservers.
        monitor_interval: Default delay between monitoring cycles.
        webhook_url: Optional alert webhook used by monitoring.
        history_file: Optional history file path.
        source: Path the configuration was loaded from, if any.
    """

    output: str = "table"
    no_color: bool = False
    proxy: str | None = None
    timeout: float = DEFAULT_LIFETIME_TIMEOUT
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT
    read_timeout: float = DEFAULT_READ_TIMEOUT
    nameservers: tuple[str, ...] = DEFAULT_RESOLVERS
    monitor_interval: float = DEFAULT_MONITOR_INTERVAL
    webhook_url: str | None = None
    history_file: str | None = None
    source: Path | None = None


def default_config_path() -> Path:
    """Return the platform-appropriate default configuration path.

    Returns:
        Path to ``nadzoring.toml`` under the XDG configuration directory.
    """
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / "nadzoring" / CONFIG_FILENAME


def default_history_path() -> Path:
    """Return the default JSONL history file path.

    Returns:
        Path under the XDG state directory, or ``~/.local/state``.
    """
    xdg = os.environ.get("XDG_STATE_HOME")
    base = Path(xdg) if xdg else Path.home() / ".local" / "state"
    return base / "nadzoring" / "history.jsonl"


def resolve_config_path(path: str | Path | None = None) -> Path:
    """Resolve the configuration path using CLI, environment and defaults.

    Args:
        path: Explicit path from ``--config``, if any.

    Returns:
        Resolved path.  The file may not exist.
    """
    if path is not None:
        return Path(path).expanduser()
    env_path = os.environ.get(CONFIG_ENV_VAR)
    if env_path:
        return Path(env_path).expanduser()
    return default_config_path()


def _read_toml(path: Path) -> dict[str, Any]:
    """Read a TOML file, returning an empty mapping on expected failures."""
    try:
        with path.open("rb") as handle:
            data = tomllib.load(handle)
    except FileNotFoundError:
        return {}
    except (OSError, tomllib.TOMLDecodeError) as exc:
        logger.warning("Cannot load configuration %s: %s", path, exc)
        return {}
    return data if isinstance(data, dict) else {}


def _section(data: dict[str, Any], name: str) -> dict[str, Any]:
    """Return a TOML table, ignoring non-mapping values."""
    value = data.get(name)
    return value if isinstance(value, dict) else {}


def _text(section: dict[str, Any], key: str, default: str | None = None) -> str | None:
    """Read an optional string value."""
    value = section.get(key)
    return value.strip() if isinstance(value, str) and value.strip() else default


def _flag(section: dict[str, Any], key: str, *, default: bool = False) -> bool:
    """Read an optional boolean value."""
    value = section.get(key)
    return value if isinstance(value, bool) else default


def _number(section: dict[str, Any], key: str, default: float) -> float:
    """Read an optional positive number."""
    value = section.get(key)
    if isinstance(value, int | float) and not isinstance(value, bool) and value > 0:
        return float(value)
    return default


def _servers(section: dict[str, Any]) -> tuple[str, ...]:
    """Read the nameserver list, falling back to defaults."""
    value = section.get("nameservers")
    if isinstance(value, list):
        servers = tuple(str(item).strip() for item in value if isinstance(item, str) and item.strip())
        if servers:
            return servers
    return DEFAULT_RESOLVERS


def config_from_mapping(data: dict[str, Any], *, source: Path | None = None) -> NadzoringConfig:
    """Build a configuration object from a parsed TOML mapping.

    Args:
        data: Parsed TOML document.
        source: Path the mapping was loaded from.

    Returns:
        Validated configuration with defaults applied to missing values.
    """
    cli = _section(data, "cli")
    timeouts = _section(data, "timeouts")
    dns = _section(data, "dns")
    monitor = _section(data, "monitor")
    return NadzoringConfig(
        output=_text(cli, "output", "table") or "table",
        no_color=_flag(cli, "no_color"),
        proxy=_text(cli, "proxy"),
        timeout=_number(timeouts, "timeout", DEFAULT_LIFETIME_TIMEOUT),
        connect_timeout=_number(timeouts, "connect", DEFAULT_CONNECT_TIMEOUT),
        read_timeout=_number(timeouts, "read", DEFAULT_READ_TIMEOUT),
        nameservers=_servers(dns),
        monitor_interval=_number(monitor, "interval", DEFAULT_MONITOR_INTERVAL),
        webhook_url=_text(monitor, "webhook_url"),
        history_file=_text(monitor, "history_file"),
        source=source,
    )


def load_config(path: str | Path | None = None) -> NadzoringConfig:
    """Load the user configuration, never raising for missing or bad files.

    Args:
        path: Explicit configuration path, or ``None`` to use defaults.

    Returns:
        Resolved configuration.  Missing files yield built-in defaults.
    """
    resolved = resolve_config_path(path)
    data = _read_toml(resolved)
    source = resolved if data or resolved.exists() else None
    return config_from_mapping(data, source=source)


def active_config() -> NadzoringConfig:
    """Return the configuration attached to the current Click context.

    Subcommands invoked directly in tests have no root context, so a fresh
    load is used as a graceful fallback.

    Returns:
        Active configuration object.
    """
    context: click.Context | None = click.get_current_context(silent=True)
    while context is not None:
        obj = context.obj
        if isinstance(obj, dict) and isinstance(obj.get("config"), NadzoringConfig):
            return cast(NadzoringConfig, obj["config"])
        context = context.parent
    return load_config()


def write_default_config(path: str | Path | None = None, *, overwrite: bool = False) -> Path:
    """Write a commented configuration template.

    Args:
        path: Destination path, or ``None`` for the default location.
        overwrite: Replace an existing file when ``True``.

    Returns:
        Path that was written.

    Raises:
        FileExistsError: When the file exists and ``overwrite`` is ``False``.
    """
    destination = resolve_config_path(path)
    if destination.exists() and not overwrite:
        raise FileExistsError(str(destination))
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(CONFIG_TEMPLATE, encoding="utf-8")
    return destination


def config_as_dict(config: NadzoringConfig) -> dict[str, Any]:
    """Flatten a configuration for display and serialisation.

    Args:
        config: Configuration to flatten.

    Returns:
        Dictionary with a ``source`` key and one key per option.
    """
    return {
        "source": str(config.source) if config.source else "defaults",
        "output": config.output,
        "no_color": config.no_color,
        "proxy": config.proxy or "",
        "timeout": config.timeout,
        "connect_timeout": config.connect_timeout,
        "read_timeout": config.read_timeout,
        "nameservers": ", ".join(config.nameservers),
        "monitor_interval": config.monitor_interval,
        "webhook_url": config.webhook_url or "",
        "history_file": config.history_file or str(default_history_path()),
    }
