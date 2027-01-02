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

import math
import os
import tomllib
from dataclasses import dataclass, replace
from logging import Logger
from pathlib import Path
from typing import Any, cast

import click

from nadzoring.logger import get_logger
from nadzoring.thirdparty.models import (
    DEFAULT_THIRD_PARTY_TIMEOUT,
    DEFAULT_TOOL_DEFINITIONS,
    ToolDefinition,
    parse_tool_definitions,
)

logger: Logger = get_logger(__name__)

CONFIG_ENV_VAR: str = "NADZORING_CONFIG"
PROXY_ENV_VAR: str = "NADZORING_PROXY"
METRICS_TOKEN_ENV_VAR: str = "NADZORING_METRICS_TOKEN"
METRICS_TOKEN_FILE_ENV_VAR: str = "NADZORING_METRICS_TOKEN_FILE"
CONFIG_FILENAME: str = "nadzoring.toml"

DEFAULT_CONNECT_TIMEOUT: float = 5.0
DEFAULT_READ_TIMEOUT: float = 10.0
DEFAULT_LIFETIME_TIMEOUT: float = 30.0
DEFAULT_MONITOR_INTERVAL: float = 60.0

_MAX_PORT: int = 65535
_DEFAULT_MIN_KEY_BITS: int = 2048
_MAX_KEY_BITS: int = 16384
_DEFAULT_WEB_PORT: int = 8765
_DEFAULT_MCP_PORT: int = 8766

DEFAULT_RESOLVERS: tuple[str, ...] = ()
SUPPORTED_HASHES: tuple[str, ...] = ("sha256", "sha384", "sha512")
TLS_VERSION_CHOICES: tuple[str, ...] = ("1.2", "1.3")
SUPPORTED_KEY_ALGORITHMS: tuple[str, ...] = ("rsa", "ec", "ed25519", "ed448")
SUPPORTED_SYMMETRIC_CIPHERS: tuple[str, ...] = ("aes-256-gcm", "chacha20-poly1305")
SUPPORTED_EC_CURVES: tuple[str, ...] = ("secp256r1", "secp384r1", "secp521r1")
SUPPORTED_SSH_ALGORITHMS: tuple[str, ...] = ("ed25519", "rsa")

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

[thirdparty]
# Default timeout for external programs unless a tool overrides it.
default_timeout = 30.0
# Disable built-in tools without removing their configuration.
# disabled = ["traceroute"]
# Override built-in tools or define custom ones:
# [thirdparty.tools.nmap]
# binary = "/usr/bin/nmap"
# description = "Custom nmap invocation"
# enabled = true
# args = ["-Pn"]
# allowed_args = ["-sV", "-sC", "-p", "-T4", "-Pn"]
# blocked_args = ["--script"]
# timeout = 120.0
# presets = { quick = ["-T4", "-F"], service = ["-sV", "-sC"] }

[security]
# Cryptographic security mode enforces strict TLS policy defaults.
crypto_mode = false
# Minimum TLS version accepted by policy audits: "1.2" or "1.3".
min_tls_version = "1.2"
# Require forward-secret cipher suites.
require_forward_secrecy = true
# Minimum RSA/DSA key size in bits.
min_key_bits = 2048
# Allowed certificate signature hashes.
allowed_hashes = ["sha256", "sha384", "sha512"]

[web]
# Local dashboard bind address and port (overridden by CLI flags).
host = "127.0.0.1"
port = 8765
# Optional paths; empty values use the XDG state/config directories.
# auth_file = "~/.config/nadzoring/web_auth.json"
# reports_dir = "~/.local/state/nadzoring/reports"
# log_file = "~/.local/state/nadzoring/web-events.jsonl"
# Session lifetime in hours and Secure cookie flag (enable behind HTTPS).
session_hours = 24.0
cookie_secure = false
# Expose Prometheus metrics on /metrics.
metrics_enabled = true
# Optional bearer token for /metrics. Prefer NADZORING_METRICS_TOKEN in production.
# metrics_token = "change-me-to-a-long-random-token"

[mcp]
# Expose mutating tools (crypto, config init, pipeline) over MCP. Off by default.
allow_mutating = false
# Streamable HTTP bind address; only loopback addresses are accepted.
host = "127.0.0.1"
port = 8766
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
        thirdparty_tools: Configured external program definitions.
        thirdparty_default_timeout: Default timeout for external programs.
        security_crypto_mode: Enable strict cryptographic policy mode.
        security_min_tls_version: Minimum accepted TLS version (``1.2``/``1.3``).
        security_require_forward_secrecy: Require forward-secret TLS ciphers.
        security_min_key_bits: Minimum RSA/DSA key size in bits.
        security_allowed_hashes: Allowed certificate signature hashes.
        web_host: Default dashboard bind address.
        web_port: Default dashboard port.
        web_auth_file: Optional dashboard auth-store path.
        web_reports_dir: Optional dashboard report directory.
        web_log_file: Optional dashboard event log file.
        web_session_hours: Dashboard session lifetime in hours.
        web_cookie_secure: Mark dashboard cookies Secure (HTTPS deployments).
        web_metrics_enabled: Expose Prometheus metrics on ``/metrics``.
        web_metrics_token: Optional bearer token protecting ``/metrics``.
        mcp_allow_mutating: Expose mutating MCP tools when enabled.
        mcp_host: Default Streamable HTTP bind address (loopback only).
        mcp_port: Default Streamable HTTP port.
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
    thirdparty_tools: tuple[ToolDefinition, ...] = DEFAULT_TOOL_DEFINITIONS
    thirdparty_default_timeout: float = DEFAULT_THIRD_PARTY_TIMEOUT
    security_crypto_mode: bool = False
    security_min_tls_version: str = "1.2"
    security_require_forward_secrecy: bool = True
    security_min_key_bits: int = 2048
    security_allowed_hashes: tuple[str, ...] = SUPPORTED_HASHES
    web_host: str = "127.0.0.1"
    web_port: int = 8765
    web_auth_file: str | None = None
    web_reports_dir: str | None = None
    web_log_file: str | None = None
    web_session_hours: float = 24.0
    web_cookie_secure: bool = False
    web_metrics_enabled: bool = True
    web_metrics_token: str | None = None
    mcp_allow_mutating: bool = False
    mcp_host: str = "127.0.0.1"
    mcp_port: int = _DEFAULT_MCP_PORT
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
    if isinstance(value, int | float) and not isinstance(value, bool) and math.isfinite(value) and value > 0:
        return float(value)
    return default


def _port(section: dict[str, Any], key: str, default: int) -> int:
    """Read an optional TCP port in the 1..65535 range."""
    value = section.get(key)
    if isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= _MAX_PORT:
        return value
    return default


def _bounded_int(section: dict[str, Any], key: str, default: int, *, minimum: int, maximum: int) -> int:
    """Read an optional integer within inclusive bounds."""
    value = section.get(key)
    if isinstance(value, int) and not isinstance(value, bool) and minimum <= value <= maximum:
        return value
    return default


def _hash_algorithms(section: dict[str, Any]) -> tuple[str, ...]:
    """Read allowed certificate signature hash algorithms."""
    value = section.get("allowed_hashes")
    if isinstance(value, list):
        selected = tuple(
            item.strip().lower() for item in value if isinstance(item, str) and item.strip().lower() in SUPPORTED_HASHES
        )
        if selected:
            return tuple(dict.fromkeys(selected))
        if value:
            logger.warning(
                "Ignoring invalid security.allowed_hashes; using defaults: %s",
                ", ".join(SUPPORTED_HASHES),
            )
    return SUPPORTED_HASHES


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
    thirdparty = _section(data, "thirdparty")
    security = _section(data, "security")
    web = _section(data, "web")
    mcp = _section(data, "mcp")
    min_tls = _text(security, "min_tls_version", "1.2") or "1.2"
    if min_tls not in TLS_VERSION_CHOICES:
        min_tls = "1.2"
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
        thirdparty_tools=parse_tool_definitions(thirdparty),
        thirdparty_default_timeout=_number(thirdparty, "default_timeout", DEFAULT_THIRD_PARTY_TIMEOUT),
        security_crypto_mode=_flag(security, "crypto_mode"),
        security_min_tls_version=min_tls,
        security_require_forward_secrecy=_flag(security, "require_forward_secrecy", default=True),
        security_min_key_bits=_bounded_int(
            security,
            "min_key_bits",
            _DEFAULT_MIN_KEY_BITS,
            minimum=1024,
            maximum=_MAX_KEY_BITS,
        ),
        security_allowed_hashes=_hash_algorithms(security),
        web_host=_text(web, "host", "127.0.0.1") or "127.0.0.1",
        web_port=_port(web, "port", _DEFAULT_WEB_PORT),
        web_auth_file=_text(web, "auth_file"),
        web_reports_dir=_text(web, "reports_dir"),
        web_log_file=_text(web, "log_file"),
        web_session_hours=_number(web, "session_hours", 24.0),
        web_cookie_secure=_flag(web, "cookie_secure"),
        web_metrics_enabled=_flag(web, "metrics_enabled", default=True),
        web_metrics_token=_text(web, "metrics_token"),
        mcp_allow_mutating=_flag(mcp, "allow_mutating"),
        mcp_host=_text(mcp, "host", "127.0.0.1") or "127.0.0.1",
        mcp_port=_port(mcp, "port", _DEFAULT_MCP_PORT),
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
    loaded = config_from_mapping(data, source=source)
    env_token = os.environ.get(METRICS_TOKEN_ENV_VAR, "").strip()
    if not env_token:
        token_file = os.environ.get(METRICS_TOKEN_FILE_ENV_VAR, "").strip()
        if token_file:
            try:
                env_token = Path(token_file).expanduser().read_text(encoding="utf-8").strip()
            except OSError as exc:
                logger.warning("Cannot read metrics token file %s: %s", token_file, exc)
    if env_token and env_token != loaded.web_metrics_token:
        loaded = replace(loaded, web_metrics_token=env_token)
    return loaded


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
        "thirdparty_tools": ", ".join(tool.name for tool in config.thirdparty_tools),
        "thirdparty_default_timeout": config.thirdparty_default_timeout,
        "security_crypto_mode": config.security_crypto_mode,
        "security_min_tls_version": config.security_min_tls_version,
        "security_require_forward_secrecy": config.security_require_forward_secrecy,
        "security_min_key_bits": config.security_min_key_bits,
        "security_allowed_hashes": ", ".join(config.security_allowed_hashes),
        "web_host": config.web_host,
        "web_port": config.web_port,
        "web_auth_file": config.web_auth_file or "",
        "web_reports_dir": config.web_reports_dir or "",
        "web_log_file": config.web_log_file or "",
        "web_session_hours": config.web_session_hours,
        "web_cookie_secure": config.web_cookie_secure,
        "web_metrics_enabled": config.web_metrics_enabled,
        "web_metrics_token_configured": bool(config.web_metrics_token),
        "mcp_allow_mutating": config.mcp_allow_mutating,
        "mcp_host": config.mcp_host,
        "mcp_port": config.mcp_port,
    }
