"""Common decorators for CLI commands."""

import functools
import inspect
import json
import os
import socket
import urllib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from time import sleep, time
from types import MappingProxyType, SimpleNamespace
from typing import Any, TypeVar, cast
from urllib import request as _urllib_request

import click
import socks
import yaml

from nadzoring.config import PROXY_ENV_VAR, active_config
from nadzoring.logger import setup_cli_logging
from nadzoring.utils.formatters import (
    print_csv_table,
    print_html_table,
    print_markdown_table,
    print_results_table,
    save_results,
)
from nadzoring.utils.timeout import TimeoutConfig

CallableT = TypeVar("CallableT", bound=Callable[..., Any])

_DEFAULT_CONNECT_TIMEOUT: float = 5.0
_DEFAULT_READ_TIMEOUT: float = 10.0
_DEFAULT_SOCKS_PORT: int = 1080
_DEFAULT_HTTP_PROXY_PORT: int = 8080
_MAX_PORT: int = 65535
_YAML_WIDTH: int = 120
_ORIGINAL_SOCKET_ATTR: str = "_original_socket"
_SOCKET_ATTR: str = "socket"


@dataclass(frozen=True)
class WatchOptions:
    """Options for repeated ``--watch`` execution.

    Attributes:
        enabled: Whether watch mode is active.
        interval: Seconds between cycles.
        cycles: Number of cycles to run; ``0`` means indefinitely.
    """

    enabled: bool = False
    interval: float = 60.0
    cycles: int = 0


@dataclass(frozen=True)
class _CliOptionSpec:
    """Descriptor for a single injectable CLI option group."""

    flag: str
    kwarg: str
    click_options: tuple[Any, ...]
    extractor: Callable[[dict[str, Any]], Any]
    default: Any


def _make_timeout_config(kwargs: dict[str, Any]) -> TimeoutConfig:
    """Pop timeout-related kwargs and build a TimeoutConfig.

    Explicit command-line values win.  A generic ``--timeout`` applies to
    both phases unless a phase-specific option is given.  When nothing is
    passed, defaults come from ``nadzoring.toml`` and finally from the
    built-in constants.
    """
    lifetime_arg: float | None = kwargs.pop("timeout", None)
    connect: float | None = kwargs.pop("connect_timeout", None)
    read: float | None = kwargs.pop("read_timeout", None)
    config = active_config()

    lifetime = config.timeout if lifetime_arg is None else lifetime_arg
    if connect is None:
        connect = config.connect_timeout if lifetime_arg is None else lifetime_arg
    if read is None:
        read = config.read_timeout if lifetime_arg is None else lifetime_arg

    return TimeoutConfig(connect=connect, read=read, lifetime=lifetime)


def _make_watch_options(kwargs: dict[str, Any]) -> WatchOptions:
    """Pop watch-related kwargs and build a :class:`WatchOptions`."""
    enabled = bool(kwargs.pop("watch", False))
    interval: float | None = kwargs.pop("interval", None)
    cycles: int = kwargs.pop("cycles", 0)
    config = active_config()
    resolved_interval = config.monitor_interval if interval is None else interval
    return WatchOptions(enabled=enabled, interval=max(0, resolved_interval), cycles=max(0, cycles))


def _parse_proxy_url(proxy_url: str) -> tuple[str, str, int]:
    """
    Parse proxy URL and return (proxy_type, host, port).

    Supported formats:
    - socks5://host:port
    - socks4://host:port
    - http://host:port
    - https://host:port

    Args:
        proxy_url: Proxy URL string.

    Returns:
        Tuple of (proxy_type, host, port).

    Raises:
        ValueError: If proxy URL format is invalid.
    """
    if not proxy_url or "://" not in proxy_url:
        raise ValueError(f"Invalid proxy URL format: {proxy_url}")

    protocol, rest = proxy_url.split("://", 1)
    protocol = protocol.lower()

    if protocol not in {"socks5", "socks4", "http", "https"}:
        raise ValueError(f"Unsupported proxy protocol: {protocol}. Supported: socks5, socks4, http, https")

    default_port = _DEFAULT_SOCKS_PORT if protocol.startswith("socks") else _DEFAULT_HTTP_PROXY_PORT
    if ":" in rest:
        host, port_str = rest.split(":", 1)
        port_str = port_str.strip()
        if port_str:
            try:
                port = int(port_str)
            except ValueError:
                port = default_port
            else:
                if not 1 <= port <= _MAX_PORT:
                    port = default_port
        else:
            port = default_port
    else:
        host = rest
        port = default_port

    if not host:
        raise ValueError(f"Missing host in proxy URL: {proxy_url}")

    return protocol, host, port


def _setup_global_proxy(proxy: str | None) -> None:
    """
    Setup global proxy for all socket connections.

    Supports SOCKS4, SOCKS5, HTTP, HTTPS proxies.
    For HTTP/HTTPS, sets environment variables (compatible with requests library)
    and configures urllib. For SOCKS, patches the socket module globally.

    Args:
        proxy: Proxy URL (e.g., 'socks5://host:port', 'http://host:port') or None to disable.
    """
    if not proxy:
        if hasattr(socket, _ORIGINAL_SOCKET_ATTR):
            setattr(socket, _SOCKET_ATTR, getattr(socket, _ORIGINAL_SOCKET_ATTR))

        for env_var in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            os.environ.pop(env_var, None)
        return

    try:
        _configure_proxy(proxy)
    except Exception as exc:
        raise click.ClickException(f"Failed to setup proxy '{proxy}': {exc}") from exc


def _configure_proxy(proxy: str) -> None:
    """Install the selected socket or HTTP proxy."""
    protocol, host, port = _parse_proxy_url(proxy)

    if protocol == "socks5":
        setattr(socket, _ORIGINAL_SOCKET_ATTR, socket.socket)
        socks.set_default_proxy(socks.SOCKS5, host, port)
        setattr(socket, _SOCKET_ATTR, socks.socksocket)
    elif protocol == "socks4":
        setattr(socket, _ORIGINAL_SOCKET_ATTR, socket.socket)
        socks.set_default_proxy(socks.SOCKS4, host, port)
        setattr(socket, _SOCKET_ATTR, socks.socksocket)

    elif protocol in {"http", "https"}:
        proxy_url_http = f"http://{host}:{port}"
        proxy_url_https = f"https://{host}:{port}"

        os.environ["HTTP_PROXY"] = proxy_url_http
        os.environ["HTTPS_PROXY"] = proxy_url_https
        os.environ["http_proxy"] = proxy_url_http
        os.environ["https_proxy"] = proxy_url_https

        request_module = getattr(urllib, "request", _urllib_request)
        proxy_handler = request_module.ProxyHandler({
            "http": proxy_url_http,
            "https": proxy_url_https,
        })
        opener = request_module.build_opener(proxy_handler)
        request_module.install_opener(opener)


_OPTION_REGISTRY: tuple[_CliOptionSpec, ...] = (
    _CliOptionSpec(
        flag="include_verbose",
        kwarg="verbose",
        click_options=(click.option("--verbose", is_flag=True, help="Verbose output (DEBUG level)"),),
        extractor=lambda kw: kw.pop("verbose", False),
        default=False,
    ),
    _CliOptionSpec(
        flag="include_quiet",
        kwarg="quiet",
        click_options=(click.option("--quiet", is_flag=True, help="Quiet mode (no logs, only results)"),),
        extractor=lambda kw: kw.pop("quiet", False),
        default=False,
    ),
    _CliOptionSpec(
        flag="include_no_color",
        kwarg="no_color",
        click_options=(click.option("--no-color", is_flag=True, help="Disable colored output"),),
        extractor=lambda kw: kw.pop("no_color", False),
        default=False,
    ),
    _CliOptionSpec(
        flag="include_output",
        kwarg="output",
        click_options=(
            click.option(
                "--output",
                "-o",
                type=click.Choice(["table", "json", "csv", "html", "html_table", "yaml", "markdown"]),
                default="table",
                help="Output format",
            ),
        ),
        extractor=lambda kw: kw.pop("output", "table"),
        default="table",
    ),
    _CliOptionSpec(
        flag="include_save",
        kwarg="save",
        click_options=(click.option("--save", type=click.Path(), help="Save results to file"),),
        extractor=lambda kw: kw.pop("save", None),
        default=None,
    ),
    _CliOptionSpec(
        flag="include_timeout",
        kwarg="timeout_config",
        click_options=(
            click.option(
                "--timeout",
                type=float,
                default=None,
                help="Lifetime timeout for the entire operation (seconds).",
            ),
            click.option(
                "--connect-timeout",
                type=float,
                default=None,
                help=f"Connection timeout (seconds). Falls back to --timeout, then {_DEFAULT_CONNECT_TIMEOUT}.",
            ),
            click.option(
                "--read-timeout",
                type=float,
                default=None,
                help=f"Read timeout (seconds). Falls back to --timeout, then {_DEFAULT_READ_TIMEOUT}.",
            ),
        ),
        extractor=_make_timeout_config,
        default=None,
    ),
    _CliOptionSpec(
        flag="include_watch",
        kwarg="watch_options",
        click_options=(
            click.option("--watch", is_flag=True, help="Repeat the command and annotate changed rows."),
            click.option("--interval", type=float, default=None, help="Seconds between watch cycles."),
            click.option("--cycles", type=int, default=0, help="Watch cycles to run (0 = until interrupted)."),
        ),
        extractor=_make_watch_options,
        default=None,
    ),
    _CliOptionSpec(
        flag="include_proxy",
        kwarg="proxy",
        click_options=(
            click.option(
                "--proxy",
                type=str,
                help="Proxy URL (e.g., 'socks5://127.0.0.1:1080', 'http://proxy:8080')",
            ),
        ),
        extractor=lambda kw: kw.pop("proxy", None),
        default=None,
    ),
)

_REGISTRY_BY_FLAG: Mapping[str, _CliOptionSpec] = MappingProxyType({
    spec.flag: spec for spec in _OPTION_REGISTRY
})

_ALWAYS_EXTRACTED: frozenset[str] = frozenset(("verbose", "quiet", "no_color", "output", "save", "proxy"))
_DEFAULT_OUTPUT: str = "table"


def _apply_cli_options(
    func: Callable[..., Any],
    enabled_flags: dict[str, bool],
    *,
    format_alias: bool,
) -> Callable[..., Any]:
    """Attach Click options for all enabled common flags."""
    decorated_func = func
    for spec in _OPTION_REGISTRY:
        if enabled_flags.get(spec.flag) or spec.kwarg in _ALWAYS_EXTRACTED:
            if spec.kwarg == "output" and format_alias:
                decorated_func = click.option(
                    "--output",
                    "-o",
                    "--format",
                    type=click.Choice(["table", "json", "yaml"]),
                    default=_DEFAULT_OUTPUT,
                )(decorated_func)
                continue
            for click_opt in reversed(spec.click_options):
                decorated_func = click_opt(decorated_func)
    return decorated_func


def _run_decorated(
    func: Callable[..., Any],
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    *,
    enabled_flags: dict[str, bool],
    format_alias: bool,
    active_specs: tuple[_CliOptionSpec, ...],
) -> Any:
    """Execute a command with extracted common CLI options applied."""
    extracted: dict[str, Any] = {
        spec.kwarg: spec.extractor(kwargs)
        for spec in _OPTION_REGISTRY
        if enabled_flags.get(spec.flag) or spec.kwarg in _ALWAYS_EXTRACTED
    }

    config = active_config()
    resolved_output = _resolve_output(
        extracted["output"],
        config_default=config.output,
        allowed={"table", "json", "yaml"} if format_alias else None,
    )
    resolved_no_color = bool(extracted["no_color"] or (not _flag_explicit("no_color") and config.no_color))
    cli_opts = SimpleNamespace(
        verbose=extracted["verbose"],
        quiet=extracted["quiet"],
        no_color=resolved_no_color,
        output=resolved_output,
        save=extracted["save"],
        proxy=extracted["proxy"],
    )

    parameters = inspect.signature(func).parameters
    func_kwargs: dict[str, Any] = {
        **kwargs,
        **{
            spec.kwarg: extracted[spec.kwarg]
            for spec in active_specs
            if spec.kwarg != "watch_options" and spec.kwarg in parameters
        },
    }

    _setup_logging(cli_opts)

    proxy = extracted.get("proxy") or os.environ.get(PROXY_ENV_VAR) or config.proxy
    if proxy:
        _setup_global_proxy(proxy)

    watch_options: WatchOptions | None = extracted.get("watch_options")
    start: float = time()
    if watch_options is not None and watch_options.enabled:
        result = _run_watch(func, args, func_kwargs, watch_options, quiet=cli_opts.quiet)
    else:
        result = func(*args, **func_kwargs)
    elapsed: float = time() - start

    _handle_output(result, cli_opts.output, no_color=cli_opts.no_color)
    _handle_save(result, cli_opts.save, cli_opts.output)
    _show_completion_time(
        elapsed,
        verbose=cli_opts.verbose and not (format_alias and cli_opts.output in {"json", "yaml"}),
    )

    return result


def common_cli_options(*, format_alias: bool = False, **enabled_flags: bool) -> Callable[[CallableT], CallableT]:
    """Decorator factory that adds common CLI options to click commands."""
    unknown = set(enabled_flags) - _REGISTRY_BY_FLAG.keys()
    if unknown:
        raise ValueError(f"Unknown common_cli_options flags: {unknown}")

    active_specs: tuple[_CliOptionSpec, ...] = tuple(spec for spec in _OPTION_REGISTRY if enabled_flags.get(spec.flag))

    def decorator(func: CallableT) -> CallableT:
        _apply_cli_options(func, enabled_flags, format_alias=format_alias)

        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            return _run_decorated(
                func,
                args,
                kwargs,
                enabled_flags=enabled_flags,
                format_alias=format_alias,
                active_specs=active_specs,
            )

        return cast(CallableT, wrapper)

    return decorator


def _flag_explicit(name: str) -> bool:
    """Return whether a Click parameter was supplied explicitly on the command line.

    Args:
        name: Click parameter name.

    Returns:
        ``True`` when the parameter source is not the default.
    """
    context = click.get_current_context(silent=True)
    if context is None:
        return False
    getter = getattr(context, "get_parameter_source", None)
    if getter is None:
        return False
    try:
        source = getter(name)
    except (KeyError, AttributeError):
        return False
    return bool(source is not None and source.name != "DEFAULT")


def _resolve_output(value: str, *, config_default: str, allowed: set[str] | None = None) -> str:
    """Resolve the output format from CLI value, config default and allowed set."""
    explicit = _flag_explicit("output")
    candidate = value if explicit or value != _DEFAULT_OUTPUT else config_default
    if allowed is not None and candidate not in allowed:
        return _DEFAULT_OUTPUT
    return candidate


def _row_identity(row: dict[str, Any], index: int) -> str:
    """Build a stable identity key for a result row."""
    identity_fields = ("target", "domain", "url", "address", "hostname", "ip_address", "server", "port", "layer")
    parts = [str(row[field]) for field in identity_fields if field in row]
    return "|".join(parts) if parts else f"row-{index}"


def _annotate_cycle(
    result: Any,
    previous: dict[str, dict[str, Any]],
    cycle: int,
) -> list[Any]:
    """Annotate result rows with cycle number and change status."""
    rows: list[Any] = result if isinstance(result, list) else [result]
    annotated: list[Any] = []
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            annotated.append(row)
            continue
        key = _row_identity(row, index)
        current = {
            field_name: field_value
            for field_name, field_value in row.items()
            if field_name not in {"cycle", "change"}
        }
        prior = previous.get(key)
        if prior is None:
            change = "new"
        elif prior == current:
            change = "same"
        else:
            change = "changed"
        previous[key] = current
        annotated.append({**row, "cycle": cycle, "change": change})
    return annotated


def _run_watch(
    func: Callable[..., Any],
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    options: WatchOptions,
    *,
    quiet: bool,
) -> list[Any]:
    """Run a command repeatedly, attaching cycle and change annotations.

    Args:
        func: Wrapped command function.
        args: Positional arguments forwarded to the command.
        kwargs: Keyword arguments forwarded to the command.
        options: Watch interval and cycle limit.
        quiet: Suppress progress messages on stderr.

    Returns:
        Flat list of annotated result rows across all cycles.
    """
    aggregated: list[Any] = []
    previous: dict[str, dict[str, Any]] = {}
    cycle = 0
    while True:
        cycle += 1
        result = func(*args, **kwargs)
        annotated = _annotate_cycle(result, previous, cycle)
        aggregated.extend(annotated)
        if not quiet:
            click.echo(f"watch cycle {cycle}: {len(annotated)} row(s)", err=True)
        if options.cycles and cycle >= options.cycles:
            break
        try:
            sleep(options.interval)
        except KeyboardInterrupt:
            break
    return aggregated


def _setup_logging(cli_options: SimpleNamespace) -> None:
    """Configure logging based on CLI options."""
    setup_cli_logging(
        verbose=cli_options.verbose,
        quiet=cli_options.quiet,
        no_color=cli_options.no_color,
    )


def _handle_output(result: Any, output_format: str, *, no_color: bool) -> None:
    """Render command results in the requested format."""
    output_handlers: dict[str, Callable[[], None]] = {
        "json": lambda: click.echo(json.dumps(result, indent=2, default=str, ensure_ascii=False)),
        "yaml": lambda: click.echo(
            yaml.dump(
                result,
                allow_unicode=True,
                default_flow_style=False,
                sort_keys=False,
                indent=2,
                width=_YAML_WIDTH,
            )
        ),
        "table": lambda: print_results_table(result, no_color=no_color),
        "markdown": lambda: print_markdown_table(result),
        "csv": lambda: print_csv_table(result),
        "html": lambda: print_html_table(result, full_page=True),
        "html_table": lambda: print_html_table(result, full_page=False),
    }

    try:
        handler = output_handlers.get(output_format)
        if handler is not None:
            handler()
    except Exception as exc:
        raise click.ClickException(f"Error displaying output: {exc}") from exc


def _handle_save(result: Any, save_path: str | None, output_format: str) -> None:
    """Persist command results to a file when a path is provided."""
    if save_path is None:
        return

    try:
        save_results(result, save_path, output_format)
    except Exception as exc:
        raise click.ClickException(f"Error saving results to {save_path}: {exc}") from exc


def _show_completion_time(elapsed: float, *, verbose: bool) -> None:
    """Print elapsed time when verbose mode is active."""
    if verbose:
        click.secho(f"\n⚡ Completed in {elapsed:.2f} seconds", dim=True)
