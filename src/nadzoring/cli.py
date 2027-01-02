"""Main CLI entry point."""

import os

import click

from nadzoring import commands
from nadzoring._native import RUNTIMES, get_runtime, native_available, set_runtime
from nadzoring.config import PROXY_ENV_VAR, load_config
from nadzoring.shell import start_interactive
from nadzoring.utils.decorators import _setup_global_proxy


@click.group()
@click.option(
    "--config",
    "config_path",
    type=click.Path(dir_okay=False),
    default=None,
    help="Path to nadzoring.toml (default: XDG config directory).",
)
@click.option("--proxy", default=None, help="Proxy URL applied to every command.")
@click.option(
    "--runtime",
    type=click.Choice(RUNTIMES, case_sensitive=False),
    default=None,
    help="Accelerated helpers runtime: auto (Rust if installed), native (require Rust) or python.",
)
@click.option(
    "--interactive",
    "-i",
    is_flag=True,
    is_eager=True,
    expose_value=False,
    callback=start_interactive,
    help="Start an interactive shell.",
)
@click.pass_context
def cli(ctx: click.Context, config_path: str | None, proxy: str | None, runtime: str | None) -> None:
    """FOSS tool for detecting website blocks, downdetecting and network analysis."""
    config = load_config(config_path)
    ctx.ensure_object(dict)
    ctx.obj["config"] = config
    if runtime is not None:
        mode = runtime.lower()
        if mode == "native" and not native_available():
            raise click.ClickException(
                "Rust native acceleration is not installed; install the nadzoring-native "
                "package (or build native/ with maturin), or use --runtime python",
            )
        previous_runtime = get_runtime()
        set_runtime(mode)
        ctx.call_on_close(lambda: set_runtime(previous_runtime))
    effective_proxy = proxy or os.environ.get(PROXY_ENV_VAR) or config.proxy
    if effective_proxy:
        _setup_global_proxy(effective_proxy)


cli.add_command(commands.network_group)
cli.add_command(commands.dns_group)
cli.add_command(commands.arp_group)
cli.add_command(commands.security_group)
cli.add_command(commands.infosec_group)
cli.add_command(commands.crypto_group)
cli.add_command(commands.pentest_group)
cli.add_command(commands.networking_group)
cli.add_command(commands.thirdparty_group)
cli.add_command(commands.block_group)
cli.add_command(commands.block_group, name="rkn")
cli.add_command(commands.http_group)
cli.add_command(commands.trace_group)
cli.add_command(commands.web_group)
cli.add_command(commands.asn_group)
cli.add_command(commands.monitor_group)
cli.add_command(commands.pipeline_group)
cli.add_command(commands.isitup_group)
cli.add_command(commands.is_down_command)
cli.add_command(commands.mcp_group)
cli.add_command(commands.history_group)
cli.add_command(commands.config_group)
cli.add_command(commands.completion_group)
cli.add_command(commands.core_group)


def main() -> None:
    """Entrypoint to CLI Application."""
    cli()


if __name__ == "__main__":
    main()
