"""Unified monitoring commands."""

from __future__ import annotations

from dataclasses import replace
from functools import partial
from typing import Any

import click

from nadzoring import history as history_module
from nadzoring.config import active_config, default_history_path
from nadzoring.monitoring import (
    MonitorOptions,
    load_monitor_config,
    probe_cert,
    probe_http,
    probe_tcp,
    run_monitor,
    run_suite,
    send_webhook,
)
from nadzoring.monitoring.probes import ProbeOutcome
from nadzoring.utils.decorators import common_cli_options
from nadzoring.utils.timeout import TimeoutConfig

_DEFAULT_EXPECTED_STATUS: int = 200
_DEFAULT_CERT_DAYS_BEFORE: int = 14
_NO_HISTORY_SENTINEL: str = "\x00no-history"


@click.group(name="monitor", invoke_without_command=True)
@click.pass_context
def monitor_group(ctx: click.Context) -> None:
    """Continuous monitoring with JSONL logs, history and webhook alerts."""
    if ctx.invoked_subcommand is None:
        click.echo(ctx.get_help())


def _history_path(value: str | None, *, no_history: bool = False) -> str | None:
    """Resolve the history destination for a monitor command."""
    if no_history or value == _NO_HISTORY_SENTINEL:
        return None
    if value:
        return value
    config = active_config()
    return config.history_file or str(default_history_path())


def _apply_latency_threshold(outcome: ProbeOutcome, max_latency: float | None) -> ProbeOutcome:
    """Downgrade an otherwise healthy probe that breached a latency threshold."""
    if max_latency is None or outcome.status != "ok" or outcome.latency_ms is None:
        return outcome
    if outcome.latency_ms <= max_latency:
        return outcome
    base_detail = outcome.detail or "probe ok"
    latency_text = f"{outcome.latency_ms:.1f}"
    limit_text = f"{max_latency:.1f}"
    return replace(
        outcome,
        status="degraded",
        detail=f"{base_detail} (latency {latency_text} ms > {limit_text} ms)",
    )


def _probe_http_endpoint(
    url: str,
    expected_status: int,
    max_latency: float | None,
    timeout_config: TimeoutConfig,
) -> ProbeOutcome:
    """Probe an HTTP endpoint and apply the latency threshold."""
    outcome = probe_http(url, expected_status=expected_status, timeout_config=timeout_config)
    return _apply_latency_threshold(outcome, max_latency)


def _probe_tcp_target(target: str, port: int | None, timeout_config: TimeoutConfig) -> ProbeOutcome:
    """Probe a TCP target once."""
    return probe_tcp(target, port=port, timeout_config=timeout_config)


def _probe_certificate(domain: str, days_before: int, timeout_config: TimeoutConfig) -> ProbeOutcome:
    """Probe a certificate once."""
    return probe_cert(domain, days_before=days_before, timeout_config=timeout_config)


def _common_monitor_options(
    interval: float | None,
    cycles: int | None,
    log_file: str | None,
    history_file: str | None,
    webhook_url: str | None,
    *,
    quiet: bool,
) -> MonitorOptions:
    """Build monitor options with configuration defaults."""
    config = active_config()
    return MonitorOptions(
        interval=config.monitor_interval if interval is None else interval,
        cycles=max(0, cycles or 0),
        log_file=log_file,
        history_file=history_file,
        webhook_url=webhook_url or config.webhook_url,
        quiet=quiet,
    )


def _monitor_options_decorators() -> Any:
    """Return shared Click options for monitoring loops."""
    return [
        click.option("--interval", "-i", type=float, default=None, help="Seconds between cycles."),
        click.option("--cycles", "-c", type=int, default=0, show_default=True, help="Cycles to run (0 = infinite)."),
        click.option("--log-file", "-l", type=click.Path(), default=None, help="Append cycles to this JSONL file."),
        click.option(
            "--history",
            "history_file",
            type=click.Path(),
            default=None,
            callback=lambda ctx, _param, value: (
                _NO_HISTORY_SENTINEL if ctx.meta.get("monitor_no_history") else value
            ),
            help="History JSONL path.",
        ),
        click.option(
            "--no-history",
            is_flag=True,
            is_eager=True,
            expose_value=False,
            callback=lambda ctx, _param, value: (
                ctx.meta.setdefault("monitor_no_history", bool(value)) or value
            ),
            help="Do not write observations to history.",
        ),
        click.option("--webhook", "webhook_url", default=None, help="POST alerts to this webhook URL."),
    ]


def _apply_options(func: Any) -> Any:
    """Attach shared monitoring options to a command."""
    for option in reversed(_monitor_options_decorators()):
        func = option(func)
    return func


@monitor_group.command(name="http")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("url", required=True)
@click.option("--expected-status", type=int, default=_DEFAULT_EXPECTED_STATUS, show_default=True)
@click.option("--max-latency", type=float, default=None, help="Alert when latency exceeds this many ms.")
@_apply_options
def monitor_http(
    url: str,
    expected_status: int,
    max_latency: float | None,
    interval: float | None,
    cycles: int,
    log_file: str | None,
    history_file: str | None,
    webhook_url: str | None,
    timeout_config: TimeoutConfig,
    *,
    quiet: bool = False,
) -> list[dict[str, Any]]:
    """Monitor an HTTP endpoint continuously."""
    options = _common_monitor_options(
        interval,
        cycles,
        log_file,
        _history_path(history_file),
        webhook_url,
        quiet=quiet,
    )
    probe = partial(_probe_http_endpoint, url, expected_status, max_latency, timeout_config)
    return run_monitor(probe, options, timeout_config)


@monitor_group.command(name="tcp")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("target", required=True)
@click.option("--port", "-p", type=int, default=None, help="Port override (also accepted as host:port).")
@_apply_options
def monitor_tcp(
    target: str,
    port: int | None,
    interval: float | None,
    cycles: int,
    log_file: str | None,
    history_file: str | None,
    webhook_url: str | None,
    timeout_config: TimeoutConfig,
    *,
    quiet: bool = False,
) -> list[dict[str, Any]]:
    """Monitor a TCP port and read its first banner line."""
    options = _common_monitor_options(
        interval,
        cycles,
        log_file,
        _history_path(history_file),
        webhook_url,
        quiet=quiet,
    )
    probe = partial(_probe_tcp_target, target, port, timeout_config)
    return run_monitor(probe, options, timeout_config)


@monitor_group.command(name="cert")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("domain", required=True)
@click.option(
    "--days-before",
    "-d",
    type=int,
    default=_DEFAULT_CERT_DAYS_BEFORE,
    show_default=True,
    help="Expiry warning threshold.",
)
@_apply_options
def monitor_cert(
    domain: str,
    days_before: int,
    interval: float | None,
    cycles: int,
    log_file: str | None,
    history_file: str | None,
    webhook_url: str | None,
    timeout_config: TimeoutConfig,
    *,
    quiet: bool = False,
) -> list[dict[str, Any]]:
    """Monitor a TLS certificate for expiry."""
    options = _common_monitor_options(
        interval,
        cycles,
        log_file,
        _history_path(history_file),
        webhook_url,
        quiet=quiet,
    )
    probe = partial(_probe_certificate, domain, days_before, timeout_config)
    return run_monitor(probe, options, timeout_config)


@monitor_group.command(name="run")
@common_cli_options(include_quiet=True, include_timeout=True)
@click.argument("config_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--interval", "-i", type=float, default=None, help="Override the configured interval.")
@click.option("--cycles", "-c", type=int, default=None, help="Override the configured cycle count.")
@click.option("--log-file", "-l", type=click.Path(), default=None, help="Override the configured log file.")
@click.option("--history", "history_file", type=click.Path(), default=None, help="History JSONL path.")
@click.option("--no-history", is_flag=True, help="Do not write observations to history.")
@click.option("--webhook", "webhook_url", default=None, help="Override the configured webhook.")
def monitor_run(
    config_file: str,
    interval: float | None,
    cycles: int | None,
    log_file: str | None,
    history_file: str | None,
    webhook_url: str | None,
    timeout_config: TimeoutConfig,
    *,
    no_history: bool = False,
    quiet: bool = False,
) -> list[dict[str, Any]]:
    """Run a suite of monitoring targets from a YAML or TOML file."""
    try:
        targets, settings = load_monitor_config(config_file)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    options = _common_monitor_options(
        settings.get("interval") if interval is None else interval,
        int(settings.get("cycles") or 0) if cycles is None else cycles,
        log_file or settings.get("log_file"),
        _history_path(history_file or settings.get("history_file"), no_history=no_history),
        webhook_url or settings.get("webhook_url"),
        quiet=quiet,
    )
    return run_suite(targets, options, timeout_config)


@monitor_group.command(name="report")
@common_cli_options()
@click.argument("log_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--hours", type=float, default=None, help="Only records from the last N hours.")
@click.option("--kind", default=None, help="Filter by observation kind.")
@click.option("--target", default=None, help="Filter by exact target.")
def monitor_report(
    log_file: str,
    hours: float | None,
    kind: str | None,
    target: str | None,
) -> list[dict[str, Any]]:
    """Aggregate any generic monitoring JSONL log."""
    records = history_module.filter_history(
        history_module.load_history(log_file),
        hours=hours,
        kind=kind,
        target=target,
    )
    if not records:
        raise click.ClickException("Log file contains no matching records.")
    return history_module.history_summary(records)


@monitor_group.command(name="alert-webhook")
@common_cli_options(include_timeout=True)
@click.argument("url", required=True)
@click.option("--message", default="Nadzoring test alert", show_default=True)
def monitor_alert_webhook(url: str, message: str, timeout_config: TimeoutConfig) -> list[dict[str, Any]]:
    """Send a test alert through the webhook connector."""
    delivery = send_webhook(
        url,
        {"event": "test", "message": message, "source": "nadzoring"},
        timeout_config,
    )
    return [delivery]
