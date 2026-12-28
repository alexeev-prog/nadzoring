"""Generic monitoring loop, suite runner and webhook notifications."""

from __future__ import annotations

import json
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from time import sleep
from typing import Any

import yaml

from nadzoring.history import Observation, append_observation, utc_now
from nadzoring.logger import get_logger
from nadzoring.monitoring.probes import ProbeOutcome, probe_cert, probe_http, probe_tcp
from nadzoring.plugins.connectors.web import WebhookConnector
from nadzoring.utils.timeout import TimeoutConfig

logger = get_logger(__name__)

SUPPORTED_KINDS: tuple[str, ...] = ("http", "tcp", "cert")
_DEFAULT_EXPECTED_STATUS: int = 200
_DEFAULT_CERT_DAYS_BEFORE: int = 14


@dataclass(frozen=True)
class MonitorOptions:
    """Options shared by every monitoring loop.

    Attributes:
        interval: Seconds between cycles.
        cycles: Number of cycles; ``0`` runs until interrupted.
        log_file: Optional JSONL log path.
        history_file: Optional history JSONL path.
        webhook_url: Optional alert webhook URL.
        quiet: Suppress console alerts.
    """

    interval: float = 60.0
    cycles: int = 0
    log_file: str | None = None
    history_file: str | None = None
    webhook_url: str | None = None
    quiet: bool = False
    alert_callback: Callable[[dict[str, Any]], None] | None = field(default=None, compare=False)


@dataclass(frozen=True)
class MonitorTarget:
    """One target from a monitor suite configuration.

    Attributes:
        kind: Probe kind (``http``, ``tcp`` or ``cert``).
        target: Target string.
        options: Extra probe options.
    """

    kind: str
    target: str
    options: dict[str, Any] = field(default_factory=dict)


def _write_log(path: str | None, row: dict[str, Any]) -> None:
    """Append a monitoring row to a JSONL file when configured."""
    if path is None:
        return
    destination = Path(path).expanduser()
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(row, ensure_ascii=False, default=str))
        handle.write("\n")


def send_webhook(url: str, payload: dict[str, Any], timeout_config: TimeoutConfig | None = None) -> dict[str, Any]:
    """Deliver a JSON payload using the webhook connector.

    Args:
        url: Webhook URL.
        payload: JSON-serialisable event.
        timeout_config: Unified timeout configuration.

    Returns:
        Delivery report with ``url``, ``status``, ``http_status`` and ``error``.
    """
    connector = WebhookConnector(
        target=url,
        payload=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        expected_status=_DEFAULT_EXPECTED_STATUS,
        timeout_config=timeout_config or TimeoutConfig(),
    )
    result = connector.probe()
    return {
        "url": url,
        "status": result.status,
        "http_status": result.details.get("http_status"),
        "error": result.error,
    }


def _notify(outcome: ProbeOutcome, row: dict[str, Any], options: MonitorOptions, config: TimeoutConfig) -> None:
    """Emit a console alert and optional webhook for a non-ok outcome."""
    if outcome.status == "ok":
        return
    if options.alert_callback is not None:
        options.alert_callback(row)
    if not options.quiet:
        logger.warning("Monitor alert: %s %s -> %s (%s)", outcome.kind, outcome.target, outcome.status, outcome.detail)
    if options.webhook_url:
        delivery = send_webhook(
            options.webhook_url,
            {"event": "monitor_alert", "kind": outcome.kind, "target": outcome.target, "status": outcome.status},
            config,
        )
        if delivery["status"] != "ok":
            logger.warning("Webhook delivery failed for %s: %s", options.webhook_url, delivery["error"])


def _record(outcome: ProbeOutcome, options: MonitorOptions, config: TimeoutConfig) -> dict[str, Any]:
    """Build, persist and notify for one probe outcome."""
    row = {"timestamp": utc_now(), **outcome.as_row()}
    _write_log(options.log_file, row)
    if options.history_file:
        observation = Observation(
            timestamp=str(row["timestamp"]),
            kind=outcome.kind,
            target=outcome.target,
            status=outcome.status,
            latency_ms=outcome.latency_ms,
            details=outcome.data,
        )
        append_observation(observation, options.history_file)
    _notify(outcome, row, options, config)
    return row


def _run_batch(
    probe_batch: Callable[[], list[ProbeOutcome]],
    options: MonitorOptions,
    timeout_config: TimeoutConfig,
) -> list[dict[str, Any]]:
    """Run a probe batch for the configured number of cycles."""
    rows: list[dict[str, Any]] = []
    cycle = 0
    while True:
        cycle += 1
        rows.extend(_record(outcome, options, timeout_config) for outcome in probe_batch())
        if options.cycles and cycle >= options.cycles:
            break
        try:
            sleep(options.interval)
        except KeyboardInterrupt:
            break
    return rows


def run_monitor(
    probe: Callable[[], ProbeOutcome],
    options: MonitorOptions,
    timeout_config: TimeoutConfig | None = None,
) -> list[dict[str, Any]]:
    """Run one probe repeatedly.

    Args:
        probe: Callable returning a :class:`ProbeOutcome`.
        options: Monitoring options.
        timeout_config: Unified timeout configuration.

    Returns:
        Flat list of monitoring rows across all cycles.
    """
    config = timeout_config or TimeoutConfig()
    return _run_batch(lambda: [probe()], options, config)


def _run_http_probe(target: MonitorTarget, expected: int, timeout_config: TimeoutConfig) -> ProbeOutcome:
    """Probe the configured HTTP endpoint."""
    return probe_http(target.target, expected_status=expected, timeout_config=timeout_config)


def _run_tcp_probe(
    target: MonitorTarget,
    port: int | None,
    timeout_config: TimeoutConfig,
    *,
    read_banner: bool,
) -> ProbeOutcome:
    """Probe the configured TCP port."""
    return probe_tcp(target.target, port=port, timeout_config=timeout_config, read_banner=read_banner)


def _run_cert_probe(target: MonitorTarget, days: int, timeout_config: TimeoutConfig) -> ProbeOutcome:
    """Probe the configured certificate."""
    return probe_cert(target.target, days_before=days, timeout_config=timeout_config)


def _run_all_probes(probes: list[Callable[[], ProbeOutcome]]) -> list[ProbeOutcome]:
    """Run every configured probe once."""
    return [probe() for probe in probes]


def build_probe(target: MonitorTarget, timeout_config: TimeoutConfig) -> Callable[[], ProbeOutcome]:
    """Create a probe callable from a suite target.

    Args:
        target: Configured target.
        timeout_config: Unified timeout configuration.

    Returns:
        Zero-argument callable returning a probe outcome.

    Raises:
        ValueError: When the target kind is not supported.
    """
    if target.kind == "http":
        expected = int(target.options.get("expected_status", _DEFAULT_EXPECTED_STATUS))
        return partial(_run_http_probe, target, expected, timeout_config)
    if target.kind == "tcp":
        port_value = target.options.get("port")
        port = None if port_value is None else int(port_value)
        read_banner = bool(target.options.get("read_banner", True))
        return partial(_run_tcp_probe, target, port, timeout_config, read_banner=read_banner)
    if target.kind == "cert":
        days = int(target.options.get("days_before", _DEFAULT_CERT_DAYS_BEFORE))
        return partial(_run_cert_probe, target, days, timeout_config)
    raise ValueError(f"Unsupported monitor target kind: {target.kind}")


def run_suite(
    targets: list[MonitorTarget],
    options: MonitorOptions,
    timeout_config: TimeoutConfig | None = None,
) -> list[dict[str, Any]]:
    """Run a suite of monitoring targets sequentially in each cycle.

    Args:
        targets: Configured targets.
        options: Monitoring options.
        timeout_config: Unified timeout configuration.

    Returns:
        Flat list of monitoring rows across all cycles.
    """
    config = timeout_config or TimeoutConfig()
    probes = [build_probe(target, config) for target in targets]
    return _run_batch(partial(_run_all_probes, probes), options, config)


def _load_mapping(path: Path) -> dict[str, Any]:
    """Load a YAML or TOML mapping from a file."""
    suffix = path.suffix.lower()
    try:
        if suffix == ".toml":
            with path.open("rb") as handle:
                data = tomllib.load(handle)
        else:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, yaml.YAMLError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(f"Cannot read monitor config: {exc}") from exc
    if not isinstance(data, dict):
        raise TypeError("Monitor config must be a mapping")
    return data


def load_monitor_config(path: str | Path) -> tuple[list[MonitorTarget], dict[str, Any]]:
    """Load a monitor suite from a YAML or TOML file.

    Args:
        path: Configuration file path.

    Returns:
        Tuple of parsed targets and global settings (``interval``, ``cycles``,
        ``log_file``, ``history_file``, ``webhook_url``).

    Raises:
        ValueError: When the file is unreadable or contains invalid targets.
    """
    source = Path(path).expanduser()
    data = _load_mapping(source)
    raw_targets = data.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        raise ValueError("Monitor config requires a non-empty 'targets' list")

    targets: list[MonitorTarget] = []
    for raw in raw_targets:
        if not isinstance(raw, dict):
            raise TypeError("Each monitor target must be a mapping")
        kind = str(raw.get("kind", "")).lower()
        value = raw.get("target")
        if kind not in SUPPORTED_KINDS:
            raise ValueError(f"Unsupported monitor target kind: {kind}")
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Each monitor target requires a non-empty 'target'")
        options = {key: item for key, item in raw.items() if key not in {"kind", "target"}}
        targets.append(MonitorTarget(kind=kind, target=value.strip(), options=options))

    settings = {
        "interval": data.get("interval"),
        "cycles": data.get("cycles", 0),
        "log_file": data.get("log_file"),
        "history_file": data.get("history_file"),
        "webhook_url": data.get("webhook_url"),
    }
    return targets, settings
