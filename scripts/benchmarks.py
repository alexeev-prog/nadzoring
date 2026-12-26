"""Reproducible benchmark suite using real network, crypto and dashboard workloads.

Run from the repository root::

    python scripts/benchmarks.py --output benchmarks/latest.json

The script measures:
* CLI process startup;
* live DNS server responsiveness against public resolvers;
* live HTTP probing and TLS policy audits for public endpoints;
* hashing, symmetric/asymmetric encryption, key generation, signing, TOTP
  and certificate creation;
* a built-in cryptographic pipeline executed through the real CLI catalog;
* in-process dashboard API latency and result export conversion.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import yaml  # ruff: ignore[module-import-not-at-top-of-file]
from aiohttp.test_utils import TestClient, TestServer  # ruff: ignore[module-import-not-at-top-of-file]

from nadzoring import (  # ruff: ignore[module-import-not-at-top-of-file]
    __version__,
    _native,  # ruff: ignore[import-private-name]
)
from nadzoring.dns_lookup.benchmark import benchmark_dns_servers  # ruff: ignore[module-import-not-at-top-of-file]
from nadzoring.network_base import address_tools  # ruff: ignore[module-import-not-at-top-of-file]
from nadzoring.network_base.http_ping import http_ping  # ruff: ignore[module-import-not-at-top-of-file]
from nadzoring.pipeline import conditions, converters, templates  # ruff: ignore[module-import-not-at-top-of-file]
from nadzoring.pipeline.converters import convert_pipeline  # ruff: ignore[module-import-not-at-top-of-file]
from nadzoring.pipeline.engine import execute_pipeline  # ruff: ignore[module-import-not-at-top-of-file]
from nadzoring.pipeline.library import get_template  # ruff: ignore[module-import-not-at-top-of-file]
from nadzoring.pipeline.schema import normalise_pipeline  # ruff: ignore[module-import-not-at-top-of-file]
from nadzoring.security import password_strength  # ruff: ignore[module-import-not-at-top-of-file]
from nadzoring.security.check_website_ssl_cert import check_ssl_certificate_safe  # ruff: ignore[module-import-not-at-top-of-file]
from nadzoring.security.crypto import audit_tls  # ruff: ignore[module-import-not-at-top-of-file]
from nadzoring.security.crypto_tools import (  # ruff: ignore[module-import-not-at-top-of-file]
    create_self_signed_certificate,
    generate_keypair,
    sign_data,
    symmetric_decrypt,
    symmetric_encrypt,
    verify_signature,
)
from nadzoring.security.hash_tools import hash_text  # ruff: ignore[module-import-not-at-top-of-file]
from nadzoring.utils import (  # ruff: ignore[module-import-not-at-top-of-file]
    validators,
    yaml_compat,
)
from nadzoring.utils.timeout import TimeoutConfig  # ruff: ignore[module-import-not-at-top-of-file]
from nadzoring.web import auth, catalog, export, runner  # ruff: ignore[module-import-not-at-top-of-file]
from nadzoring.web.export import EXPORT_FORMATS, export_result  # ruff: ignore[module-import-not-at-top-of-file]
from nadzoring.web.runner import run_command  # ruff: ignore[module-import-not-at-top-of-file]
from nadzoring.web.server import Dashboard, WebSettings  # ruff: ignore[module-import-not-at-top-of-file]

_NETWORK_TIMEOUT = TimeoutConfig(connect=5.0, read=10.0, lifetime=20.0)
_DNS_SERVERS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")
_HTTP_TARGETS = ("https://example.com", "https://www.cloudflare.com", "https://github.com")
_TLS_TARGETS = ("example.com", "www.cloudflare.com", "www.wikipedia.org")


def _percentile(ordered: list[float], fraction: float) -> float:
    """Return a nearest-rank percentile from an already sorted sample list."""
    index = max(0, min(len(ordered) - 1, math.ceil(fraction * len(ordered)) - 1))
    return ordered[index]


def _stats(samples: list[float]) -> dict[str, Any]:
    """Summarise timing samples in milliseconds."""
    ordered = sorted(samples)
    return {
        "iterations": len(samples),
        "mean_ms": round(statistics.fmean(samples), 3),
        "median_ms": round(statistics.median(samples), 3),
        "p95_ms": round(_percentile(ordered, 0.95), 3),
        "min_ms": round(ordered[0], 3),
        "max_ms": round(ordered[-1], 3),
    }


def _timed(call: Callable[[], Any], *, repeat: int, warmup: int = 0) -> tuple[Any, dict[str, Any]]:
    """Run a synchronous callable and return its last value and timing statistics."""
    for _ in range(warmup):
        call()
    samples: list[float] = []
    value: Any = None
    for _ in range(repeat):
        started = time.perf_counter_ns()
        value = call()
        samples.append((time.perf_counter_ns() - started) / 1_000_000)
    return value, _stats(samples)


def _environment() -> dict[str, Any]:
    """Collect host and package metadata recorded with benchmark results."""
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "nadzoring_version": __version__,
        "python_version": sys.version.split()[0],
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor() or "unknown",
        "cpu_count": os.cpu_count() or 0,
    }


def benchmark_cli_startup() -> dict[str, Any]:
    """Measure process startup time for ``python -m nadzoring --help``."""
    command = [sys.executable, "-m", "nadzoring", "--help"]

    def run_help() -> int:
        completed = subprocess.run(command, check=False, capture_output=True)
        return completed.returncode

    code, stats = _timed(run_help, repeat=8, warmup=1)
    return {
        "command": "python -m nadzoring --help",
        "exit_code": code,
        **stats,
    }


def benchmark_dns() -> dict[str, Any]:
    """Benchmark live DNS queries against real public resolvers."""
    domain = "example.com"
    queries = 20
    started = time.perf_counter()
    results = benchmark_dns_servers(
        domain=domain,
        servers=list(_DNS_SERVERS),
        record_type="A",
        queries=queries,
        parallel=True,
        timeout_config=TimeoutConfig(connect=2.0, read=3.0, lifetime=15.0),
    )
    return {
        "domain": domain,
        "record_type": "A",
        "queries_per_server": queries,
        "wall_time_ms": round((time.perf_counter() - started) * 1000, 2),
        "servers": [
            {
                "server": item["server"],
                "avg_ms": round(float(item["avg_response_time"]), 3),
                "min_ms": round(float(item["min_response_time"]), 3),
                "max_ms": round(float(item["max_response_time"]), 3),
                "success_rate_pct": float(item["success_rate"]),
                "failed_queries": int(item["failed_queries"]),
            }
            for item in results
        ],
    }


def benchmark_http() -> dict[str, Any]:
    """Probe real HTTP endpoints and record status and timing metrics."""
    rows: list[dict[str, Any]] = []
    for url in _HTTP_TARGETS:
        try:
            results = [
                http_ping(url, timeout_config=_NETWORK_TIMEOUT, include_headers=False)
                for _ in range(3)
            ]
            sample_totals = [float(item.total_ms) for item in results if item.total_ms is not None]
            last = results[-1]
            rows.append({
                "url": url,
                "status_code": last.status_code,
                "error": last.error,
                "dns_ms": last.dns_ms,
                "ttfb_ms": last.ttfb_ms,
                "total_ms": last.total_ms,
                "median_total_ms": round(statistics.median(sample_totals), 3) if sample_totals else None,
                "samples_total_ms": sample_totals,
            })
        except Exception as exc:  # pragma: no cover - defensive for offline hosts
            rows.append({"url": url, "error": repr(exc)})
    return {"targets": rows}


def benchmark_tls() -> dict[str, Any]:
    """Audit real TLS endpoints with the configured cryptographic policy."""
    rows: list[dict[str, Any]] = []
    for host in _TLS_TARGETS:
        try:
            result, stats = _timed(
                lambda target=host: audit_tls(target, 443, timeout_config=_NETWORK_TIMEOUT),
                repeat=3,
                warmup=0,
            )
            certificate = result.get("certificate") if isinstance(result.get("certificate"), dict) else {}
            rows.append({
                "host": host,
                "ok": bool(result.get("ok")),
                "tls_version": result.get("tls_version"),
                "cipher": result.get("cipher"),
                "certificate_valid": certificate.get("valid"),
                "certificate_days_remaining": certificate.get("days_remaining"),
                "error": result.get("error"),
                **stats,
            })
        except Exception as exc:  # pragma: no cover - defensive for offline hosts
            rows.append({"host": host, "error": repr(exc)})
    return {"targets": rows}


def benchmark_ssl_detail() -> dict[str, Any]:
    """Measure the full certificate/protocol check for a single real domain."""
    try:
        started = time.perf_counter()
        result = check_ssl_certificate_safe("example.com", timeout_config=_NETWORK_TIMEOUT)
        duration = (time.perf_counter() - started) * 1000
        return {
            "domain": "example.com",
            "status": result.get("status"),
            "remaining_days": result.get("remaining_days"),
            "protocol_support": result.get("protocols"),
            "duration_ms": round(duration, 3),
        }
    except Exception as exc:  # pragma: no cover - defensive for offline hosts
        return {"domain": "example.com", "error": repr(exc)}


def benchmark_crypto() -> dict[str, Any]:
    """Benchmark hashing, encryption, key generation, signing and TOTP."""
    payload_one_mb = "a" * 1_000_000
    hashing = {}
    for algorithm in ("sha256", "sha512"):
        _, stats = _timed(lambda name=algorithm: hash_text(payload_one_mb, algorithm=name), repeat=10, warmup=1)
        hashing[algorithm] = {
            **stats,
            "throughput_mb_s": round(1.0 / (stats["median_ms"] / 1000), 2),
        }

    symmetric: dict[str, Any] = {}
    data = b"x" * 65_536
    passphrase = "nadzoring-benchmark-passphrase"
    for algorithm in ("aes-256-gcm", "chacha20-poly1305"):
        token, enc_stats = _timed(
            lambda name=algorithm: symmetric_encrypt(data, passphrase, algorithm=name),
            repeat=5,
            warmup=1,
        )
        _, dec_stats = _timed(lambda value=token: symmetric_decrypt(value, passphrase), repeat=5, warmup=1)
        symmetric[algorithm] = {
            "payload_bytes": len(data),
            "encrypt": enc_stats,
            "decrypt": dec_stats,
            "encrypt_mb_s": round((len(data) / 1_048_576) / (enc_stats["median_ms"] / 1000), 2),
            "decrypt_mb_s": round((len(data) / 1_048_576) / (dec_stats["median_ms"] / 1000), 2),
        }

    password_hash, hash_stats = _timed(
        lambda: auth.hash_password("correct horse battery staple"),
        repeat=8,
        warmup=1,
    )
    _, scrypt_verify_stats = _timed(
        lambda: auth.verify_password("correct horse battery staple", password_hash),
        repeat=8,
        warmup=1,
    )

    keygen: dict[str, Any] = {}
    key_specs = (
        ("rsa-2048", lambda: generate_keypair("rsa", key_size=2048), 5),
        ("rsa-3072", lambda: generate_keypair("rsa", key_size=3072), 3),
        ("rsa-4096", lambda: generate_keypair("rsa", key_size=4096), 2),
        ("ec-p256", lambda: generate_keypair("ec"), 20),
        ("ed25519", lambda: generate_keypair("ed25519"), 30),
        ("ed448", lambda: generate_keypair("ed448"), 10),
    )
    for label, generator, repeat in key_specs:
        _, stats = _timed(generator, repeat=repeat, warmup=0)
        keygen[label] = stats

    signing: dict[str, Any] = {}
    message = b"nadzoring benchmark message " * 64
    sign_specs = (
        ("rsa-2048-sha256", lambda: generate_keypair("rsa", key_size=2048), 40),
        ("ed25519", lambda: generate_keypair("ed25519"), 200),
    )
    for label, generator, repeat in sign_specs:
        keypair = generator()
        signature, sign_stats = _timed(
            lambda pair=keypair: sign_data(message, pair["private_key_pem"]),
            repeat=repeat,
            warmup=2,
        )
        verified, verify_stats = _timed(
            lambda pair=keypair, sig=signature: verify_signature(message, sig, pair["public_key_pem"]),
            repeat=repeat,
            warmup=2,
        )
        signing[label] = {
            "message_bytes": len(message),
            "verified": bool(verified),
            "sign": sign_stats,
            "verify": verify_stats,
        }

    _, cert_stats = _timed(
        lambda: create_self_signed_certificate(
            "benchmark.example",
            san=("www.benchmark.example",),
            algorithm="ec",
            curve="secp256r1",
        ),
        repeat=10,
        warmup=1,
    )

    secret = auth.generate_totp_secret()
    code, totp_stats = _timed(lambda: auth.totp_code(secret), repeat=2000, warmup=10)
    _, totp_verify_stats = _timed(lambda: auth.verify_totp(secret, code), repeat=1000, warmup=10)

    return {
        "hashing": hashing,
        "symmetric": symmetric,
        "scrypt_password": {"hash": hash_stats, "verify": scrypt_verify_stats},
        "keygen": keygen,
        "signing": signing,
        "certificate_ec": cert_stats,
        "totp": {"generate": totp_stats, "verify": totp_verify_stats},
    }


def benchmark_pipeline() -> dict[str, Any]:
    """Execute and convert the real ``crypto-handshake`` pipeline template."""
    entries = catalog.build_catalog()
    index = catalog.catalog_index(entries)
    document = get_template("crypto-handshake")
    pipeline = normalise_pipeline(document, index)

    run_times: list[float] = []
    last_result: dict[str, Any] = {}
    for _ in range(3):
        started = time.perf_counter()
        last_result = asyncio.run(execute_pipeline(pipeline, entries=entries))
        run_times.append((time.perf_counter() - started) * 1000)

    conversion: dict[str, Any] = {}
    for target in ("github", "gitlab"):
        _, stats = _timed(lambda name=target: convert_pipeline(pipeline, name, index=index), repeat=20, warmup=2)
        conversion[target] = stats

    return {
        "template": "crypto-handshake",
        "ok": bool(last_result.get("ok")),
        "steps": len(last_result.get("steps", [])),
        "step_statuses": [
            {"id": step.get("id"), "status": step.get("status")}
            for step in last_result.get("steps", [])
        ],
        "runs": _stats(run_times),
        "conversion": conversion,
    }


async def _web_api_scenario() -> dict[str, Any]:
    """Measure real dashboard HTTP request latency against an isolated app."""
    with tempfile.TemporaryDirectory() as temp_dir:
        root = Path(temp_dir)
        static_dir = ROOT / "src" / "nadzoring" / "web" / "static"
        settings = WebSettings(
            static_dir=static_dir,
            pipelines_file=root / "pipelines.json",
            history_file=root / "history.jsonl",
            reports_dir=root / "reports",
            log_file=root / "events.jsonl",
            auth_file=root / "auth.json",
            run_timeout=5.0,
            config_file=root / "nadzoring.toml",
        )
        dashboard = Dashboard(settings)
        client = TestClient(TestServer(dashboard.build()))
        await client.start_server()
        try:
            paths = (
                "/api/health",
                "/api/commands",
                "/api/overview",
                "/api/settings",
                "/api/crypto/status",
            )
            rows: dict[str, Any] = {}
            for path in paths:
                samples: list[float] = []
                status = 0
                for _ in range(30):
                    started = time.perf_counter_ns()
                    response = await client.get(path)
                    await response.read()
                    samples.append((time.perf_counter_ns() - started) / 1_000_000)
                    status = response.status
                rows[path] = {"status": status, **_stats(samples)}
            return {"requests_per_endpoint": 30, "endpoints": rows}
        finally:
            await client.close()


def benchmark_web_api() -> dict[str, Any]:
    """Run the async dashboard API benchmark."""
    return asyncio.run(_web_api_scenario())


def benchmark_export() -> dict[str, Any]:
    """Convert a real offline command result into every export format."""

    async def execute_source() -> dict[str, Any]:
        entries = catalog.build_catalog()
        result = await run_command("networking ip-info", {"address": "192.168.1.10"}, entries=entries)
        return result.as_dict()

    source = asyncio.run(execute_source())
    rows: dict[str, Any] = {}
    for fmt in EXPORT_FORMATS:
        output, stats = _timed(lambda name=fmt: export_result(name, source), repeat=30, warmup=2)
        rows[fmt] = {
            "filename": output["filename"],
            "content_type": output["content_type"],
            "content_bytes": len(output["content"].encode("utf-8")),
            **stats,
        }
    return {
        "source_command": "networking ip-info 192.168.1.10",
        "source_ok": bool(source.get("ok")),
        "formats": rows,
    }


def _safe_benchmark(name: str, callable_fn: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    """Run one benchmark section and capture unexpected failures."""
    try:
        return callable_fn()
    except Exception as exc:  # pragma: no cover - defensive
        return {"error": repr(exc), "section": name}


def _render_network(lines: list[str], benchmarks: dict[str, Any]) -> None:
    """Append DNS, HTTP and TLS benchmark sections to the Markdown report."""
    dns = benchmarks.get("dns")
    if isinstance(dns, dict) and "servers" in dns:
        lines.extend([
            "## DNS (`example.com`, A record)",
            "",
            "| Server | Avg ms | Min ms | Max ms | Success |",
            "|---|---:|---:|---:|---:|",
        ])
        lines.extend(
            f"| {row['server']} | {row['avg_ms']} | {row['min_ms']} | {row['max_ms']} | {row['success_rate_pct']}% |"
            for row in dns["servers"]
        )
        lines.append("")
    http = benchmarks.get("http")
    if isinstance(http, dict) and "targets" in http:
        lines.extend([
            "## HTTP probing",
            "",
            "| URL | Status | DNS ms | TTFB ms | Total ms | Median total ms |",
            "|---|---:|---:|---:|---:|---:|",
        ])
        lines.extend(
            f"| {row.get('url')} | {row.get('status_code', 'error')} | {row.get('dns_ms', '—')} | "
            f"{row.get('ttfb_ms', '—')} | {row.get('total_ms', '—')} | {row.get('median_total_ms', '—')} |"
            for row in http["targets"]
        )
        lines.append("")
    tls = benchmarks.get("tls")
    if isinstance(tls, dict) and "targets" in tls:
        lines.extend([
            "## TLS audits",
            "",
            "| Host | OK | TLS | Cipher | Median ms |",
            "|---|---:|---|---|---:|",
        ])
        lines.extend(
            f"| {row.get('host')} | {row.get('ok')} | {row.get('tls_version')} | "
            f"{row.get('cipher')} | {row.get('median_ms', '—')} |"
            for row in tls["targets"]
        )
        lines.append("")


def _render_crypto(lines: list[str], benchmarks: dict[str, Any]) -> None:
    """Append the cryptography benchmark section to the Markdown report."""
    crypto = benchmarks.get("crypto")
    if not isinstance(crypto, dict) or "hashing" not in crypto:
        return
    lines.extend([
        "## Cryptography",
        "",
        "| Operation | Median ms | Throughput |",
        "|---|---:|---:|",
    ])
    lines.extend(
        f"| hash {name} (1 MB) | {row['median_ms']} | {row['throughput_mb_s']} MB/s |"
        for name, row in crypto["hashing"].items()
    )
    for name, row in crypto["symmetric"].items():
        lines.extend((
            f"| {name} encrypt (64 KiB) | {row['encrypt']['median_ms']} | {row['encrypt_mb_s']} MB/s |",
            f"| {name} decrypt (64 KiB) | {row['decrypt']['median_ms']} | {row['decrypt_mb_s']} MB/s |",
        ))
    lines.extend((
        f"| scrypt hash password | {crypto['scrypt_password']['hash']['median_ms']} | — |",
        f"| scrypt verify password | {crypto['scrypt_password']['verify']['median_ms']} | — |",
    ))
    lines.extend(f"| keygen {name} | {row['median_ms']} | — |" for name, row in crypto["keygen"].items())
    for name, row in crypto["signing"].items():
        lines.extend((
            f"| sign {name} | {row['sign']['median_ms']} | verified={row['verified']} |",
            f"| verify {name} | {row['verify']['median_ms']} | — |",
        ))
    lines.extend((
        f"| self-signed EC cert | {crypto['certificate_ec']['median_ms']} | — |",
        f"| TOTP generate | {crypto['totp']['generate']['median_ms']} | — |",
        f"| TOTP verify | {crypto['totp']['verify']['median_ms']} | — |",
        "",
    ))


def _render_operations(lines: list[str], benchmarks: dict[str, Any]) -> None:
    """Append pipeline, dashboard API and export benchmark sections."""
    pipeline = benchmarks.get("pipeline")
    if isinstance(pipeline, dict) and "runs" in pipeline:
        run_line = (
            f"`crypto-handshake` ({pipeline['steps']} steps, ok={pipeline['ok']}): "
            f"median **{pipeline['runs']['median_ms']} ms**, p95 **{pipeline['runs']['p95_ms']} ms**."
        )
        conversion_line = (
            f"GitHub Actions conversion: median **{pipeline['conversion']['github']['median_ms']} ms**; "
            f"GitLab CI/CD conversion: median **{pipeline['conversion']['gitlab']['median_ms']} ms**."
        )
        lines.extend(["## Pipeline", "", run_line, conversion_line, ""])
    web_api = benchmarks.get("web_api")
    if isinstance(web_api, dict) and "endpoints" in web_api:
        lines.extend([
            "## Dashboard API",
            "",
            "| Endpoint | Status | Median ms | p95 ms |",
            "|---|---:|---:|---:|",
        ])
        lines.extend(
            f"| `{path}` | {row['status']} | {row['median_ms']} | {row['p95_ms']} |"
            for path, row in web_api["endpoints"].items()
        )
        lines.append("")
    optimization = benchmarks.get("optimization")
    if isinstance(optimization, dict) and "password_strength" in optimization:
        lines.extend([
            "## Optimization: native vs Python fallback",
            "",
            "| Workload | Python median ms | Native median ms | Speedup |",
            "|---|---:|---:|---:|",
        ])
        labels = {
            "password_strength": "password strength (10k chars)",
            "template_render": "template render (120 placeholders)",
            "validator_batch": "validator batch (1000 domains)",
            "export_sanitize": "export sanitize (500 names)",
            "converter_helpers": "CI helpers (slug/env_key/quote)",
            "mac_parse": "MAC parse/classify (100 addresses)",
            "strip_ansi": "ANSI strip (50 lines)",
        }
        for key, label in labels.items():
            row = optimization.get(key)
            if isinstance(row, dict):
                lines.append(
                    f"| {label} | {row['fallback']['median_ms']} | {row['native']['median_ms']} | {row['speedup']}x |"
                )
        yaml_row = optimization.get("yaml_dump", {})
        if isinstance(yaml_row, dict):
            lines.append(
                f"| YAML dump (100 rows) | {yaml_row['python_safe_dumper']['median_ms']} | "
                f"{yaml_row['fast_dump']['median_ms']} (`{yaml_row['selected_dumper']}`) | {yaml_row['speedup']}x |"
            )
        catalog_row = optimization.get("catalog", {})
        if isinstance(catalog_row, dict):
            lines.append(
                f"| catalog build ({catalog_row['entries']} commands) | {catalog_row['uncached']['median_ms']} | "
                f"{catalog_row['cached']['median_ms']} (cached) | {catalog_row['speedup']}x |"
            )
        lines.append("")
    export = benchmarks.get("export")
    if isinstance(export, dict) and "formats" in export:
        lines.extend([
            "## Export conversion",
            "",
            "| Format | Median ms | Content bytes |",
            "|---|---:|---:|",
        ])
        lines.extend(
            f"| {name} | {row['median_ms']} | {row['content_bytes']} |"
            for name, row in export["formats"].items()
        )
        lines.append("")


def _render_markdown(result: dict[str, Any]) -> str:
    """Render a compact Markdown report from benchmark results."""
    env = result["environment"]
    lines = [
        "# Nadzoring benchmark results",
        "",
        f"- Generated: `{env['generated_at']}`",
        f"- Nadzoring: `{env['nadzoring_version']}`",
        f"- Python: `{env['python_version']}`",
        f"- Platform: `{env['platform']}`",
        f"- CPU count: `{env['cpu_count']}`",
        "",
    ]
    benchmarks = result["benchmarks"]
    startup = benchmarks.get("cli_startup")
    if isinstance(startup, dict) and "median_ms" in startup:
        startup_line = (
            f"`python -m nadzoring --help`: median **{startup['median_ms']} ms**, "
            f"p95 **{startup['p95_ms']} ms** ({startup['iterations']} runs)."
        )
        lines.extend(["## CLI startup", "", startup_line, ""])
    _render_network(lines, benchmarks)
    _render_crypto(lines, benchmarks)
    _render_operations(lines, benchmarks)
    return "\n".join(lines).rstrip() + "\n"


def benchmark_optimization() -> dict[str, Any]:
    """Compare native Rust paths, Python fallbacks and YAML C/Python dumpers."""
    previous = _native.native_module()

    def pair(call: Callable[[], Any], *, repeat: int, warmup: int = 2) -> dict[str, Any]:
        try:
            _native._set_native_module(None)  # ruff: ignore[private-member-access]
            _, fallback = _timed(call, repeat=repeat, warmup=warmup)
            _native._set_native_module(previous)  # ruff: ignore[private-member-access]
            _, native = _timed(call, repeat=repeat, warmup=warmup)
        finally:
            _native._set_native_module(previous)  # ruff: ignore[private-member-access]
        speedup = None
        if native["median_ms"] > 0:
            speedup = round(fallback["median_ms"] / native["median_ms"], 2)
        return {"fallback": fallback, "native": native, "speedup": speedup}

    long_password = "Xy9!" * 2500
    template_context = {"a": {"b": {"c": "value"}}, "items": [1, 2, 3]}
    template_text = "{{a.b.c}}-" * 120
    domains = ["example.com", "sub-domain.example.org", "-bad.example", "a" * 256] * 250
    results: dict[str, Any] = {
        "native_available": _native.native_available(),
        "password_strength": pair(
            lambda: password_strength.analyze_secret(long_password),
            repeat=15,
        ),
        "template_render": pair(
            lambda: templates.render_string(template_text, template_context),
            repeat=200,
        ),
        "validator_batch": pair(
            lambda: validators.validate_domains(domains),
            repeat=10,
        ),
        "export_sanitize": pair(
            lambda: [export._sanitize_name(f"metric-{index}!") for index in range(500)],  # ruff: ignore[private-member-access]
            repeat=10,
        ),
        "converter_helpers": pair(
            lambda: [
                converters._slug("Stage One", "pipeline"),  # ruff: ignore[private-member-access]
                converters._env_key("NADZORING_INPUT", " host name "),  # ruff: ignore[private-member-access]
                converters._quote("a b'c"),  # ruff: ignore[private-member-access]
            ],
            repeat=1000,
        ),
        "mac_parse": pair(
            lambda: [
                address_tools.analyse_mac(mac)
                for mac in ("A4-BB-CC-DD-EE-FF", "01:00:5e:00:00:01") * 50
            ],
            repeat=50,
        ),
        "strip_ansi": pair(
            lambda: [runner._strip_ansi("\x1b[31mred\x1b[0m plain") for _ in range(50)],  # ruff: ignore[private-member-access]
            repeat=50,
        ),
    }

    rows = [{"index": index, "name": f"row-{index}", "value": index * 1.5} for index in range(100)]
    _, pure_yaml = _timed(
        lambda: yaml.dump(
            rows,
            Dumper=yaml.SafeDumper,
            allow_unicode=True,
            sort_keys=False,
            default_flow_style=False,
        ),
        repeat=10,
        warmup=1,
    )
    _, c_yaml = _timed(lambda: yaml_compat.safe_dump(rows), repeat=10, warmup=1)
    results["yaml_dump"] = {
        "python_safe_dumper": pure_yaml,
        "selected_dumper": yaml_compat.SAFE_DUMPER.__name__,
        "fast_dump": c_yaml,
        "speedup": round(pure_yaml["median_ms"] / c_yaml["median_ms"], 2) if c_yaml["median_ms"] else None,
    }
    _, condition_stats = _timed(
        lambda: conditions.evaluate_condition("{{steps.idn.count}} >= 3", {"steps": {"idn": {"count": 3}}}),
        repeat=2000,
        warmup=10,
    )
    results["condition_cached"] = condition_stats
    catalog._reset_catalog_cache()  # ruff: ignore[private-member-access]
    catalog._default_catalog.cache_clear()  # ruff: ignore[private-member-access]
    _, uncached = _timed(lambda: (catalog._reset_catalog_cache(), catalog.build_catalog()), repeat=4)  # ruff: ignore[private-member-access]
    batch_size = 200
    _, cached_batch = _timed(lambda: [catalog.build_catalog() for _ in range(batch_size)], repeat=10, warmup=2)
    cached = {
        key: (round(value / batch_size, 6) if isinstance(value, float) else value)
        for key, value in cached_batch.items()
    }
    results["catalog"] = {
        "entries": len(catalog.build_catalog()),
        "uncached": uncached,
        "cached": cached,
        "speedup": round(uncached["median_ms"] / cached["median_ms"], 2) if cached["median_ms"] else None,
    }
    return results


def collect_benchmarks(*, offline: bool = False) -> dict[str, Any]:
    """Run every benchmark section and return the result document."""
    benchmarks: dict[str, Any] = {
        "cli_startup": _safe_benchmark("cli_startup", benchmark_cli_startup),
    }
    if offline:
        for name in ("dns", "http", "tls", "ssl_detail"):
            benchmarks[name] = {"skipped": "--offline"}
    else:
        benchmarks["dns"] = _safe_benchmark("dns", benchmark_dns)
        benchmarks["http"] = _safe_benchmark("http", benchmark_http)
        benchmarks["tls"] = _safe_benchmark("tls", benchmark_tls)
        benchmarks["ssl_detail"] = _safe_benchmark("ssl_detail", benchmark_ssl_detail)
    benchmarks["crypto"] = _safe_benchmark("crypto", benchmark_crypto)
    benchmarks["pipeline"] = _safe_benchmark("pipeline", benchmark_pipeline)
    benchmarks["web_api"] = _safe_benchmark("web_api", benchmark_web_api)
    benchmarks["optimization"] = _safe_benchmark("optimization", benchmark_optimization)
    benchmarks["export"] = _safe_benchmark("export", benchmark_export)
    return {
        "schema_version": 1,
        "environment": _environment(),
        "benchmarks": benchmarks,
    }


def main() -> int:
    """Parse arguments, run benchmarks and write JSON and Markdown reports."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "benchmarks" / "latest.json",
        help="Path for the JSON result document.",
    )
    parser.add_argument(
        "--markdown",
        type=Path,
        default=None,
        help="Path for the generated Markdown report (default: next to --output with .md suffix).",
    )
    parser.add_argument("--offline", action="store_true", help="Skip live network benchmarks.")
    args = parser.parse_args()

    result = collect_benchmarks(offline=args.offline)
    output: Path = args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    markdown_path = args.markdown or output.with_suffix(".md")
    markdown_path.write_text(_render_markdown(result), encoding="utf-8")
    print(f"Wrote {output} and {markdown_path}")
    print(_render_markdown(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
