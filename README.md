<a id="readme-top"></a>

<div align="center">
  <p align="center">
    <img src="https://raw.githubusercontent.com/alexeev-prog/nadzoring/refs/heads/main/docs/nadzoring-long-preview.png">
    <p>An open source tool and python library for detecting website blocks, downdetecting and network analysis</p>
    <a href="https://alexeev-prog.github.io/nadzoring/v1.1.0"><strong>Explore the docs »</strong></a>
  </p>
  <p align="center">
    <a href="#-getting-started">Getting Started</a>
    ·
    <a href="#-basic-usage">Basic Usage</a>
    ·
    <a href="https://www.pitchhut.com/project/nadzoring-tool">Pitchhut</a>
    ·
    <a href="https://context7.com/alexeev-prog/nadzoring">Context7</a>
    ·
    <a href="https://deepwiki.com/alexeev-prog/nadzoring">Deepwiki</a>
    ·
    <a href="https://alexeev-prog.github.io/nadzoring/main">Latest Documentation</a>
    ·
    <a href="https://github.com/alexeev-prog/nadzoring/blob/main/LICENSE">License</a>
  </p>
</div>
<hr>
<p align="center">
    <img src="https://img.shields.io/github/languages/top/alexeev-prog/nadzoring?style=for-the-badge">
    <img src="https://img.shields.io/github/languages/count/alexeev-prog/nadzoring?style=for-the-badge">
    <img src="https://img.shields.io/badge/Maintained-yes-green.svg?style=for-the-badge">
    <img alt="GitHub License" src="https://img.shields.io/github/license/alexeev-prog/nadzoring?style=for-the-badge&logo=gnu">
    <img alt="GitHub forks" src="https://img.shields.io/github/forks/alexeev-prog/nadzoring?style=for-the-badge&logo=github">
    <img src="https://img.shields.io/github/stars/alexeev-prog/nadzoring?style=for-the-badge">
    <img src="https://img.shields.io/github/issues/alexeev-prog/nadzoring?style=for-the-badge">
    <img src="https://img.shields.io/github/last-commit/alexeev-prog/nadzoring?style=for-the-badge">
    <img alt="GitHub commits since latest release" src="https://img.shields.io/github/commits-since/alexeev-prog/nadzoring/latest?style=for-the-badge">
    <img alt="GitHub Release Date" src="https://img.shields.io/github/release-date-pre/alexeev-prog/nadzoring?style=for-the-badge">
    <img alt="GitHub Actions Workflow Status" src="https://img.shields.io/github/actions/workflow/status/alexeev-prog/nadzoring/docs.yml?style=for-the-badge&logo=github&label=docs">
    <img alt="GitHub Actions Workflow Status" src="https://img.shields.io/github/actions/workflow/status/alexeev-prog/nadzoring/python-package.yml?style=for-the-badge&logo=python&label=python%20package%20lint">
    <img src="https://img.shields.io/pypi/wheel/nadzoring?style=for-the-badge">
    <img alt="PyPI - Downloads" src="https://img.shields.io/pypi/dm/nadzoring?style=for-the-badge">
    <img alt="PyPI - Version" src="https://img.shields.io/pypi/v/nadzoring?style=for-the-badge">
    <img alt="GitHub contributors" src="https://img.shields.io/github/contributors/alexeev-prog/nadzoring?style=for-the-badge">
</p>
<p align="center">
    <img src="https://raw.githubusercontent.com/alexeev-prog/nadzoring/refs/heads/main/docs/pallet-0.png">
</p>

Nadzoring (from Russian "надзор" — supervision/oversight + the English "-ing" suffix) is a free and open-source command-line tool and Python library designed for in-depth network diagnostics, service availability monitoring, and website block detection. It empowers you to investigate connectivity issues, analyze network configurations, and audit security postures through a comprehensive suite of tools. From DNS diagnostics (including reverse lookups, poisoning detection, and delegation tracing) to ARP spoofing monitoring, SSL/TLS certificate analysis, HTTP security header auditing, email security validation (SPF/DKIM/DMARC), and subdomain discovery — Nadzoring brings together a wide range of capabilities in a single, consistent interface.

Built from the ground up with AI-friendliness in mind, Nadzoring is fully type-annotated, enforces a strict zero-warnings linter policy, and is architected according to SOLID principles with a strong emphasis on modularity and the Single Responsibility Principle (SRP). This architectural clarity ensures that the codebase remains maintainable, testable, and easy to extend. The project's high-quality typing and well-structured domain logic make it equally suitable for use as a reliable Python library in your own applications, as well as a powerful standalone CLI tool.

## Star History

<a href="https://www.star-history.com/?repos=alexeev-prog%2Fnadzoring&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=alexeev-prog/nadzoring&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=alexeev-prog/nadzoring&type=date&legend=top-left" />
   <img alt="Star History Chart" src="https://api.star-history.com/chart?repos=alexeev-prog/nadzoring&type=date&legend=top-left" />
 </picture>
</a>

<p align="center">
    <a href='https://coveralls.io/github/alexeev-prog/nadzoring?branch=main'><img src='https://coveralls.io/repos/github/alexeev-prog/nadzoring/badge.svg?branch=main' alt='Coverage' /></a>
    <img src="https://sloc.xyz/github/mutating/suby/?category=code" alt="Code lines">
    <img src="http://www.mypy-lang.org/static/mypy_badge.svg" alt="MyPy Badge">
    <img src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json" alt="ruff badge">
</p>

## Table of Contents

- [Getting Started](#getting-started)
    - [Prerequisites](#prerequisites)
    - [Installation](#installation)
    - [Running with Docker](#running-with-docker)
  - [Basic Usage](#basic-usage)
    - [Global Options](#global-options)
    - [Installation Diagnostics and Updates](#installation-diagnostics-and-updates)
    - [RKN Blocking Diagnostics](#rkn-blocking-diagnostics)
    - [Web Dashboard](#web-dashboard)
    - [MCP Server](#mcp-server)
    - [Rust Acceleration](#rust-acceleration)
    - [Guides: Usage, Pipelines, Cryptography and Security](#guides)
    - [Benchmarks](#benchmarks)
    - [Interactive Shell](#interactive-shell)
    - [Shell Completions](#shell-completions)
      - [Bash](#bash)
      - [Zsh](#zsh)
      - [Fish](#fish)
      - [PowerShell](#powershell)
      - [Testing Completions](#testing-completions)
      - [Manual Activation (without saving to profile)](#manual-activation-without-saving-to-profile)
      - [Troubleshooting Completions](#troubleshooting-completions)
      - [Completions Commands Reference](#completions-commands-reference)
  - [Documentation](#documentation)
    - [LLM-friendly documentation](#llm-friendly-documentation)
  - [Contributing](#contributing)
  - [License \& Support](#license--support)

---

# Getting Started

### Prerequisites

- Python 3.12+
- pip

Optional system utilities:

| Utility | Required by |
|---------|-------------|
| `traceroute` / `tracepath` | `network-base traceroute` (Linux) |
| `whois` | `network-base whois` |
| `ip` / `route` | `network-base params`, `network-base route` |
| `net-tools` | `network-base params` on some Linux distros (`sudo apt install net-tools`) |
| `ss` | `network-base connections` (Linux) |
| `dig` / `nslookup` | `security check-email` (DNS TXT lookups; `dnspython` used when available) |

> **Note:** The Python package `netifaces` (used by `network-base params`) is distributed as source code and requires compilation on Linux. If you encounter errors during installation (e.g., `gcc: command not found`), install the required build tools first:
> `sudo apt update && sudo apt install build-essential python3-dev` (Debian/Ubuntu)
> or the equivalent for your distribution. On other platforms (Windows, macOS) pre‑compiled wheels are usually available.

### Installation

```bash
pip install nadzoring
```

For the enhanced interactive prompt, install the optional extra:

```bash
pip install 'nadzoring[interactive]'
```

Verify:

```bash
nadzoring --help
```

**Development version:**

```bash
pip install git+https://github.com/alexeev-prog/nadzoring.git
```

### Running with Docker

For Linux users, Docker provides the easiest and most stable way to run Nadzoring without system dependency issues. The container comes with all necessary network capabilities pre-configured.

> **📘 Detailed Docker Guide:** See [Docker.md](Docker.md) for complete Docker setup instructions, including native Windows alternatives, development tips, and troubleshooting.

**Quick start with Docker:**

```bash
# Clone the repository
git clone https://github.com/alexeev-prog/nadzoring.git
cd nadzoring

# Build the Docker image
docker build -t nadzoring:latest .

# Create a convenient alias (add to ~/.bashrc or ~/.zshrc)
alias nadzoring='docker run --rm -it \
  --network host \
  --cap-add=NET_ADMIN \
  --cap-add=NET_RAW \
  nadzoring:latest'

# Now use Nadzoring normally
nadzoring --help
nadzoring dns resolve google.com
nadzoring network-base port-scan 192.168.1.0/24
nadzoring arp detect-spoofing
```

**Benefits of using Docker:**
- [x] **Isolated environment** — No Python version conflicts or dependency issues
- [x] **Easy updates** — Just rebuild the image with `git pull && docker build`
- [x] **No system modifications** — Leaves your host system untouched
- [x] **Consistent behavior** — Works the same across different Linux distributions
- [x] **Network capabilities** — Pre-configured with NET_ADMIN and NET_RAW for full functionality

**Platform recommendation:**

| Platform | Recommended Method | Best For |
|----------|-------------------|----------|
| **Linux** | Docker (with alias) | Servers, CI/CD |
| **Linux** | Native (pipx) | Most users, development |
| **Windows** | Native (pipx) | Windows-users |

> **Note for Windows users:** Docker on Windows has limitations with raw sockets and local network access. Native installation via pipx is strongly recommended for Windows. See [Docker.md](Docker.md) for Windows-specific guidance.

---

## Basic Usage

Nadzoring uses a hierarchical command structure: `nadzoring <group> <command> [OPTIONS]`.
Additional groups: `crypto` (symmetric/asymmetric encryption, keys,
certificates, signatures, SSH, TLS and HTTPS checks), `infosec` (crypto
policy, TLS/cert audit, hashing), `pentest` (authorized TLS/header/recon/
exposure checks) and `networking` (subnet, MAC, resolve, service utilities).
The `security`, `network-base` and `http` groups are also expanded with
`security hash`, `network-base subnet/mac` and `http tls`.

The main groups are `dns`, `network-base`, `security`, `arp`, `block`
(also available as `rkn`), `monitor`, `history`, `http`, `trace`, `asn`,
`isitup`, `config`, `web`, and `completion`.

### Global Options

These options work with every command:

| Option | Short | Description | Default |
|--------|-------|-------------|---------|
| `--verbose` | | Enable debug output with execution timing | `False` |
| `--quiet` | | Suppress non-error output | `False` |
| `--no-color` | | Disable colored output | `False` |
| `--output` | `-o` | Output format: `table`, `json`, `csv`, `html`, `html_table`, `yaml`, `markdown` | `table` |
| `--save` | | Save results to file | None |
| `--timeout` | | Lifetime timeout for the entire operation (seconds) | `30.0` |
| `--connect-timeout` | | Connection timeout (seconds). Falls back to `--timeout` | `5.0` |
| `--read-timeout` | | Read timeout (seconds). Falls back to `--timeout` | `10.0` |
| `--proxy` | | Proxy URL (e.g., `socks5://127.0.0.1:1080`). Also accepted on the root command and in `nadzoring.toml`. | None |

**Timeout resolution order:**
1. Explicit `--connect-timeout` / `--read-timeout`
2. Generic `--timeout` (applies to both phases when phase-specific not set)
3. Module-level defaults (shown above)

### Configuration File and Proxy

Defaults can be stored in an optional `nadzoring.toml`:

```bash
nadzoring config init            # write a commented template
nadzoring config path            # show the resolved path
nadzoring --config ./nadzoring.toml config show -o json
```

The path resolves from `--config`, then `NADZORING_CONFIG`, then
`$XDG_CONFIG_HOME/nadzoring/nadzoring.toml` (or
`~/.config/nadzoring/nadzoring.toml`). The file supports `[cli]`
(`output`, `no_color`, `proxy`), `[timeouts]` (`timeout`, `connect`, `read`),
`[dns]` (`nameservers`), `[monitor]` (`interval`, `webhook_url`,
`history_file`) and `[web]` (`host`, `port`, `auth_file`, `reports_dir`,
`log_file`, `session_hours`, `cookie_secure`). Missing or malformed files fall
back to built-in defaults.

`--proxy` works on every command and can also come from `NADZORING_PROXY` or
`[cli].proxy`; explicit flags override the file. HTTP/HTTPS proxies are wired
through environment variables and `urllib`, SOCKS proxies through `PySocks`
for sockets and `requests`.

### Observation History, Trends and Watch Mode

Monitoring, latency sampling and availability checks append JSON Lines records
to `$XDG_STATE_HOME/nadzoring/history.jsonl`. Inspect them with:

```bash
nadzoring history path
nadzoring history show --hours 24 --kind http
nadzoring history summary --hours 24
nadzoring history trend --metric latency
```

Commands that support `--watch` (`dns resolve`, `network-base ping`,
`network-base http-ping`, `http status`, `isitup is-down`) repeat the check and
annotate every row with `cycle` and `change` (`new`, `same`, `changed`):

```bash
nadzoring network-base ping example.com --watch --interval 10 --cycles 5
```

### Unified Monitoring

```bash
nadzoring monitor http https://example.com --interval 30 --cycles 10 \
    --max-latency 500 --log-file monitor.jsonl --webhook https://hooks.example/alert
nadzoring monitor tcp example.com:443 --log-file monitor.jsonl
nadzoring monitor cert example.com --days-before 14
nadzoring monitor run monitor.yaml --cycles 3
nadzoring monitor report monitor.jsonl --hours 24
nadzoring monitor alert-webhook https://hooks.example/alert --message test
```

A suite file is YAML or TOML:

```yaml
interval: 60
cycles: 0
log_file: monitor.jsonl
targets:
  - kind: http
    target: https://example.com
    expected_status: 200
  - kind: tcp
    target: example.com:443
  - kind: cert
    target: example.com
    days_before: 14
```

### Extended DNS, Security, Network and HTTP Tools

```bash
# DNS
nadzoring dns zone example.com
nadzoring dns dnssec example.com
nadzoring dns doh example.com --server https://cloudflare-dns.com/dns-query
nadzoring dns validate-email-format user@example.com
nadzoring dns idn пример.рф

# Security
nadzoring security check-caa example.com
nadzoring security check-hsts https://example.com
nadzoring security ct-log example.com --limit 20
nadzoring security check-open-ports example.com --ports 22,80,443
nadzoring security check-dane example.com
nadzoring security password-strength --stdin
nadzoring security hash --algorithm sha256 "important value"

# Cryptographic policy, TLS posture and offline network tools
nadzoring infosec policy
nadzoring infosec crypto-audit example.com --port 443
nadzoring infosec hash --file artifact.bin
nadzoring crypto encrypt --text "secret" --passphrase "pass"
nadzoring crypto keygen --algorithm ed25519 --private-key-out key.pem --public-key-out pub.pem
nadzoring crypto cert-create example.com --san www.example.com --cert-out cert.pem --key-out key.pem
nadzoring crypto cert-inspect --file cert.pem --hostname example.com
nadzoring crypto tls-audit example.com --port 443
nadzoring crypto https-audit https://example.com
nadzoring crypto ssh-banner example.com --port 22
nadzoring pentest tls example.com
nadzoring pentest headers https://example.com
nadzoring pentest recon example.com
nadzoring networking subnet 192.168.1.0/24
nadzoring networking mac aa:bb:cc:dd:ee:ff

# Configure strict cryptographic mode in nadzoring.toml
# [security]
# crypto_mode = true
# min_tls_version = "1.3"
# require_forward_secrecy = true
# min_key_bits = 3072
# allowed_hashes = ["sha256", "sha384", "sha512"]

# Network and ARP
nadzoring network-base bandwidth-test https://example.com
nadzoring network-base latency-trend example.com --cycles 5
nadzoring network-base interface
nadzoring network-base dns-leak-test
nadzoring network-base traceroute example.com --continuous --cycles 5
nadzoring arp scan 192.168.1.0/24 --include-cache

# HTTP, trace, ASN and availability
nadzoring http status example.com
nadzoring http headers example.com --security
nadzoring http methods example.com
nadzoring http sitemap example.com --max-urls 50
nadzoring trace site example.com
nadzoring asn ip 8.8.8.8
nadzoring asn route-announce 8.8.8.0/24
nadzoring isitup is-down example.com
```

`block status` returns one verdict row and a script-friendly exit code
(0 not blocked, 1 suspicious/listed, 2 blocked, 3 inconclusive, 4 error).
`block report` emits the full layer report and can be saved as Markdown or
HTML (`-o markdown --save report.md`).

### Installation Diagnostics and Updates

The `core` group provides package-level diagnostics and self-management:

```bash
nadzoring core doctor --format json
nadzoring core check-deps --strict
nadzoring core check-permissions --verbose
nadzoring core check-network --target pypi.org --timeout 15
nadzoring core version --check
nadzoring core changelog --version 0.2.2
nadzoring core update --dry-run
nadzoring core update --yes --installer pip
```

All commands support table, JSON and YAML output, `--quiet`, and `--no-color`.
Exit codes are **0** (OK), **1** (warning), **2** (error), and **3** (update
available). Release API responses are cached for one hour. Updates target the
running interpreter and require explicit `--yes`; dry runs never execute an
installer. See the [core command reference](docs/cli/core.rst) for the output
schema, timeout behavior, permission checks, and installation-manager caveats.

### RKN Blocking Diagnostics

The `block` group (alias `rkn`) answers a practical question: **which layer of
the path failed — DNS, TCP, TLS/SNI, HTTP, QUIC, or registry listing?**  The
commands are read-only and do not change resolver, routing or TLS settings,
and they do not provide circumvention instructions.

```bash
# Full layered diagnosis
nadzoring block check example.com

# One layer at a time
nadzoring block dns example.com
nadzoring block tcp example.com --port 443
nadzoring block tls example.com --sni-control control.example
nadzoring block http https://example.com/
nadzoring block quic example.com
nadzoring block protocols example.com

# ISP/ASN context and the community registry mirror
nadzoring block provider
nadzoring block registry example.com

# Catalogue of current blocking methods and detection signatures
nadzoring block methods --layer tls

# The same group under the short alias
nadzoring rkn check example.com --summary-only
```

`block check` returns one summary row per target plus one row per layer, with
`status`, `reason`, `confidence` and `detail`.  A timeout is reported as
suspicious rather than proof, and a registry hit is marked as non-official:
the mirror is community-maintained, and a listing does not prove that the
current ISP enforces it.  See the [block command reference](docs/source/commands/block.rst)
for the full detection model, reason tokens and limitations.

### Web Dashboard

Run every CLI command from a local, optionally password-protected browser UI:

```bash
# Optional: create a dashboard user (password + TOTP credential store)
nadzoring web auth setup --username admin
nadzoring web auth status

# Start locally (neutral dark theme by default; light theme available)
nadzoring web serve                          # http://127.0.0.1:8765
nadzoring web serve --port 9000 --open
nadzoring web serve --cookie-secure          # behind an HTTPS reverse proxy
nadzoring web serve --debug                  # local development without login
```

The dashboard builds typed forms from the CLI catalog, so every command and
option is available without hard-coded frontend forms. Arguments are rendered
as switches, selects/checkbox pills, bounded number inputs with sliders,
monospace path inputs, revealable secrets and repeatable rows; values are
validated client-side and again on the server. Variadic arguments accept one
value per line or whitespace-separated values (both client and server split
them into tokens), and all dashboard dropdowns use site-styled, keyboard-
accessible custom menus instead of native browser selects. The console header
includes an **Encrypt result** switch (off by default) that toggles
AES-256-GCM storage of new results and sends a per-request ``encrypt`` override
to ``/api/run``. Console has favorites and recent command history, forms have
**Copy CLI**, results include text and per-column filters, draggable/resizable
table columns, JSON view, raw stdout/stderr, copy/download and one-click
report generation. Pipeline steps have visual matrix and condition builders;
dialogs trap focus and Alt+1…9/0 switch views.

Every console form and pipeline step also has a **Runtime** selector:
**Auto** (Rust when the optional `nadzoring-native` extension is installed,
otherwise Python), **Rust native** (require the Rust backend) or **Python**
(force the pure-Python implementation). The choice is sent to `POST /api/run`
and stored per pipeline step (`runtime: auto|native|python`), with an optional
run-wide override in the pipeline runner. The Rust acceleration panel reports
whether native helpers are available.

Authentication is **not required** on first run. The login screen appears only
when a valid credential store already exists (`nadzoring web auth status`
shows its path and state, usually `~/.config/nadzoring/web_auth.json`). If you
want a protected dashboard, create the user first with
`nadzoring web auth setup --username admin`; if the login screen appears
without you creating a user, remove the stale credential file shown by
`web auth status` (or start with `--debug` for local development) and restart
`web serve`. A corrupt store fails closed with an initialization error rather
than showing a login form.

- **Network monitoring tab** — quick action chips, grouped menu for continuous
  probes (`monitor http/tcp/cert/run/report`, `monitor alert-webhook`,
  `dns monitor`, `security watch-ssl`, `arp monitor-spoofing`, latency/leak/
  availability), network diagnostics (`network-base ping`, `http-ping`,
  `traceroute`, `route`, `connections`, `interface`, `port-scan`,
  `bandwidth-test`, `domain-info`, etc.) and DNS/HTTP/TLS checks.
  `network-base http-ping` accepts space- or line-separated URLs, returns
  malformed URLs as error rows instead of crashing, and command failures trim
  progress-bar/ANSI noise from their summaries. Monitorable
  probes can be added to **scheduled monitoring charts** (for example loop
  `network-base http-ping`): the server runs them on an interval and records
  latency observations for live SVG charts. Charts can be dragged or moved,
  edited, run immediately, grouped, saved as a layout and reset; live refresh
  is configurable in Settings. The **OWASP Top 10** view shows the live
  OWASP 2026 self-audit report (Web 2025 + GenAI LLM 2026 + Agentic 2026;
  score, framework sections, category cards with severity/risk classification,
  control evidence, a deep analysis panel with risk level, scope and risk
  breakdown, prioritized top findings and deduplicated recommendations,
  framework filters, **Download JSON** / **Download Markdown** export buttons
  and re-run button) and links from Settings/Help. Web runs force JSON output,
  clamp loops to one cycle and bound timeouts. `nadzoring monitor` without a
  subcommand prints the CLI menu.
- **Cryptography** — a dedicated tabbed view with a visual Alice → Bob
  workflow (randomly generated participant names such as Alice, Bob, Carol,
  Dave, Eve; editable message and OAEP hash), **saved scenario CRUD**
  (create/load/edit/delete reusable scenarios persisted in UI state), an
  SVG graph with sender/recipient lanes and localized labels, a localized
  step timing chart and resizable secret-free data preview (ciphertext,
  decrypted text, signatures, verification badge, fingerprints). Graph, chart
  and preview labels follow the dashboard language (English/Russian) instead
  of hard-coded strings. Additional tabs cover symmetric encryption,
  asymmetric RSA-OAEP+AES-GCM encrypt/decrypt, key pair/certificate generation
  and inspection, sign & verify, SSH keys/fingerprints, secure random bytes
  and cryptographic pipeline templates (`crypto-handshake`, `crypto-audit`)
  plus one-click **Create pipeline from workflow**. Private keys and
  passphrases are never logged or returned.
- **Pipelines** — CI/CD-style stage-aware pipelines with status icons,
  conditions, inputs/variables, data passing (`{{steps.<id>.data}}` /
  `{{steps.0.stdout}}`), matrix variants (`{{matrix.<axis>}}`, up to 8 axes /
  100 combinations), artifact preview/download, run logs, history, YAML/JSON
  import/export, built-in templates (including crypto templates), version
  snapshots with diff/restore and streaming SSE runs with cancellation.
  A dedicated **Convert CI/CD** button opens a modal to choose **GitHub
  Actions** or **GitLab CI/CD** and immediately preview/copy/download the
  generated YAML (also in the CI/CD conversion tab and via
  `nadzoring pipeline convert TARGET --target github|gitlab`). Every pipeline
  is a portable config file that can be imported into the dashboard.
- **Third-party tools** — the `thirdparty` group manages `nmap`, `ssh`,
  `curl`, `wget`, `ping`, `ifconfig`, `ip`, `dig`, `traceroute` and custom
  programs from `nadzoring.toml` with argument allow/block policies, presets
  and timeouts, executed directly without a shell. The External tools view
  has Tool cards / Raw JSON tabs, filtering, availability checks, unified
  form-control styling and safe atomic saves.
- **Automation** — a tabbed view (Alerts, Notifications, API tokens, Alert
  history, Backup) with alert rules (pipeline/monitoring failures and latency
  thresholds with severity, comparison operator, cooldown, description,
  enable/disable toggle and one-click **Test**), persisted alert history,
  Telegram notifications with event subscriptions and test delivery, scoped
  API tokens (`admin`/`operator`/`viewer`, expiry/disable/revoke, shown once),
  complete JSON backup export/import with full validation, and on-demand
  retention pruning.
- **Results export & integrations** — convert any command/pipeline result to
  **Prometheus** exposition metrics, a **Grafana** dashboard JSON, JSON, CSV,
  Markdown or YAML directly from the result toolbar (and in bulk via
  `/api/export`). Saved encrypted command results can be filtered by command
  (`/api/results?command=...`); runs with encryption enabled show an
  ``encrypted_result_id`` badge and toast in the console.
- **Reports** — generate `html`, `html_table`, `json`, `csv` or `markdown`
  reports from every command supporting formatted output/`--save`; preview,
  download and delete them from the Reports view.
- **History, logs and charts** — observation history with filters, summary,
  trend and SVG charts; monitoring widgets render **line**, **area** or **bar**
  charts; persistent activity/audit log (runs, pipelines, reports,
  logins/logouts, errors) with redacted secrets, level/event filters and
  size-based rotation.
- **Dashboard settings** — a tabbed Settings view (Appearance, Behavior &
  monitoring, Cryptography, Security & storage, Integrations) persisted to
  `$XDG_STATE_HOME/nadzoring/preferences.json`: theme, accent preset (graphite,
  blue, teal, violet, amber, rose, emerald, indigo) or custom `#RRGGBB`,
  interface scale (90–120%), corner style (sharp/default/round), collapsed
  sidebar, interface animations toggle, header tab bar toggle, interface
  language (English/Russian), compact density, charts visibility, default
  start view (including Cryptography), dashboard auto-refresh (5–300 s),
  result table rows, default command timeout, default export format,
  monitoring chart history window and live chart refresh interval, retention
  policy (days, max runs, max artifact MiB), cryptographic dashboard mode
  (COEP and strict no-store headers), symmetric cipher, asymmetric key
  algorithm/RSA size/EC curve, hash and SSH key algorithms, certificate
  validity, TLS minimum version, minimum key bits, forward-secrecy
  requirement and allowed certificate hashes, **encrypt pipelines** and
  **encrypt command results** at rest (AES-256-GCM, key in ``storage.key``
  with ``0600`` permissions), plus server-side UI state
  (favorites, console history, open header tabs, saved crypto scenarios, tab
  selections, resizable console / pipelines / monitoring / sidebar /
  crypto-preview pane widths, table widths), with live preview,
  unsaved-change indicator, inline validation and reset to defaults. The
  Settings page includes an offline crypto workbench backed by
  `/api/crypto/*`. Chart widgets/layout are stored in `monitoring_widgets.json`.
- **Search and help** — command picker/group filtering, result/history filters,
  searchable command reference and a global palette (`Ctrl/⌘ + K`); interactive
  help panel and parameter tables; `?` opens help and `Ctrl/⌘ + Enter` runs the
  active form.
- **Header workspace tabs & motion** — open views are kept as tabs directly in
  the header bar (up to 8 pinned tabs) with a **+** tab picker, per-tab close
  buttons and a tab manager for closing selected tabs, others or all tabs. A
  new view can open as a preview tab that replaces an untouched tab instead of
  piling up tabs; interacting with the view promotes it, and tabs are persisted
  in UI state. One sidebar toggle in the header
  expands/collapses the sidebar (or opens the mobile drawer) with animated
  width/icon transitions, cascading view and navigation animations, animated
  workflow edges and modal/toast motion; animations can be disabled in
  Settings or with reduced-motion preferences.
- **Responsive UI** — off-canvas navigation below 1024 px with close button,
  backdrop/Escape/body-scroll handling, bottom-sheet dialogs and
  single-column forms on phones, neutral dark theme by default plus light
  theme.

Installation settings can be placed in `[web]` of `nadzoring.toml` (`host`,
`port`, `auth_file`, `reports_dir`, `log_file`, `session_hours`,
`cookie_secure`) and overridden by `web serve` flags. External programs are
configured under `[thirdparty]` / `[thirdparty.tools.<name>]`. State files use
XDG directories (`pipelines.json`, `pipeline-versions.json`,
`pipeline-runs.json`, `pipeline-artifacts/`, `monitoring_widgets.json`,
`preferences.json`, `alerts.json`, `notifications.json`, `api_tokens.json`,
`reports/`, `web-events.jsonl`, `history.jsonl`, `web_auth.json`).

### MCP Server

Nadzoring ships an optional MCP (Model Context Protocol) server for Claude
Desktop, Cursor, OpenCode and other MCP clients. Install the extra first:

```bash
pip install "nadzoring[mcp]"
# or
uv add "nadzoring[mcp]"
```

The core package stays free of the SDK; every non-MCP command imports without
the extra, and `nadzoring mcp *` prints an actionable install hint if it is
missing.

```bash
nadzoring mcp serve                 # stdio transport (default)
nadzoring mcp serve --transport http --host 127.0.0.1 --port 8766
nadzoring mcp serve --allow-write   # opt in to gated mutating tools
nadzoring mcp tools                 # list exposed tools/prompts/resources
nadzoring mcp tools -o json         # structured catalogue
nadzoring mcp config                # Claude Desktop/Cursor/OpenCode JSON snippets
nadzoring mcp config --token "$NADZORING_MCP_TOKEN"  # embed a real MCP token
nadzoring mcp inspector             # launch official MCP Inspector (Node.js/npx)
nadzoring mcp inspector --mode cli -- --method tools/list
nadzoring mcp inspector --transport http --token "$NADZORING_MCP_TOKEN"
```

Local stdio snippets contain the resolved absolute path to `nadzoring`, so GUI
clients that do not inherit the virtualenv `PATH` can still start the server.
For OpenCode (config V2), `nadzoring mcp config` emits the `mcp.servers` layout:
local stdio uses `type: "local"` with an absolute executable path; remote HTTP
uses `type: "remote"`, sets `oauth: false` and always includes the
`Authorization: Bearer <MCP_TOKEN>` header:

```json
{
  "mcp": {
    "servers": {
      "nadzoring": {
        "type": "remote",
        "url": "http://127.0.0.1:8766/mcp",
        "oauth": false,
        "headers": {"Authorization": "Bearer <MCP_TOKEN>"}
      }
    }
  }
}
```

Replace `<MCP_TOKEN>` with a real MCP-purpose token, or pass `--token` (or set
`NADZORING_MCP_TOKEN`) when running `nadzoring mcp config`. Tool results include
the serialized JSON envelope in the MCP `TextContent` block as well as in
`structuredContent`, so agents receive the actual data even without structured
content support.

- **26 read-only tools:** `dns_resolve`, `dns_reverse`, `dns_check`,
  `dns_trace`, `network_base_ping`, `network_base_http_ping`,
  `network_base_port_scan`, `network_base_tcp_ping`,
  `network_base_traceroute`, `network_base_connections`,
  `network_base_interface`, `network_base_domain_info`, `http_status`,
  `http_headers`, `http_methods`, `http_tls`, `security_check_ssl`,
  `security_check_headers`, `security_check_email`,
  `security_subdomains`, `block_check`, `block_status`, `history_show`,
  `history_summary`, `history_trend` and `isitup_is_down`.
- **`run_command` escape hatch:** fail-closed allowlist of read-only CLI
  commands (`dns whois`, `dns zone`, `asn ip`, `trace site`,
  `networking ip-info`, `arp scan`, `pentest headers`, ...). Hidden/formatting
  flags and mutating/long-running/monitoring-loop commands are rejected before
  execution; `network-base latency-trend` is intentionally excluded because it
  sleeps and writes history by default.
- **Gated mutating tools:** crypto operations (`crypto_encrypt`,
  `crypto_decrypt`, `crypto_asym_encrypt`, `crypto_asym_decrypt`,
  `crypto_sign`, `crypto_verify`, `crypto_keygen`, `crypto_cert_create`,
  `crypto_ssh_keygen`, `crypto_random`), `config_init` and pipeline tools
  (`pipeline_init`, `pipeline_validate`, `pipeline_import`, `pipeline_run`,
  `pipeline_export`, `pipeline_convert`) appear only with `--allow-write` or
  `[mcp].allow_mutating = true`.
- **Prompts & resources:** workflow prompts (`diagnose-blocking`,
  `audit-domain`, `tls-audit`, `review-monitoring`, `plan-next-checks`) and
  resources (`nadzoring://catalog/tools`, `nadzoring://docs/llms.txt`,
  `nadzoring://schema/result`).
- **Parallel network checks:** multi-target MCP tools and selected CLI commands
  run independent lookups concurrently (up to four workers) under one shared
  lifetime budget; results keep input order and multi-target calls stay inside
  client timeouts. `block_check` and `block_status` also probe resolved
  addresses concurrently inside TCP, TLS and QUIC layers.
- **Typed, bounded results:** strict Pydantic input schemas reject invalid,
  extra or non-finite arguments; schema validation failures are returned as an
  `invalid_arguments` envelope with `isError`, and every result uses
  `{ok, data, error, meta}` with stable error codes, 2 MB truncation flag and
  ANSI-free summaries. Nested DNS resolve/check errors become `not_found`/
  `timeout`/`domain_error` envelopes when all queries fail. Secrets are never
  logged or echoed.
- **Transport security:** stdio keeps stdout protocol-only with logs on stderr.
  Streamable HTTP binds loopback only, validates `Host`/`Origin`, and requires a
  bearer token with purpose `mcp` or `both`. Viewer tokens are read-only;
  operator/admin tokens may use mutating tools only when write mode is enabled.
  All `tools/call` entries in JSON-RPC batches are checked before forwarding.
- **Dashboard MCP tab:** connection status, Claude Desktop/Cursor/OpenCode
  snippets with absolute local executable paths, copyable MCP Inspector commands,
  MCP-purpose token management and a searchable tool catalogue with
  schemas and annotations. It also manages the loopback HTTP server: preflight
  check, start/stop controls, server state/uptime/last error and bounded
  captured logs (`GET /api/mcp/status`, `GET /api/mcp/catalog`,
  `POST /api/mcp/preflight`, `POST /api/mcp/server/start`,
  `POST /api/mcp/server/stop`, `GET /api/mcp/logs`). Preflight, start and stop
  require an admin API token; a stop timeout returns HTTP 500 with the server
  state preserved for retry. Token records include `purpose`
  (`web|mcp|both`, default `web`).

Configure defaults in `nadzoring.toml`:

```toml
[mcp]
allow_mutating = false
host = "127.0.0.1"
port = 8766
```

See the [MCP guide](docs/source/mcp.rst) and
[MCP command reference](docs/source/commands/mcp.rst).

### Third-Party Tools and Portable Pipelines

```bash
# Inspect and run configured external programs (no shell, bounded timeouts)
nadzoring thirdparty list
nadzoring thirdparty show nmap
nadzoring thirdparty run ip --preset addr
nadzoring thirdparty run curl -sS -I https://example.com

# Create, validate, run and exchange portable pipelines
nadzoring pipeline init scan.yaml --name scan
nadzoring pipeline validate scan.yaml
nadzoring pipeline run scan.yaml --input domain=example.com
nadzoring pipeline import scan.yaml        # add to the dashboard store
nadzoring pipeline export scan --file scan-export.yaml
```

Additional networking commands: `networking ip-info` (IPv4/IPv6
classification and derived forms), `networking subnet-split` (split CIDR into
smaller subnets with `--prefix`/`--limit`), `networking cidr-contains`
(with optional `--within` exit code), `networking mac-format`
(colon/hyphen/plain/Cisco), `network-base tcp-ping` (TCP connect latency/loss
with `--port`/`--samples`) and `network-base mtr` (repeated traceroute with
`--cycles`/`--max-hops`/`--per-hop-timeout`/`--sudo`).

Pipeline YAML/JSON files describe staged steps with ids, inputs, variables,
conditions, retries, timeouts, `continue_on_error` and artifacts. Convert
stored or file pipelines to CI YAML with:

```bash
nadzoring pipeline convert scan.yaml --target github
nadzoring pipeline convert scan.yaml --target gitlab --file .gitlab-ci.yml
```

See the [thirdparty guide](docs/source/commands/thirdparty.rst),
[pipeline guide](docs/source/commands/pipeline.rst) and
[Python API examples](docs/source/api_examples.rst).

### Rust Acceleration

Nadzoring optionally ships a Rust/PyO3 acceleration package
(`nadzoring-native`, built with maturin and `abi3-py312`). The core remains a
pure-Python `hatchling` wheel; when the extension is unavailable, every call
transparently falls back to the Python implementation.

```bash
# Install the native package separately (same version as nadzoring;
# it is published as its own wheel alongside the core package)
pip install nadzoring-native==1.1.0

# Or build the local crate with maturin
pip install maturin
maturin develop --release --manifest-path native/Cargo.toml

# Force pure-Python fallback for comparisons/troubleshooting
NADZORING_DISABLE_NATIVE=1 pytest tests/ -q
```

The native wheel is intentionally **not** declared as an extra on the core
package: keeping it a separate distribution lets `uv sync`, `pip install
nadzoring` and pure-Python installs resolve before the native wheel is
published, while `nadzoring-native` keeps the same version as the core package
(checked by `tests/test_native_version_sync.py`).

The Rust backend accelerates password-strength scanning, pipeline template
lookup/rendering, validator batches, DNS record extraction, Prometheus
export sanitisation/escaping, CI slug/env-key generation and shell quoting,
ANSI stripping in command error summaries, and MAC address parsing and
classification. Public YAML keeps PyYAML semantics with a
`CSafeDumper`/`CSafeLoader` fast path; cryptographic primitives stay on
audited `cryptography`/OpenSSL and DNS stays on dnspython. Python hot paths
also gained cached CLI catalog/index/groups, cached `/api/commands` JSON,
cached condition tokenization, regex-based JSON extraction and reduced copies
in schema/export/certificate/DNS helpers.

**Which runtime does `uv run nadzoring <command>` use?** The CLI itself is
Python: it parses arguments, orchestrates commands and calls the audited
libraries. For each accelerated helper (validators, password metrics,
template rendering, DNS answer formatting, export sanitising, CI slug/shell
quoting, ANSI stripping, MAC parsing) the dispatcher calls the compiled Rust
function when `nadzoring-native` is importable and `NADZORING_DISABLE_NATIVE`
is not set; otherwise it runs the identical pure-Python implementation. The
same rule applies under `uv run nadzoring ...` — `uv` only selects the
environment, so Rust is used if the `nadzoring-native` package is installed there.

You can force the choice globally or per run:

```bash
# Global CLI option (before the subcommand)
nadzoring --runtime auto dns resolve example.com   # Rust if installed
nadzoring --runtime native dns resolve example.com # fail if Rust is missing
nadzoring --runtime python dns resolve example.com # force pure Python

# Environment equivalent (useful for scripts, CI and pipelines)
NADZORING_RUNTIME=python uv run nadzoring dns resolve example.com
NADZORING_DISABLE_NATIVE=1 uv run nadzoring dns resolve example.com
```

Pipelines support a pipeline-level `runtime` default, a per-step `runtime`
override and a run-wide override in the web dashboard (priority:
run override → step → pipeline → auto). CI/CD conversion emits
`env NADZORING_RUNTIME=<mode>` before converted commands when a non-auto
runtime is selected. `native` mode is strict: if the extension is missing or a
helper is unavailable, accelerated calls raise/step fail with a clear message
instead of silently falling back.

Latest measured comparison (Python fallback vs native/fast path, 2026-12-26 run,
10k-character password, 1000-domain batch, 100-row YAML):

| Workload | Python fallback | Native / fast | Speedup |
|---|---:|---:|---:|
| Password strength | 1.024 ms | 0.141 ms | **7.26x** |
| Template render (120 placeholders) | 0.084 ms | 0.047 ms | **1.79x** |
| Validator batch (1000 domains) | 0.5 ms | 0.102 ms | **4.9x** |
| Export sanitize (500 names) | 0.586 ms | 0.257 ms | **2.28x** |
| CI helpers (slug/env_key/quote) | 0.002 ms | 0.001 ms | **2.0x** |
| MAC parse/classify (100 addresses) | 0.184 ms | 0.095 ms | **1.94x** |
| ANSI strip (50 lines) | 0.03 ms | 0.028 ms | **1.07x** |
| YAML dump (100 rows) | 5.875 ms | 1.346 ms (`CSafeDumper`) | **4.36x** |
| Catalog build (148 commands) | 6.354 ms | 0.000375 ms (cached) | **~16944x** |
| Dashboard `/api/commands` | 3.98 ms (previous) | 0.729 ms (cached) | **~5.5x** |

See the [Rust acceleration guide](docs/source/rust_native.rst), the
[benchmarks page](docs/source/benchmarks.rst) and `benchmarks/latest.json` /
`benchmarks/latest.md` for methodology and raw data. Tests cover native and
fallback parity (`tests/test_native_acceleration.py`,
`tests/test_rust_runtime.py`), runtime selection, version lockstep
(`tests/test_native_version_sync.py`), Rust unit tests (`cargo test`) and
`cargo mutants` (`native/.cargo/mutants.toml`).

### Guides

The documentation includes dedicated handbooks for every major area:

| Guide | What it covers |
|-------|----------------|
| [User Guide](docs/source/user_guide.rst) | End-to-end workflows for DNS, network, security, blocking, monitoring, history, third-party tools, dashboard, scripting, configuration reference and troubleshooting. |
| [Pipelines Guide](docs/source/pipelines.rst) | Complete YAML/JSON schema, templates, inputs/variables, conditions, matrices, retries/timeouts, artifacts, run history, streaming API, versions/diff/restore, GitHub Actions/GitLab CI conversion and limits. |
| [Cryptography Guide](docs/source/cryptography.rst) | Symmetric (`nzsym:v1`) and hybrid (`nzasym:v1`) tokens, algorithms, key/certificate generation and inspection, signatures, SSH helpers, TLS/HTTPS/SSH audits, policy checks and the visual dashboard workflow. |
| [Security Guide](docs/source/security.rst) | Threat model, dashboard users/password+TOTP, sessions/CSRF, API token roles, encryption at rest, command execution boundaries, audit log redaction, OWASP 2026 self-audit, backup/recovery and hardening checklist. |
| [Deployment Guide](docs/source/deployment.rst) | Production topology, Docker/Compose, Nginx/Caddy TLS, systemd, Kubernetes, Prometheus/Grafana, metrics token, smoke checks, scaling, backup/restore/upgrade and troubleshooting. |
| [Benchmarks](docs/source/benchmarks.rst) | Methodology and recorded real-data measurements for CLI startup, DNS/HTTP/TLS, crypto, pipelines, dashboard API and export conversion. |

### Benchmarks

Real measurements can be reproduced with the bundled script:

```bash
python scripts/benchmarks.py --output benchmarks/latest.json
# optional: python scripts/benchmarks.py --offline
```

The latest run is stored in [`benchmarks/latest.json`](benchmarks/latest.json)
and [`benchmarks/latest.md`](benchmarks/latest.md). Environment:
Linux x86_64, 16 CPUs, Python 3.13.12, Nadzoring 1.0.0, public internet
(resolvers and HTTPS endpoints). Key results from 2026-12-23:

| Benchmark | Result |
|-----------|--------|
| `python -m nadzoring --help` startup | median **1701 ms**, p95 **1896 ms** (8 runs) |
| DNS `example.com` A, public resolvers | 9.9.9.9: **94.6 ms**, 1.1.1.1: **95.6 ms**, 8.8.8.8: **112.8 ms** avg (100% success, 20 queries each) |
| HTTP probe `https://example.com` | 200, TTFB **309.5 ms**, total **309.7 ms** (median 315.9 ms) |
| TLS audit `example.com` | TLS 1.3, `TLS_AES_256_GCM_SHA384`, median **236.5 ms** |
| SHA-256 / SHA-512, 1 MB | **1315.8 MB/s** / **943.4 MB/s** |
| AES-256-GCM / ChaCha20-Poly1305, 64 KiB | ~**28.7–29.0 ms** per encrypt/decrypt (scrypt KDF included) |
| scrypt password hash / verify | **28.6 ms** / **28.5 ms** |
| Ed25519 sign / verify | **0.061 ms** / **0.095 ms** |
| RSA-2048 / 3072 / 4096 keygen | **28.2 / 185.1 / 176.7 ms** (median) |
| Pipeline `crypto-handshake` (4 steps) | median **7108.5 ms**, p95 **7278.1 ms** |
| GitHub Actions / GitLab CI conversion | **1.38 ms** / **0.79 ms** |
| Dashboard API `/api/commands` | median **3.98 ms**, p95 **4.42 ms** (in-process) |
| Dashboard API `/api/health` | median **0.20 ms** |
| Export JSON / CSV / Markdown / YAML / Prometheus / Grafana | **0.009–0.270 ms**, artifact sizes 287–4638 bytes |

These are indicative results for that environment; re-run the script on your
host and network before capacity planning. See the
[benchmarks guide](docs/source/benchmarks.rst) for methodology, per-operation
tables and interpretation (crypto scrypt cost, subprocess startup in
pipelines, network latency vs in-process API latency).

### Python Library Usage

Nadzoring is importable as a typed library. The `pipeline`, `security` and
`web` subpackages expose high-level APIs:

```python
import asyncio

import nadzoring.pipeline as pipeline
import nadzoring.security as security
import nadzoring.web as web

# Crypto tools and visual workflow
token = security.symmetric_encrypt(b"secret", "passphrase")
assert security.symmetric_decrypt(token, "passphrase") == b"secret"
workflow = security.run_crypto_workflow(message="hello")  # random Alice/Bob names
assert workflow["preview"]["verified"] is True

# Templates, validation, execution and GitHub Actions / GitLab CI/CD export
entries = web.build_catalog()
index = web.catalog_index(entries)
document = pipeline.get_template("crypto-handshake", name="Crypto handshake")
normalized = pipeline.normalise_pipeline(document, index)
github = pipeline.convert_pipeline(normalized, "github", index=index)
result = asyncio.run(pipeline.execute_pipeline(normalized, entries=entries))

# Programmatic dashboard app
app = web.create_app(web.default_settings())
```

More examples are in the [Python API examples](docs/source/api_examples.rst).

**Security.** The server binds loopback by default. Remote binds require
`--allow-remote` and a configured authentication store; `--insecure-remote` is
an explicit unsafe override. Authentication uses scrypt password hashes plus
RFC 6238 TOTP, `HttpOnly`/`SameSite=Strict`/optional `Secure` session cookies,
per-IP login rate limiting, CSRF tokens for state-changing requests, strict JSON
content-type and same-origin Origin/Fetch Metadata checks, bounded query and
credential inputs, JSON body size/depth/node limits (1 MB / 32 levels / 50k
nodes, JSON 413/400 errors), fail-closed handling of corrupt/missing
credential files, and optional AES-256-GCM encryption at rest for pipelines,
versions, runs, artifacts and saved command results (purpose-bound AAD,
``0600`` storage key, transparent plaintext fallback for existing data). The
The OWASP 2026 self-audit (OWASP Top 10:2025 web edition, GenAI LLM Top 10
2026 and Agentic Applications 2026) is available via `nadzoring security owasp`
(`--framework all|web|genai|llm|agentic`, `-o json`, `--strict`) and
`GET /api/security/owasp?framework=...`; reports include severity/risk
classification, top findings, recommendations and downloadable JSON/Markdown
export via `GET /api/security/owasp/export?format=json|markdown&framework=...`.
Subprocess helpers such as router and Windows traceroute use shell-free argv
lists. Dashboard command groups expose
descriptions and icons in the overview and console picker.
Responses carry strict CSP (including `worker-src 'none'`, `manifest-src
'self'`, `media-src 'none'`), anti-framing, nosniff, CORP, robots and
referrer/permissions headers without leaking runtime versions; logout sends
`Clear-Site-Data: "cache", "cookies", "storage"` and JSON bodies reject
non-finite numbers (NaN/Infinity) in addition to size, depth and node limits;
state files are
written atomically (preferences, widgets, alerts, notifications, tokens,
pipeline versions and artifacts use owner-only `0600`); scoped bearer API tokens
store only SHA-256 hashes and enforce roles; scheduled
chart commands are restricted to monitorable network probes; commands run in
isolated subprocesses without a shell with typed validation, bounded output and
timeout process-group cleanup. Run the
dashboard as an unprivileged user and terminate TLS with Caddy/nginx in front of
loopback. Metrics are exposed on `/metrics` with optional bearer-token
protection (`NADZORING_METRICS_TOKEN` or `NADZORING_METRICS_TOKEN_FILE`). See
the [web dashboard guide](docs/source/web_dashboard.rst), the
[deployment guide](docs/source/deployment.rst) and the ready-to-use
[`deploy/`](deploy/) Docker, Compose, Nginx, Prometheus, Grafana, Kubernetes and
systemd manifests for the full feature, API and hardening documentation.

### Interactive Shell

Run multiple diagnostics without restarting the CLI:

```console
$ nadzoring --interactive
# Short form: nadzoring -i
nadzoring v0.3.0 | type 'help' for commands, 'exit' to quit
nadzoring> dns resolve example.com
nadzoring> set output json
nadzoring> dns reverse 8.8.8.8 --save "reverse lookup.json"
nadzoring> dns resolve example.org --output table
nadzoring> help dns resolve
nadzoring> exit
```

All existing command groups and command-level flags work unchanged. `set output`
sets a session-only default (`table`, `json`, `csv`, `html`, `html_table`, or `yaml`);
an explicit `--output` / `-o` overrides it for one command. Use `help [command ...]`
for Click help, `clear` to clear the screen, and `exit`, `quit`, or Ctrl-D to leave.
Ctrl-C cancels the current input or command without leaving the session.

The optional `interactive` extra provides a prompt_toolkit prompt with Tab completion
for commands, options, and choice values. Without it, the shell uses readline where
available, or bare `input()` without completion. History is shared across backends
and persisted in `~/.nadzoring_history`. It includes command arguments: avoid entering
secrets and delete the file to clear persisted history. History access failures warn
without stopping the shell. Shell quoting is supported; pipes, redirection, variable
expansion, and operating-system commands are not executed.

### Shell Completions

Nadzoring provides tab-completion support for **bash**, **zsh**, **fish**, and **PowerShell**. Enable it for your preferred shell using the commands below.

#### Bash

Add to `~/.bashrc` (or `~/.bash_profile` on macOS):

```bash
echo 'eval "$(nadzoring completion bash)"' >> ~/.bashrc
source ~/.bashrc
```

Alternative — save to a file and source it:

```bash
nadzoring completion bash > ~/.nadzoring-complete.bash
echo 'source ~/.nadzoring-complete.bash' >> ~/.bashrc
```

#### Zsh

Add to `~/.zshrc`:

```bash
echo 'eval "$(nadzoring completion zsh)"' >> ~/.zshrc
source ~/.zshrc
```

Or save to a file in your `fpath`:

```bash
nadzoring completion zsh > "${fpath[1]}/_nadzoring"
```

#### Fish

Save directly to Fish completions directory:

```bash
nadzoring completion fish > ~/.config/fish/completions/nadzoring.fish
```

Or source it temporarily:

```bash
nadzoring completion fish | source
```

#### PowerShell

Add to your PowerShell profile (`$PROFILE`):

```powershell
nadzoring completion powershell >> $PROFILE
```

To reload the profile immediately:

```powershell
. $PROFILE
```

Or use it in the current session only:

```powershell
nadzoring completion powershell | Invoke-Expression
```

#### Testing Completions

After installation, type `nadzoring ` followed by **TAB** to see available commands:

```bash
nadzoring [TAB]
# Should show: arp  asn  block  completion  config  core  dns  history  http
#              is-down  isitup  monitor  network-base  rkn  security  trace
```

Type a command followed by space and **TAB** to see options:

```bash
nadzoring dns [TAB]
# Should show: resolve  reverse  check  trace  compare  health  benchmark  poisoning  monitor
```

#### Manual Activation (without saving to profile)

If you don't want to modify your shell profile, you can activate completions manually:

```bash
# Bash / Zsh
source <(nadzoring completion bash)

# Fish
nadzoring completion fish | source

# PowerShell
nadzoring completion powershell | Invoke-Expression
```

#### Troubleshooting Completions

**Completions not working?** Check these common issues:

1. **Shell not reloaded** — restart your terminal or run `source ~/.bashrc` (bash) / `source ~/.zshrc` (zsh)
2. **Wrong shell** — ensure you're using the correct completion command for your shell
3. **PATH issue** — verify `nadzoring` is in your PATH: `which nadzoring`
4. **Completion not registered** — run the activation command directly to see if there are any errors

**Debugging bash completions:**

```bash
# Enable debug output
set -x
nadzoring [TAB]
set +x
```

**Check if completion is registered:**

```bash
# Bash
complete -p | grep nadzoring
# Should output: complete -o nosort -F _nadzoring_completion nadzoring

# Zsh
echo $fpath | grep nadzoring
```

**Show installation hints:**

```bash
nadzoring completion hints bash      # For bash
nadzoring completion hints zsh       # For zsh
nadzoring completion hints fish      # For fish
nadzoring completion hints powershell  # For PowerShell
```

#### Completions Commands Reference

| Command | Description |
|---------|-------------|
| `nadzoring completion bash` | Generate bash completion script |
| `nadzoring completion zsh` | Generate zsh completion script |
| `nadzoring completion fish` | Generate fish completion script |
| `nadzoring completion powershell` | Generate PowerShell completion script |
| `nadzoring completion hints <shell>` | Show detailed installation hints |

For complete command reference, Python API documentation, and advanced examples, see the **[full documentation](https://alexeev-prog.github.io/nadzoring/main)**.

---

## Documentation

| Version | Link | Status |
|---------|------|--------|
| **main** | [Latest (development)](https://alexeev-prog.github.io/nadzoring/main) | 🟡 Development |
| **v1.1.0** | [Release](https://alexeev-prog.github.io/nadzoring/v1.1.0) | 🟢 Stable |
| v1.0.0 | [Release](https://alexeev-prog.github.io/nadzoring/v1.0.0) | 🟢 Stable |
| v0.6.0 | [Legacy](https://alexeev-prog.github.io/nadzoring/v0.6.0) | ⚪ Legacy |
| v0.5.0 | [Legacy](https://alexeev-prog.github.io/nadzoring/v0.5.0) | ⚪ Legacy |
| v0.4.0 | [Legacy](https://alexeev-prog.github.io/nadzoring/v0.4.0) | ⚪ Legacy |
| v0.3.0 | [Legacy](https://alexeev-prog.github.io/nadzoring/v0.3.0) | ⚪ Legacy |
| v0.2.2 | [Legacy](https://alexeev-prog.github.io/nadzoring/v0.2.2) | ⚪ Legacy |
| v0.2.1 | [Legacy](https://alexeev-prog.github.io/nadzoring/v0.2.1) | ⚪ Legacy |
| v0.2.0 | [Legacy](https://alexeev-prog.github.io/nadzoring/v0.2.0) | ⚪ Legacy |
| v0.1.9 | [Legacy](https://alexeev-prog.github.io/nadzoring/v0.1.9) | ⚪ Legacy |
| v0.1.8 | [Legacy](https://alexeev-prog.github.io/nadzoring/v0.1.8) | ⚪ Legacy |
| v0.1.7 | [Legacy](https://alexeev-prog.github.io/nadzoring/v0.1.7) | ⚪ Legacy |
| v0.1.6 | [Legacy](https://alexeev-prog.github.io/nadzoring/v0.1.6) | ⚪ Legacy |
| v0.1.5 | [Legacy](https://alexeev-prog.github.io/nadzoring/v0.1.5) | ⚪ Legacy |
| v0.1.4 | [Legacy](https://alexeev-prog.github.io/nadzoring/v0.1.4) | ⚪ Legacy |
| v0.1.3 | [Legacy](https://alexeev-prog.github.io/nadzoring/v0.1.3) | ⚪ Legacy |
| v0.1.2 | [Legacy](https://alexeev-prog.github.io/nadzoring/v0.1.2) | ⚪ Legacy |
| v0.1.1 | [First version](https://alexeev-prog.github.io/nadzoring/v0.1.1) | ⚪ Legacy |

The documentation site includes:
- [User Guide](https://alexeev-prog.github.io/nadzoring/main/user_guide.html) — workflows, configuration, scripting and troubleshooting
- [Pipelines Guide](https://alexeev-prog.github.io/nadzoring/main/pipelines.html) — schema, conditions, matrices, artifacts, versions and CI/CD conversion
- [Cryptography Guide](https://alexeev-prog.github.io/nadzoring/main/cryptography.html) — token formats, keys, certificates, signatures, audits and dashboard workflow
- [Rust Acceleration Guide](https://alexeev-prog.github.io/nadzoring/main/rust_native.html) — optional native backend, fallback, build and mutation checks
- [Security Guide](https://alexeev-prog.github.io/nadzoring/main/security.html) — threat model, authentication, API tokens, encryption at rest and hardening
- [Deployment Guide](https://alexeev-prog.github.io/nadzoring/main/deployment.html) — Docker/Compose, Nginx/Caddy, systemd, Kubernetes, Prometheus/Grafana, backup and scaling
- [Benchmarks](https://alexeev-prog.github.io/nadzoring/main/benchmarks.html) — methodology and recorded real-data measurements
- [Complete CLI Command Reference](https://alexeev-prog.github.io/nadzoring/main/commands/all_commands.html) — all commands with options
- [Python API Examples](https://alexeev-prog.github.io/nadzoring/main/api_examples.html) — practical API usage
- [Code Examples](https://alexeev-prog.github.io/nadzoring/main/code_examples.html) — real-world scenarios
- [Error Handling guide](https://alexeev-prog.github.io/nadzoring/main/error_handling.html) — complete reference of all error patterns and return values
- [Architecture overview](https://alexeev-prog.github.io/nadzoring/main/architecture.html) — layer design, SRP/DRY/KISS principles applied
- [DNS monitoring guide](https://alexeev-prog.github.io/nadzoring/main/monitoring_dns.html) — systemd, cron, trend analysis

---

### LLM-friendly documentation

For AI assistants and language models:

- [`llms.txt`](llms.txt) — concise project overview and links to essential documentation.
- [`llms-full.txt`](llms-full.txt) — consolidated project documentation for larger context windows.

---

## Version management

The package version has a single source of truth:
`src/nadzoring/__init__.py` (`__version__`). Hatch reads it for the build and
Sphinx imports it for the documentation, so a release only needs one edit:

```bash
python scripts/bump_version.py minor
python scripts/bump_version.py 1.0.1 --dry-run
nox -s bump -- patch
```

The distribution version, `nadzoring core version`, and the Sphinx version
therefore stay in sync automatically.

---

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) before submitting a pull request.

**Workflow:**

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

**Areas we'd love help with:**

- Additional DNS record type support
- New health check validation rules
- CDN network database expansion
- Performance optimisations
- Additional output formats
- ARP detection heuristics
- New network diagnostic commands
- Extended security auditing (HSTS preload check, certificate transparency monitoring, CAA record validation)

---

## License & Support

This project is licensed under the **GNU GPL v3 License** — see [LICENSE](https://github.com/alexeev-prog/nadzoring/blob/main/LICENSE) for details.

For commercial support or enterprise features, contact [alexeev.dev@mail.ru](mailto:alexeev.dev@mail.ru).

[📖 Explore Docs](https://alexeev-prog.github.io/nadzoring) · [🐛 Report Issue](https://github.com/alexeev-prog/nadzoring/issues)

<p align="right">(<a href="#readme-top">back to top</a>)</p>

---
Copyright © 2025 Alexeev Bronislav. Distributed under GNU GPL v3 license.
