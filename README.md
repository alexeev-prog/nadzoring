<a id="readme-top"></a>

<div align="center">
  <p align="center">
    <img src="https://raw.githubusercontent.com/alexeev-prog/nadzoring/refs/heads/main/docs/nadzoring-long-preview.png">
    <p>An open source tool and python library for detecting website blocks, downdetecting and network analysis</p>
    <a href="https://alexeev-prog.github.io/nadzoring/v1.0.0"><strong>Explore the docs »</strong></a>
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
# Optional: create a password + TOTP credential store
nadzoring web auth setup
nadzoring web auth status

# Start locally (neutral dark theme by default; light theme available)
nadzoring web serve                          # http://127.0.0.1:8765
nadzoring web serve --port 9000 --open
nadzoring web serve --cookie-secure          # behind an HTTPS reverse proxy
```

The dashboard builds typed forms from the CLI catalog, so every command and
option is available without hard-coded frontend forms. Arguments are rendered
as switches, selects/checkbox pills, bounded number inputs with sliders,
monospace path inputs, revealable secrets and repeatable rows; values are
validated client-side and again on the server. Results include table filtering,
JSON view, raw stdout/stderr, copy/download and one-click report generation.

- **Network monitoring tab** — quick action chips, grouped menu for continuous
  probes (`monitor http/tcp/cert/run/report`, `monitor alert-webhook`,
  `dns monitor`, `security watch-ssl`, `arp monitor-spoofing`, latency/leak/
  availability), network diagnostics (`network-base ping`, `http-ping`,
  `traceroute`, `route`, `connections`, `interface`, `port-scan`,
  `bandwidth-test`, `domain-info`, etc.) and DNS/HTTP/TLS checks. Monitorable
  probes can be added to **scheduled monitoring charts** (for example loop
  `network-base http-ping`): the server runs them on an interval and records
  latency observations for live SVG charts. Charts can be dragged or moved,
  edited, run immediately, grouped, saved as a layout and reset; live refresh
  is configurable in Settings. Web runs force JSON output, clamp loops to one
  cycle and bound timeouts. `nadzoring monitor` without a subcommand prints the
  CLI menu.
- **Pipelines** — CI/CD-style stage-aware pipelines with status icons,
  conditions, inputs/variables, data passing (`{{steps.<id>.data}}` /
  `{{steps.0.stdout}}`), artifact preview/download, run logs, history, YAML/JSON
  import/export and `{{steps.0.data.0.field}}` templates. Every pipeline is a
  portable config file that can be imported into the dashboard.
- **Third-party tools** — the `thirdparty` group manages `nmap`, `ssh`,
  `curl`, `wget`, `ping`, `ifconfig`, `ip`, `dig`, `traceroute` and custom
  programs from `nadzoring.toml` with argument allow/block policies, presets
  and timeouts, executed directly without a shell.
- **Results export & integrations** — convert any command/pipeline result to
  **Prometheus** exposition metrics, a **Grafana** dashboard JSON, JSON, CSV,
  Markdown or YAML directly from the result toolbar (and in bulk via
  `/api/export`).
- **Reports** — generate `html`, `html_table`, `json`, `csv` or `markdown`
  reports from every command supporting formatted output/`--save`; preview,
  download and delete them from the Reports view.
- **History, logs and charts** — observation history with filters, summary,
  trend and SVG charts; persistent activity/audit log (runs, pipelines,
  reports, logins/logouts, errors) with redacted secrets, level/event filters
  and size-based rotation.
- **Dashboard settings** — a Settings tab persisted to
  `$XDG_STATE_HOME/nadzoring/preferences.json`: theme, compact density, charts
  visibility, default start view, dashboard auto-refresh (5–300 s), result table
  rows, default command timeout, default export format, monitoring chart history
  window and live chart refresh interval, with live preview, unsaved-change
  indicator, inline validation and reset to defaults. Chart widgets/layout are
  stored in `monitoring_widgets.json`.
- **Search and help** — command picker/group filtering, result/history filters,
  searchable command reference and a global palette (`Ctrl/⌘ + K`); interactive
  help panel and parameter tables; `?` opens help and `Ctrl/⌘ + Enter` runs the
  active form.
- **Responsive UI** — off-canvas burger navigation below 1024 px with close
  button, backdrop/Escape/body-scroll handling, bottom-sheet dialogs and
  single-column forms on phones, neutral dark theme by default plus light
  theme.

Installation settings can be placed in `[web]` of `nadzoring.toml` (`host`,
`port`, `auth_file`, `reports_dir`, `log_file`, `session_hours`,
`cookie_secure`) and overridden by `web serve` flags. External programs are
configured under `[thirdparty]` / `[thirdparty.tools.<name>]`. State files use
XDG directories (`pipelines.json`, `pipeline-runs.json`,
`pipeline-artifacts/`, `monitoring_widgets.json`, `preferences.json`,
`reports/`, `web-events.jsonl`, `history.jsonl`, `web_auth.json`).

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

Pipeline YAML/JSON files describe staged steps with ids, inputs, variables,
conditions, retries, timeouts, `continue_on_error` and artifacts. See the
[thirdparty guide](docs/source/commands/thirdparty.rst) and
[pipeline guide](docs/source/commands/pipeline.rst).

**Security.** The server binds loopback by default. Remote binds require
`--allow-remote` and a configured authentication store; `--insecure-remote` is
an explicit unsafe override. Authentication uses scrypt password hashes plus
RFC 6238 TOTP, `HttpOnly`/`SameSite=Strict`/optional `Secure` session cookies,
per-IP login rate limiting, CSRF tokens for state-changing requests, strict JSON
content-type and same-origin Origin/Fetch Metadata checks, bounded query and
credential inputs, and fail-closed handling of corrupt/missing credential files.
Responses carry CSP, anti-framing, nosniff, CORP, robots and
referrer/permissions headers without leaking runtime versions; state files are
written atomically (preferences and chart widgets owner-only `0600`); scheduled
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
| **v1.0.0** | [Release](https://alexeev-prog.github.io/nadzoring/v1.0.0) | 🟢 Stable |
| **v0.5.0** | [Release](https://alexeev-prog.github.io/nadzoring/v0.6.0) | 🟢 Stable |
| v0.4.0 | [Legacy](https://alexeev-prog.github.io/nadzoring/v0.2.2) | ⚪ Legacy |
| v0.3.0 | [Legacy](https://alexeev-prog.github.io/nadzoring/v0.2.2) | ⚪ Legacy |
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
