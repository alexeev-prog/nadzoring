User Guide: Workflows and Features
==================================

This guide is the practical handbook for using Nadzoring from the terminal,
from scripts and from the web dashboard. It explains the mental model behind
the command groups, walks through end-to-end workflows, documents global
options and configuration, and points to dedicated guides for pipelines,
cryptography, security and deployment.

Nadzoring is built for **diagnostics and observation**. Most commands are
read-only and return structured data; they do not change routing, resolver,
firewall or TLS settings. Use active scanning commands only against systems
you own or are explicitly authorised to test, and respect local laws and
network policies.

----

Installation in one minute
--------------------------

.. code-block:: bash

   pip install nadzoring
   nadzoring --help
   nadzoring config init          # optional: write a commented nadzoring.toml
   # optional Rust acceleration (where a wheel/compiler is available):
   pip install nadzoring-native==1.1.0

Optional system utilities (``traceroute``, ``whois``, ``ip``/``route``,
``ss``, ``dig``) unlock specific commands; see :doc:`installation` for the
full list. The Python package already includes ``dnspython``, ``requests``,
``cryptography``, ``scapy`` and ``ping3`` for the core diagnostics.

Development installation with all tooling::

   git clone https://github.com/alexeev-prog/nadzoring.git
   cd nadzoring
   uv sync --all-groups
   uv run nadzoring --help

----

Command anatomy
---------------

Every command follows the same pattern::

   nadzoring [GLOBAL OPTIONS] <group> <command> [OPTIONS] [ARGUMENTS]

Global options are provided by ``@common_cli_options`` and work on every
leaf command (order is flexible in Click):

.. list-table::
   :header-rows: 1
   :widths: 22 78

   * - Option
     - Purpose
   * - ``--output / -o FORMAT``
     - ``table`` (default), ``json``, ``csv``, ``html``, ``html_table``,
       ``yaml`` or ``markdown``.
   * - ``--save PATH``
     - Write the formatted result to a file instead of only printing it.
   * - ``--timeout SECONDS``
     - Lifetime limit for the whole operation. Falls back to
       ``[timeouts].timeout`` (default 30 s).
   * - ``--connect-timeout SECONDS``
     - Connection/establishment limit. Falls back to ``--timeout`` then
       ``[timeouts].connect`` (default 5 s).
   * - ``--read-timeout SECONDS``
     - Read/wait limit after connection. Falls back to ``--timeout`` then
       ``[timeouts].read`` (default 10 s).
   * - ``--proxy URL``
     - HTTP/HTTPS or SOCKS proxy for commands that make HTTP/socket requests.
       Also read from ``NADZORING_PROXY`` or ``[cli].proxy``.
   * - ``--quiet``
     - Suppress informational output while keeping results.
   * - ``--verbose``
     - Enable debug logs and execution timing.
   * - ``--no-color``
     - Disable ANSI colours in tables.
   * - ``--config PATH``
     - Use an explicit ``nadzoring.toml`` (root option; also
       ``NADZORING_CONFIG``).
   * - ``--runtime MODE``
     - Root option selecting accelerated helper runtime: ``auto`` (Rust if
       the optional ``nadzoring-native`` extension is installed, otherwise
       Python), ``native`` (require Rust and fail clearly if unavailable) or
       ``python`` (force pure Python). Also available as
       ``NADZORING_RUNTIME``; see :doc:`rust_native`.

**Timeout precedence:** explicit phase flags win over the generic
``--timeout``, which wins over ``[timeouts]`` in the config file, which wins
over built-in defaults. Domain-level functions accept the same settings via
``TimeoutConfig(connect=..., read=..., lifetime=...)``.

**Structured output:** ``-o json`` is the contract for automation and for the
web dashboard runner. Every domain function also returns typed dictionaries or
dataclasses with an ``error``/``ok`` field instead of raising on expected
network failures.

**Exit codes:** most commands exit ``0`` on success and non-zero on invalid
input or a failed operation. ``pipeline run`` exits non-zero when the pipeline
fails; ``block status`` uses documented verdict codes (0 not blocked,
1 suspicious/listed, 2 blocked, 3 inconclusive, 4 error); ``core`` commands use
0/1/2/3 for OK/warning/error/update-available.

----

Feature map
-----------

.. list-table::
   :header-rows: 1
   :widths: 20 80

   * - Area
     - What you can do
   * - ``dns``
     - Resolve any record type, reverse PTR, health score, delegation trace,
       compare resolvers, benchmark servers, detect poisoning/CDN manipulation,
       zone transfer check, DNSSEC, DNS-over-HTTPS, IDN, WHOIS, email format.
   * - ``network-base`` / ``networking``
     - Local interfaces, routes, connections, ping, HTTP/TCP probing, port
       scanning, service detection, traceroute/MTR, bandwidth and latency
       trends, DNS leak test, domain info, ASN/geolocation, subnet/MAC/IP
       utilities.
   * - ``security`` / ``infosec`` / ``pentest``
     - TLS certificates and protocol support, HTTPS headers/HSTS/CAA/DANE/CT
       logs, SPF/DKIM/DMARC, subdomain recon, open ports, password strength,
       hashes, cryptographic policy audits and the OWASP 2026 self-audit.
   * - ``crypto``
     - Offline symmetric and hybrid asymmetric encryption, key/certificate
       generation and inspection, sign/verify, SSH keys/fingerprints, secure
       random, TLS/HTTPS/SSH endpoint audits.
   * - ``block`` / ``rkn``
     - Layered diagnosis of DNS/TCP/TLS/HTTP/QUIC/registry blocking with
       confidence and evidence fields, plus ISP/ASN context.
   * - ``monitor`` / ``history``
     - Continuous HTTP/TCP/certificate probes, suite files, JSONL logs,
       webhook alerts, observation history summaries/trends and evidence
       reports.
   * - ``arp`` / ``trace`` / ``http`` / ``asn`` / ``isitup``
     - ARP cache/monitoring, end-to-end site traces, HTTP methods/status/
       headers/sitemap, ASN and availability checks.
   * - ``thirdparty`` / ``pipeline`` / ``web``
     - Safe external tool execution, portable stage-aware pipelines with CI
       conversion, and the local web dashboard with reports, automation,
       alerts, API tokens, backup and Prometheus metrics.

----

Workflow 1: DNS diagnostics
---------------------------

Start broad, then drill into a problem:

.. code-block:: bash

   # Basic records and TTL
   nadzoring dns resolve -t A -t AAAA -t MX -t TXT --show-ttl example.com

   # Health summary, delegation trace and resolver comparison
   nadzoring dns health example.com
   nadzoring dns trace example.com
   nadzoring dns compare -t A -t MX example.com

   # Poisoning / manipulation check with explicit public resolvers
   nadzoring dns poisoning -c 8.8.8.8 -c 1.1.1.1 example.com

   # Zone metadata, DNSSEC and DNS-over-HTTPS
   nadzoring dns zone example.com
   nadzoring dns dnssec example.com
   nadzoring dns doh example.com --server https://cloudflare-dns.com/dns-query

   # Reverse lookups, IDN and email-address syntax
   nadzoring dns reverse 8.8.8.8 1.1.1.1
   nadzoring dns idn пример.рф
   nadzoring dns validate-email-format user@example.com

   # Server performance benchmark
   nadzoring dns benchmark --queries 20 --parallel \
       -s 8.8.8.8 -s 1.1.1.1 -s 9.9.9.9

Use ``--nameserver/-n`` on resolve/check commands to bypass the system
resolver. ``dns monitor`` and ``dns monitor-report`` provide continuous
per-server latency/success tracking; see :doc:`monitoring_dns`.

Recommended interpretation:

- compare answers from multiple resolvers before calling a difference
  poisoning — CDN routing and geo-DNS legitimately vary;
- use ``dns health`` as a quick score, then inspect individual records with
  ``dns resolve``;
- benchmark with a fixed domain and record name (for example
  ``--domain example.com --type A``) so results are comparable over time.

----

Workflow 2: Network troubleshooting
-----------------------------------

Establish local context, then test paths and services:

.. code-block:: bash

   # Local network configuration and public IP
   nadzoring network-base params
   nadzoring network-base interface
   nadzoring network-base route
   nadzoring network-base connections --protocol tcp --state ESTABLISHED
   nadzoring network-base dns-leak-test

   # Reachability and latency
   nadzoring network-base ping example.com --cycles 4
   nadzoring network-base tcp-ping example.com --port 443 --samples 5
   nadzoring network-base http-ping https://example.com
   nadzoring network-base latency-trend example.com --cycles 5

   # Path and service discovery
   nadzoring network-base traceroute example.com --max-hops 20
   nadzoring network-base mtr example.com --cycles 5
   nadzoring network-base port-scan --mode fast example.com
   nadzoring network-base port-service 443 example.com
   nadzoring network-base bandwidth-test https://example.com

   # Domain context: WHOIS, DNS, geolocation, reverse DNS, ASN
   nadzoring network-base domain-info example.com
   nadzoring asn ip 8.8.8.8
   nadzoring trace site example.com

Offline networking helpers are available under ``networking`` and
``network-base``: ``subnet``, ``subnet-split``, ``cidr-contains``,
``ip-info``, ``mac``, ``mac-format``, ``resolve`` and ``service``. Example::

   nadzoring networking subnet 192.168.1.0/24
   nadzoring networking ip-info 2001:db8::1 -o json
   nadzoring networking cidr-contains 192.168.0.0/16 192.168.5.10 --within

Use ``--proxy`` when HTTP checks must pass through a corporate proxy. For
SOCKS/HTTP proxy details and timeout tuning see :doc:`quickstart`.

----

Workflow 3: Security auditing
-----------------------------

Audit web, mail and TLS posture from the outside:

.. code-block:: bash

   # Certificate validity, SAN, chain and protocol versions
   nadzoring security check-ssl --full example.com
   nadzoring security check-ssl --days-before 30 example.com github.com
   nadzoring security watch-ssl --interval 300 --days-before 14 example.com

   # HTTP header and transport controls
   nadzoring security check-headers https://example.com
   nadzoring security check-hsts https://example.com
   nadzoring security check-caa example.com
   nadzoring security check-dane example.com
   nadzoring security ct-log example.com --limit 20

   # Email authentication
   nadzoring security check-email example.com
   nadzoring security check-email --full example.com

   # Exposure and secrets
   nadzoring security check-open-ports example.com --ports 22,80,443
   nadzoring security subdomains --no-bruteforce example.com
   nadzoring security password-strength --stdin
   nadzoring security hash --algorithm sha256 "important value"

   # OWASP 2026 self-audit of the installed package and runtime policy
   nadzoring security owasp --framework all -o markdown --save owasp.md
   nadzoring security owasp --strict -o json --save owasp.json

The ``infosec`` group exposes the active ``[security]`` policy and a remote
TLS policy audit::

   nadzoring infosec policy
   nadzoring infosec crypto-audit example.com --port 443
   nadzoring infosec hash --file artifact.bin --algorithm sha512

The ``pentest`` group bundles authorized, non-invasive checks: ``pentest tls``,
``pentest headers``, ``pentest recon`` and ``pentest exposure``. Always obtain
permission for the target.

----

Workflow 4: Blocking diagnostics (``block`` / ``rkn``)
------------------------------------------------------

The ``block`` group answers which layer failed — DNS, TCP, TLS/SNI, HTTP,
QUIC, or registry listing:

.. code-block:: bash

   nadzoring block check example.com
   nadzoring block dns example.com
   nadzoring block tcp example.com --port 443
   nadzoring block tls example.com
   nadzoring block http https://example.com/
   nadzoring block quic example.com
   nadzoring block protocols example.com
   nadzoring block provider
   nadzoring block registry example.com
   nadzoring block methods --layer tls
   nadzoring rkn check example.com --summary-only

Each layer returns ``status``, ``reason``, ``confidence`` and ``detail``.
A timeout is reported as suspicious, not as proof of blocking. Registry
results come from a community-maintained mirror and are explicitly
non-official. The commands are read-only and do not provide circumvention
instructions; see :doc:`commands/block` for the full detection model and
limitations.

----

Workflow 5: Monitoring, history and alerts
------------------------------------------

Continuous probes write JSON Lines records and can call a webhook on
degradation:

.. code-block:: bash

   nadzoring monitor http https://example.com \
       --interval 30 --cycles 10 --max-latency 500 \
       --log-file monitor.jsonl --webhook https://hooks.example/alert
   nadzoring monitor tcp example.com:443 --log-file monitor.jsonl
   nadzoring monitor cert example.com --days-before 14
   nadzoring monitor run monitor.yaml --cycles 3
   nadzoring monitor report monitor.jsonl --hours 24
   nadzoring monitor alert-webhook https://hooks.example/alert --message test

A suite file can declare multiple targets in YAML or TOML::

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

Observation history is stored at ``$XDG_STATE_HOME/nadzoring/history.jsonl``::

   nadzoring history path
   nadzoring history show --hours 24 --kind http
   nadzoring history summary --hours 24
   nadzoring history trend --metric latency

Commands supporting ``--watch`` (DNS resolve, network ping/http-ping, HTTP
status, isitup) repeat a check and annotate each row with ``cycle`` and
``change`` (``new``/``same``/``changed``)::

   nadzoring network-base ping example.com --watch --interval 10 --cycles 5

----

Workflow 6: Existing external tools
-----------------------------------

``thirdparty`` runs configured binaries (``nmap``, ``ssh``, ``curl``,
``wget``, ``ping``, ``ifconfig``, ``ip``, ``dig``, ``traceroute`` or custom)
without a shell, with allow/block argument policies and bounded timeouts::

   nadzoring thirdparty list --available
   nadzoring thirdparty show nmap
   nadzoring thirdparty check
   nadzoring thirdparty run ip --preset addr
   nadzoring thirdparty run curl -sS -I https://example.com
   nadzoring thirdparty run nmap -sV example.com --timeout 120

Configuration lives in ``[thirdparty]`` / ``[thirdparty.tools.<name>]`` in
``nadzoring.toml``; the dashboard External tools view edits the same table
with validation and atomic save. See :doc:`commands/thirdparty`.

----

Workflow 7: Pipelines and CI/CD
-------------------------------

Pipelines chain catalogued CLI commands into reusable, stage-aware workflows
with typed validation, conditions, retries, timeouts, matrices, artifacts and
streaming runs:

.. code-block:: bash

   nadzoring pipeline init scan.yaml --name scan
   nadzoring pipeline validate scan.yaml
   nadzoring pipeline run scan.yaml --input domain=example.com
   nadzoring pipeline import scan.yaml
   nadzoring pipeline list
   nadzoring pipeline export scan --file scan-export.yaml
   nadzoring pipeline templates
   nadzoring pipeline convert scan.yaml --target github
   nadzoring pipeline convert scan.yaml --target gitlab --file .gitlab-ci.yml

Start from a built-in template (``dns-audit``, ``web-health``,
``network-baseline``, ``crypto-handshake``, ``crypto-audit``)::

   nadzoring pipeline init audit.yaml --template dns-audit --name audit

Read the complete schema, template expressions, conditions, matrices,
versioning, artifact rules, streaming API and CI conversion caveats in
:doc:`pipelines`.

----

Workflow 8: Cryptography
------------------------

All crypto commands run offline unless an endpoint audit is requested:
symmetric ``nzsym:v1:`` tokens, hybrid RSA-OAEP + AES-256-GCM
``nzasym:v1:`` tokens, RSA/EC/Ed25519/Ed448 keys, self-signed certificates,
PSS/ECDSA/EdDSA signatures, OpenSSH keys/fingerprints, CSPRNG bytes, and
TLS/HTTPS/SSH endpoint checks:

.. code-block:: bash

   nadzoring crypto encrypt --text "secret data" --passphrase "correct horse"
   nadzoring crypto decrypt "nzsym:v1:..." --passphrase "correct horse"
   nadzoring crypto keygen --algorithm ed25519 \
       --private-key-out key.pem --public-key-out pub.pem
   nadzoring crypto asym-encrypt --text "secret" --public-key pub.pem
   nadzoring crypto sign --text "release notes" --key key.pem
   nadzoring crypto verify --text "release notes" --signature "<base64>" --key pub.pem
   nadzoring crypto cert-create example.com --san www.example.com \
       --cert-out cert.pem --key-out key.pem
   nadzoring crypto cert-inspect --file cert.pem --hostname example.com
   nadzoring crypto ssh-keygen --algorithm ed25519
   nadzoring crypto random --bytes 32 --encoding hex
   nadzoring crypto tls-audit example.com --port 443
   nadzoring crypto https-audit https://example.com
   nadzoring crypto ssh-banner example.com --port 22

Private keys are written with ``0600`` permissions and are redacted from
dashboard logs, pipeline results and backups. Read algorithms, token formats,
policy checks and the visual dashboard workflow in :doc:`cryptography`.

----

Workflow 9: Web dashboard and automation
----------------------------------------

The local dashboard wraps every catalogued command in typed forms and adds
monitoring charts, reports, pipelines, crypto workflows, automation and a
JSON API:

.. code-block:: bash

   nadzoring web auth setup --username admin
   nadzoring web auth status
   nadzoring web serve --host 127.0.0.1 --port 8765
   nadzoring web serve --cookie-secure        # behind HTTPS
   nadzoring web serve --debug                # loopback only, no login

Key dashboard features:

- typed command console with search, favorites, recent history, per-command
  help, save encrypted result, export and report generation;
- network monitoring with scheduled probe widgets, line/area/bar charts,
  latency trends and SVG history charts;
- pipeline builder with stage cards, visual matrix/condition builders,
  versions/diff/restore, import/export, SSE streaming and CI conversion;
- cryptography workbench and visual Alice → Bob workflow with graph, timing
  chart and secret-free preview;
- automation tab for alerts, Telegram notifications, scoped API tokens,
  alert history and full JSON backup/restore;
- OWASP 2026 self-audit view with JSON/Markdown export; appearance and
  behavior settings persisted server-side; activity log with redacted
  secrets; reports, history and Prometheus ``/metrics``.

See :doc:`web_dashboard` for the UI and HTTP API, :doc:`commands/web` for CLI
flags and :doc:`deployment` for production topology, TLS, Docker/Kubernetes,
systemd, Prometheus/Grafana and backup procedures.

----

Scripting and Python integration
--------------------------------

Use JSON output or the Python API in automation:

.. code-block:: bash

   nadzoring security check-ssl --full -o json --save ssl.json example.com
   nadzoring dns resolve -t A -t MX -o json example.com | jq .
   nadzoring network-base port-scan -o csv --save scan.csv 192.168.1.0/24

.. code-block:: python

   import asyncio

   import nadzoring.pipeline as pipeline
   import nadzoring.security as security
   import nadzoring.web as web
   from nadzoring.dns_lookup.utils import resolve_with_timer

   result = resolve_with_timer("example.com", "MX")
   if not result["error"]:
       print(result["records"], result["response_time"])

   token = security.symmetric_encrypt(b"secret", "passphrase")
   assert security.symmetric_decrypt(token, "passphrase") == b"secret"

   entries = web.build_catalog()
   index = web.catalog_index(entries)
   normalized = pipeline.normalise_pipeline(
       pipeline.get_template("crypto-handshake"), index
   )
   run = asyncio.run(pipeline.execute_pipeline(normalized, entries=entries))
   print(run["ok"], [step["status"] for step in run["steps"]])

Every domain module returns structured data and accepts
``TimeoutConfig``. See :doc:`api_examples`, :doc:`plugins` and
:doc:`shell_api` for more examples, including the connector framework for
embedding probes in Python services.

----

Configuration reference
-----------------------

``nadzoring config init`` writes a commented template to
``$XDG_CONFIG_HOME/nadzoring/nadzoring.toml`` (or ``~/.config/...``). The
path can be overridden with ``NADZORING_CONFIG`` or ``--config``. Missing or
malformed files fall back to defaults with a warning.

.. list-table::
   :header-rows: 1
   :widths: 18 27 55

   * - Section
     - Key
     - Meaning / default
   * - ``[cli]``
     - ``output``, ``no_color``, ``proxy``
     - Default format (``table``), colour flag, proxy URL. Flags override file.
   * - ``[timeouts]``
     - ``timeout``, ``connect``, ``read``
     - Lifetime/connect/read seconds (30 / 5 / 10).
   * - ``[dns]``
     - ``nameservers``
     - Default nameserver list used when a command accepts ``--nameserver``.
   * - ``[monitor]``
     - ``interval``, ``webhook_url``, ``history_file``
     - Monitoring loop interval, alert endpoint, JSONL history path.
   * - ``[thirdparty]``
     - ``default_timeout``, ``disabled``, ``tools.<name>``
     - External program definitions, allow/block policy, presets, timeouts.
   * - ``[security]``
     - ``crypto_mode``, ``min_tls_version``, ``require_forward_secrecy``,
       ``min_key_bits``, ``allowed_hashes``
     - Cryptographic policy for TLS/certificate audits and OWASP runtime
       checks.
   * - ``[web]``
     - ``host``, ``port``, ``auth_file``, ``reports_dir``, ``log_file``,
       ``session_hours``, ``cookie_secure``, ``metrics_enabled``,
       ``metrics_token``
     - Dashboard defaults; CLI flags override file. Metrics token can also be
       supplied through ``NADZORING_METRICS_TOKEN`` or
       ``NADZORING_METRICS_TOKEN_FILE``.

Configuration path and active values::

   nadzoring config path
   nadzoring config show
   nadzoring --config ./nadzoring.toml config show -o json

State defaults (XDG):

- state: ``$XDG_STATE_HOME/nadzoring/`` — history, event log, preferences,
  widgets, pipelines/versions/runs/artifacts, alerts, notifications, tokens,
  reports, storage key;
- config: ``$XDG_CONFIG_HOME/nadzoring/`` — ``nadzoring.toml`` and
  ``web_auth.json``.

----

Good practices and troubleshooting
----------------------------------

- **Prefer structured output for automation.** ``-o json --save file.json``
  avoids brittle table parsing and captures the exact structured fields.
- **Set timeouts explicitly on slow networks.** Use ``--timeout`` for the
  whole operation and phase flags when needed; web runs are clamped to 1–600 s.
- **Use a dedicated service user for the dashboard.** Never expose the web
  server directly to the public internet without TLS and authentication; see
  :doc:`security` and :doc:`deployment`.
- **Keep raw evidence.** Save JSON/JSONL logs, OWASP reports and benchmark
  artifacts next to your notes so comparisons are reproducible.
- **Respect scope.** Read-only diagnostics are safe on public endpoints;
  authorization is required for scanning third-party infrastructure.
- **Diagnose missing features.** ``nadzoring core doctor`` checks the
  installation, dependencies, permissions and network reachability; see the
  core command group and :doc:`error_handling`.
- **Dashboard sign-in does not appear.** Create a user with
  ``nadzoring web auth setup --username admin`` and restart the server; the
  login screen only appears when a valid credential store exists. For local
  development use ``nadzoring web serve --debug``.
- **Dashboard sign-in appears before creating a user.** The server enables
  authentication whenever a valid credential store file already exists. Run
  ``nadzoring web auth status`` to see the path (usually
  ``$XDG_CONFIG_HOME/nadzoring/web_auth.json``); remove a stale file and
  restart ``web serve`` to return to local mode, or create the user
  deliberately with ``web auth setup``. A corrupt store shows a boot error
  instead of the login form.
- **Choose Rust or Python for a command or pipeline.** Use the **Runtime**
  selector in the console or a pipeline step (``auto``, ``native``,
  ``python``), the root CLI flag ``nadzoring --runtime ...``, or
  ``NADZORING_RUNTIME``. Pipelines also accept a pipeline-level default and
  dashboard run override; ``native`` fails with a clear message when the
  optional Rust extension is not installed.
- **See measured performance.** :doc:`benchmarks` records reproducible real
  measurements with the script in ``scripts/benchmarks.py``.

----

Documentation map
-----------------

- :doc:`installation` — requirements, optional utilities, shell completions.
- :doc:`quickstart` — first commands and common workflows.
- :doc:`user_guide` — this page: workflows, configuration, scripting.
- :doc:`pipelines` — full pipeline schema, matrices, artifacts and CI export.
- :doc:`cryptography` — crypto commands, token formats, keys, certificates,
  policy and dashboard workflow.
- :doc:`security` — threat model, authentication, tokens, encryption at rest,
  audit and hardening.
- :doc:`rust_native` — optional Rust backend, fallback, benchmarks and
  mutation checks.
- :doc:`deployment` — production topology, Docker/Compose, Nginx/Caddy,
  Kubernetes, systemd, Prometheus/Grafana, backups and upgrades.
- :doc:`web_dashboard` — UI tour, settings, HTTP API and feature reference.
- :doc:`benchmarks` — measured results, methodology and reproduction.
- :doc:`commands/all_commands` — option-by-option CLI reference.
- :doc:`api_examples`, :doc:`code_examples`, :doc:`plugins` — Python usage.
