.. nadzoring documentation master file

.. image:: /nadzoring-logo.png
   :alt: Nadzoring Logo
   :width: 200px
   :align: center
   :class: no-scaled-link

Welcome to Nadzoring's Documentation!
======================================

Nadzoring (from Russian "надзор" — supervision/oversight + English "-ing" suffix) is a free and open-source command-line tool for detecting website blocks, monitoring service availability, and network analysis. It helps you investigate network connectivity issues, check if websites are accessible, analyze network configurations with comprehensive DNS diagnostics — including reverse DNS, DNS poisoning detection, ARP spoofing monitoring, SSL/TLS certificate analysis, HTTP security header auditing, email security validation (SPF/DKIM/DMARC), subdomain discovery, and much more.

.. code-block:: bash

   pip install nadzoring
   nadzoring --help

----

Key Features
------------

- **DNS Analysis** — resolve, trace, compare, health-check, benchmark DNS servers
- **Reverse DNS** — PTR record lookups for IPv4 and IPv6
- **DNS Poisoning Detection** — detect censorship, CDN routing, or manipulation
- **Network Diagnostics** — ping, traceroute, port scanning, HTTP probing, WHOIS,
  comprehensive domain information
- **Security Auditing** — SSL/TLS certificate inspection, HTTP security headers,
  SPF/DKIM/DMARC validation, subdomain discovery, continuous certificate monitoring
- **ARP Security** — cache inspection, spoofing detection, real-time monitoring
- **Timeout Configuration** — per-operation lifetime, connect, and read timeouts
- **Unified Monitoring** — HTTP, TCP and certificate loops with JSONL logs,
  history and webhook alerts
- **Observation History** — append-only JSONL store with summaries and trends
- **Third-Party Tools** — configurable ``thirdparty`` commands for ``nmap``,
  ``ssh``, ``curl``, ``wget``, ``ping``, ``ifconfig``, ``ip`` and custom tools
  with allow/block argument policies, timeouts and presets
- **Portable Pipelines** — stage-aware YAML/JSON pipelines with conditions,
  inputs/variables, data passing by step id, artifacts, logs, CLI
  import/export, CI/CD-style dashboard runs and conversion to **GitHub
  Actions** and **GitLab CI/CD** configurations
- **Cryptography** — offline symmetric/asymmetric encryption, keys,
  certificates, signatures, SSH tools, TLS/SSH audits, cryptographic policy
  checks and a visual Alice → Bob workflow with random names, graph, timing
  charts and secret-free preview in the dashboard
- **Configuration File** — optional ``nadzoring.toml`` with CLI, timeout, DNS,
  monitoring, thirdparty and dashboard defaults
- **Watch Mode** — repeated runs with per-row change annotations
- **Multiple Output Formats** — ``table``, ``json``, ``csv``, ``html``,
  ``html_table``, ``yaml``, ``markdown``.
- **MCP Server** — optional ``nadzoring[mcp]`` extra exposing 26 typed
  read-only diagnostics tools, a guarded read-only ``run_command`` escape
  hatch, gated mutating crypto/config/pipeline tools, workflow prompts and
  resources over stdio or loopback Streamable HTTP with MCP-scoped tokens.
- **Local Web Dashboard** — typed forms for every CLI command, tabbed
  views (cryptography workflow, pipelines, automation, settings, tools),
  resizable panels and tables, network monitoring with scheduled chart
  widgets, latency/status charts, Prometheus ``/metrics`` endpoint,
  Prometheus/Grafana/CSV/Markdown/YAML export, extended server-side
  customization, persistent reports, activity logs, search, pipelines and
  optional password + TOTP login.
- **Deployment integrations** — Docker/Compose, Nginx TLS reverse proxy,
  Prometheus scrape config, provisioned Grafana dashboard, Kubernetes
  Deployments/Ingress/NetworkPolicy/ServiceMonitor and hardened systemd unit
  with a complete deployment guide.
- **Web Authentication & Auditing** — scrypt passwords, RFC 6238 TOTP, CSRF
  protection, rate-limited login, security headers and redacted audit logs.
- **OWASP 2026 Self-Audit (Web + GenAI/Agentic)** — static source controls plus
  runtime hardening checks for OWASP Top 10:2025, GenAI LLM Top 10:2026 and
  Agentic Applications 2026, with severity/risk analysis, prioritized findings
  and recommendations; exposed in the dashboard OWASP view, filtered
  `GET /api/security/owasp` API, JSON/Markdown download via
  `GET /api/security/owasp/export` and `nadzoring security owasp`.
- **Cross-Platform** — Linux, Windows, macOS
- **Guides & Benchmarks** — practical user guide, full pipeline schema/CI
  conversion guide, cryptography and security handbooks, production
  deployment recipes, and reproducible real-data benchmarks with recorded
  results.

Start with :doc:`user_guide` for workflows and configuration, then use
:doc:`pipelines`, :doc:`cryptography`, :doc:`security`, :doc:`deployment`
and :doc:`benchmarks` for deep dives. Command options are in the
:doc:`commands/all_commands` reference.

----

.. toctree::
   :maxdepth: 2
   :caption: Getting Started

   installation
   quickstart
   interactive
   error_handling
   monitoring_dns
   web_dashboard
   deployment

.. toctree::
   :maxdepth: 2
   :caption: Guides

   user_guide
   mcp
   pipelines
   cryptography
   security
   rust_native
   benchmarks

.. toctree::
   :maxdepth: 3
   :caption: Command Reference

   commands/all_commands
   commands/arp
   commands/dns
   commands/network
   commands/security
   commands/crypto
   commands/infosec
   commands/pentest
   commands/networking
   commands/block
   commands/monitor
   commands/history
   commands/http
   commands/trace
   commands/asn
   commands/isitup
   commands/thirdparty
   commands/pipeline
   commands/config
   commands/web
   commands/mcp

.. toctree::
   :maxdepth: 2
   :caption: Python API Reference

   api/index
   shell_api
   plugins
   api_examples

.. toctree::
   :maxdepth: 1
   :caption: Examples

   code_examples

.. toctree::
   :maxdepth: 1
   :caption: Developer Guide

   architecture
   contributing

----

Command Groups at a Glance
---------------------------

.. list-table::
   :header-rows: 1
   :widths: 20 80

   * - Group
     - Commands
   * - ``dns``
     - ``resolve``, ``reverse``, ``check``, ``trace``, ``compare``,
       ``health``, ``benchmark``, ``poisoning``, ``monitor``,
       ``monitor-report``, ``zone``, ``dnssec``, ``doh``,
       ``validate-email-format``, ``idn``, ``whois``
   * - ``network-base``
     - ``ping``, ``http-ping``, ``host-to-ip``, ``geolocation``,
       ``params``, ``interface``, ``port-scan``, ``port-service``,
       ``whois``, ``domain-info``, ``connections``, ``traceroute``,
       ``route``, ``bandwidth-test``, ``latency-trend``, ``dns-leak-test``
   * - ``security``
     - ``check-ssl``, ``check-headers``, ``check-email``,
       ``subdomains``, ``watch-ssl``, ``check-caa``, ``check-hsts``,
       ``ct-log``, ``check-open-ports``, ``check-dane``,
       ``password-strength``
   * - ``crypto``
     - ``encrypt``, ``decrypt``, ``asym-encrypt``, ``asym-decrypt``,
       ``keygen``, ``cert-create``, ``cert-inspect``, ``sign``, ``verify``,
       ``ssh-keygen``, ``ssh-fingerprint``, ``random``, ``tls-audit``,
       ``https-audit``, ``ssh-banner``
   * - ``arp``
     - ``cache``, ``detect-spoofing``, ``monitor-spoofing``, ``scan``
   * - ``block`` / ``rkn``
     - ``check``, ``dns``, ``tcp``, ``tls``, ``http``, ``quic``,
       ``protocols``, ``provider``, ``registry``, ``methods``,
       ``status``, ``report``
   * - ``monitor``
     - ``http``, ``tcp``, ``cert``, ``run``, ``report``,
       ``alert-webhook``
   * - ``http``
     - ``status``, ``headers``, ``methods``, ``sitemap``
   * - ``trace``
     - ``site``
   * - ``asn``
     - ``ip``, ``route-announce``
   * - ``isitup``
     - ``is-down`` (also top-level ``is-down``)
   * - ``history``
     - ``show``, ``summary``, ``trend``, ``path``
   * - ``thirdparty``
     - ``list``, ``show``, ``check``, ``run``
   * - ``pipeline``
     - ``init``, ``validate``, ``show``, ``list``, ``run``, ``import``,
       ``export``
   * - ``config``
     - ``show``, ``path``, ``init``
   * - ``web``
     - ``serve``, ``auth setup``, ``auth status``
   * - ``mcp``
     - ``serve``, ``tools``, ``config``

----

Quick Examples
--------------

.. code-block:: bash

   # Resolve a hostname to IP
   nadzoring network-base host-to-ip example.com

   # Comprehensive domain information (WHOIS + DNS + geo + reverse DNS)
   nadzoring network-base domain-info example.com

   # Reverse DNS lookup
   nadzoring dns reverse 8.8.8.8

   # Full DNS health check
   nadzoring dns health example.com

   # Trace DNS delegation chain
   nadzoring dns trace example.com

   # Detect DNS poisoning
   nadzoring dns poisoning example.com

   # Scan common ports
   nadzoring network-base port-scan example.com

   # Check SSL/TLS certificate
   nadzoring security check-ssl example.com

   # Audit HTTP security headers
   nadzoring security check-headers https://example.com

   # Validate SPF, DKIM, DMARC
   nadzoring security check-email example.com

   # Discover subdomains
   nadzoring security subdomains example.com

   # Real-time ARP spoofing monitor
   nadzoring arp monitor-spoofing --interface eth0

   # Layered RKN/ISP blocking diagnosis (alias: rkn)
   nadzoring block check example.com
   nadzoring block methods --layer tls

   # Custom timeouts for slow networks
   nadzoring dns resolve --connect-timeout 10 --read-timeout 20 example.com

   # Zone, DNSSEC and DNS-over-HTTPS
   nadzoring dns zone example.com
   nadzoring dns dnssec example.com
   nadzoring dns doh example.com --server https://cloudflare-dns.com/dns-query

   # Security extensions
   nadzoring security check-caa example.com
   nadzoring security check-hsts https://example.com
   nadzoring security ct-log example.com

   # Unified monitoring with history and webhook alerts
   nadzoring monitor http https://example.com --cycles 5 --log-file monitor.jsonl
   nadzoring monitor report monitor.jsonl
   nadzoring history summary --hours 24

   # End-to-end trace and provider context
   nadzoring trace site example.com
   nadzoring asn ip 8.8.8.8
   nadzoring network-base dns-leak-test

   # Local web dashboard (optionally password + TOTP protected)
   nadzoring web auth setup
   nadzoring web serve --cookie-secure

----

Indices and Tables
==================

* :ref:`genindex`
* :ref:`modindex`
* :ref:`search`
