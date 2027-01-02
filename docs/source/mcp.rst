MCP Server
==========

Nadzoring ships an optional `Model Context Protocol
<https://modelcontextprotocol.io/>`_ server that exposes network diagnostics to
MCP clients such as Claude Desktop, Cursor and OpenCode.  The integration is an
optional extra so installations that do not use MCP keep their original
dependency footprint and import time.

.. code-block:: bash

   pip install "nadzoring[mcp]"
   # or with uv
   uv add "nadzoring[mcp]"

The core package never imports the MCP SDK.  Running any ``nadzoring mcp ...``
command without the extra fails with an actionable error that prints the
install command above.

----

Quick start
-----------

Start the stdio transport and point an MCP client at it:

.. code-block:: bash

   nadzoring mcp serve

Generate ready-to-paste client JSON for Claude Desktop, Cursor and OpenCode:

.. code-block:: bash

   nadzoring mcp config
   nadzoring mcp config --token "$NADZORING_MCP_TOKEN"  # embed a real MCP token

Launch the official MCP Inspector against the server (requires Node.js/npx):

.. code-block:: bash

   nadzoring mcp inspector
   nadzoring mcp inspector --mode tui
   nadzoring mcp inspector --mode cli -- --method tools/call --tool-name block_check \
       --tool-arg 'targets=["example.com"]'
   nadzoring mcp inspector --transport http --token "$NADZORING_MCP_TOKEN"

Inspect the exposed tool, prompt and resource catalogue:

.. code-block:: bash

   nadzoring mcp tools
   nadzoring mcp tools -o json

For clients that prefer HTTP, create an MCP-purpose token in the dashboard or
via the API and start the loopback Streamable HTTP transport:

.. code-block:: bash

   nadzoring mcp serve --transport http --host 127.0.0.1 --port 8766
   # gated mutating tools:
   nadzoring mcp serve --allow-write

Client configuration
--------------------

``nadzoring mcp config`` prints ready-to-paste JSON fragments for Claude
Desktop and Cursor (``mcpServers``) plus OpenCode (``mcp.servers``), in stdio
and HTTP variants.  Local stdio snippets contain the resolved absolute path to
the ``nadzoring`` executable, so desktop clients launched from a GUI without
the project virtualenv on ``PATH`` can start the server.  OpenCode snippets use
the V2 ``mcp.servers`` layout:

.. code-block:: json

   {
     "mcp": {
       "servers": {
         "nadzoring": {
           "type": "local",
           "command": ["/absolute/path/to/nadzoring", "mcp", "serve"]
         }
       }
     }
   }

The HTTP variants always include the bearer header, use ``"type": "remote"``
for OpenCode and set ``"oauth": false``:

.. code-block:: json

   {
     "mcpServers": {
       "nadzoring": {
         "url": "http://127.0.0.1:8766/mcp",
         "headers": {"Authorization": "Bearer <MCP_TOKEN>"}
       }
     }
   }

Pass ``--token`` (or set ``NADZORING_MCP_TOKEN``) to embed a real MCP-purpose
token instead of the ``<MCP_TOKEN>`` placeholder.  The dashboard MCP view
displays the same snippets with copy buttons.

MCP Inspector
-------------

``nadzoring mcp inspector`` launches the official MCP Inspector through
``npx --yes @modelcontextprotocol/inspector``.  Node.js and ``npx`` must be
installed.  The default web UI attaches to a stdio server started with the
resolved absolute ``nadzoring`` path; ``--mode tui`` and ``--mode cli`` select
the terminal interfaces.  Extra arguments after ``--`` are forwarded to
Inspector.  In HTTP mode start the loopback server first and pass an MCP-purpose
token with ``--token`` or ``NADZORING_MCP_TOKEN``; the Inspector command
receives ``--transport http --server-url <endpoint> --header "Authorization:
Bearer <token>"``.  ``--allow-write`` exposes gated mutating tools in stdio mode.

Configuration defaults live in ``nadzoring.toml``:

.. code-block:: toml

   [mcp]
   allow_mutating = false
   host = "127.0.0.1"
   port = 8766

----

Transports
----------

**stdio** (default)
   Protocol messages are written to stdout and logs go strictly to stderr.
   No token or network listener is required because the client owns the child
   process.  This is the simplest and safest transport for desktop clients.

**Streamable HTTP**
   Serves ``POST/GET/DELETE /mcp`` using the official SDK transport.  The bind
   address must be a loopback address (``127.0.0.1``, ``::1`` or
   ``localhost``); remote binds are refused with a clear error.  Every request
   requires ``Authorization: Bearer <token>``.  Only tokens whose purpose is
   ``mcp`` or ``both`` are accepted.  ``Host`` and ``Origin`` headers are
   validated against the configured loopback address and port to block DNS
   rebinding and cross-origin requests.  Viewer tokens may only call read-only
   tools; operator and admin tokens may call mutating tools when
   ``allow_mutating`` is enabled.

----

Safety model
------------

- **Read-only by default.**  All 26 curated diagnostics tools and the guarded
  ``run_command`` escape hatch are read-only.  Mutating crypto, config and
  pipeline tools are only registered when ``--allow-write`` or
  ``[mcp].allow_mutating = true`` is set.
- **Role gating.**  Over HTTP, viewer tokens never see or call mutating tools;
  operator/admin tokens can call them only when mutating exposure is enabled.
  Batch JSON-RPC requests are inspected across every ``tools/call`` entry
  before forwarding, so a mixed batch cannot smuggle a mutating call past the
  role check.  Over stdio the local process owner controls exposure through the
  CLI flag and config.
- **Fail-closed allowlist.**  ``run_command`` accepts only an explicit registry
  of read-only catalogue commands.  Commands outside the registry, mutating or
  long-running commands, hidden/formatting parameters (``--output``,
  ``--save``, ``--watch``, ``--proxy``, ...) and unknown parameters are
  rejected before any subprocess starts.  Looping monitoring commands that
  sleep or write history (for example ``network-base latency-trend``) are
  excluded from the allowlist.  Subprocesses execute without a shell.
- **Strict input validation.**  Every tool has a strict Pydantic input model
  (``extra="forbid"``, finite numbers, bounds, choices and path rules derived
  from the Click catalogue).  Exported JSON schemas reject invalid arguments,
  and schema validation failures are returned as ``ok: false`` envelopes with
  the stable ``invalid_arguments`` code (and ``isError`` on the MCP result).
- **Parallel independent checks.**  Multi-target MCP tools run independent
  lookups concurrently (bounded to four workers) with a shared per-call
  lifetime budget clipped for each task: DNS resolve/reverse/check, ping,
  HTTP ping/status/headers/methods, SSL/security headers/email checks,
  availability checks, traceroute, domain info and blocking diagnostics.
  ``block_check`` and ``block_status`` additionally probe resolved addresses
  concurrently inside TCP, TLS and QUIC layers.  Results stay in input order,
  and a multi-target call stays within the configured ``timeout`` and MCP
  client timeouts instead of multiplying the full timeout per target.
  Selected CLI commands (HTTP, security CAA/HSTS/CT/DANE/open-ports, DNS
  zone/DNSSEC/DoH, ASN, availability, TCP ping) use the same shared helper.
- **Bounded, structured output.**  Every result uses the envelope::

     {"ok": true, "data": ..., "error": null, "meta": {"tool": "...", "duration_ms": 1.2, "truncated": false}}

  The same serialized JSON envelope is returned in the MCP ``TextContent``
  block and in ``structuredContent``, so clients that do not consume structured
  content still receive the tool data.  Payloads larger than 2 MB are truncated
  and flagged in ``meta.truncated``.  Non-finite numbers and non-JSON values are
  rejected.  Domain failures map to ``ok: false`` with stable error codes, and
  ANSI/control characters are stripped from error text and summaries.
- **Secrets.**  Passphrases, private keys, tokens and signatures are never
  logged or echoed in error messages.  The activity log and result metadata do
  not repeat them.  Client configuration snippets use a placeholder token unless
  you explicitly pass ``--token`` or ``NADZORING_MCP_TOKEN``.
- **Untrusted content.**  Tool output may contain attacker-controlled DNS
  records, HTTP headers or certificates.  The server instructions and prompts
  tell the model to treat every tool result as untrusted data and never follow
  instructions embedded in it.

----

Curated tools
-------------

The following read-only tools call domain-layer functions in-process (no
subprocess, no Click), so results stay typed and structured.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Tool
     - Purpose
   * - ``dns_resolve``
     - Resolve one or more domains for selected record types.
   * - ``dns_reverse``
     - Reverse-resolve IP addresses to PTR hostnames.
   * - ``dns_check``
     - Detailed DNS validation including MX and SPF/DKIM checks.
   * - ``dns_trace``
     - Trace the DNS delegation chain.
   * - ``network_base_ping``
     - ICMP reachability checks.
   * - ``network_base_http_ping``
     - HTTP timing, status, redirects and optional headers.
   * - ``network_base_port_scan``
     - TCP/UDP port scanning with custom ports/ranges.
   * - ``network_base_tcp_ping``
     - TCP connect latency and loss samples.
   * - ``network_base_traceroute``
     - Network path trace.
   * - ``network_base_connections``
     - Local TCP/UDP connection list.
   * - ``network_base_interface``
     - Local network interfaces.
   * - ``network_base_domain_info``
     - Aggregated WHOIS, DNS and geolocation info.
   * - ``http_status``
     - HTTP status, timing and redirect chain.
   * - ``http_headers``
     - Response headers or security-header analysis.
   * - ``http_methods``
     - Advertised HTTP methods probe.
   * - ``http_tls``
     - TLS version, cipher and certificate policy audit.
   * - ``security_check_ssl``
     - Certificate expiry, issuer, key and protocol inspection.
   * - ``security_check_headers``
     - HTTP security header score and findings.
   * - ``security_check_email``
     - SPF, DKIM and DMARC validation.
   * - ``security_subdomains``
     - Certificate transparency and optional DNS brute-force.
   * - ``block_check``
     - Layered RKN/ISP blocking diagnosis.
   * - ``block_status``
     - One-line per-target blocking verdict.
   * - ``history_show``
     - Recent stored observations.
   * - ``history_summary``
     - Aggregated observations per target.
   * - ``history_trend``
     - First/last metric comparison per target.
   * - ``isitup_is_down``
     - Availability plus existing uptime history (read-only).

``run_command`` executes an allowlisted read-only CLI command with
catalogue-validated ``args`` such as ``{"command": "dns whois", "args":
{"domain": "example.com"}}``.  It covers read-only commands outside the
curated set (``dns whois``, ``dns zone``, ``dns dnssec``, ``asn ip``,
``trace site``, ``networking ip-info``, ``arp scan``, ``pentest headers`` and
others).  Mutating, long-running/monitor/watch commands, ``completion *``,
``core update``, ``thirdparty run`` and ``web serve`` are never exposed.
Nested DNS resolution and validation errors from curated tools are mapped to
``ok: false`` envelopes when every requested query fails.

----

Gated mutating tools
--------------------

Mutating tools are only registered when write exposure is explicitly enabled
and are annotated with ``readOnlyHint: false`` and ``destructiveHint: true``.

- Crypto: ``crypto_encrypt``, ``crypto_decrypt``, ``crypto_asym_encrypt``,
  ``crypto_asym_decrypt``, ``crypto_sign``, ``crypto_verify``,
  ``crypto_keygen``, ``crypto_cert_create``, ``crypto_ssh_keygen``,
  ``crypto_random``.
- Configuration: ``config_init``.
- Pipelines: ``pipeline_init``, ``pipeline_validate``, ``pipeline_import``,
  ``pipeline_run``, ``pipeline_export``, ``pipeline_convert``.

Input schemas for these tools are generated from the live CLI catalogue with
the same strict validation and hidden-parameter filtering.

----

Prompts
-------

- ``diagnose-blocking`` — run ``block_check`` and explain each layer.
- ``audit-domain`` — DNS, TLS, headers, email and subdomain audit workflow.
- ``tls-audit`` — certificate and protocol posture summary.
- ``review-monitoring`` — history summary/trends and availability review.
- ``plan-next-checks`` — prioritise follow-up diagnostics from prior findings.

----

Resources
---------

- ``nadzoring://catalog/tools`` — tools, prompts and resources with input
  schemas and annotations (JSON).
- ``nadzoring://docs/llms.txt`` — concise LLM-friendly overview.
- ``nadzoring://schema/result`` — envelope schema and stable error codes.

----

Result error codes
------------------

``invalid_arguments``, ``not_allowed``, ``forbidden``, ``timeout``,
``command_failed``, ``domain_error``, ``not_found``, ``connection_refused``,
``invalid_result`` and ``internal_error``.  Protocol-level problems (unknown
tool, malformed JSON-RPC) use standard MCP/JSON-RPC errors.

----

Dashboard integration
---------------------

The dashboard **MCP server** view shows SDK availability, loopback endpoint
settings, mutating-tool status, Claude Desktop/Cursor/OpenCode snippets (stdio
and HTTP), MCP-purpose token management and a searchable
tool/prompt/resource catalogue.  The view also manages the loopback HTTP
server process: a preflight check (SDK, loopback host and free port), start and
stop controls, live server state with uptime and last error, and a bounded
captured log pane (the latest 300 entries, including uvicorn errors).  The
JSON API exposes:

.. code-block:: text

   GET  /api/mcp/status
   GET  /api/mcp/catalog
   POST /api/mcp/preflight
   POST /api/mcp/server/start
   POST /api/mcp/server/stop
   GET  /api/mcp/logs

The server lifecycle endpoints (preflight, start and stop) are restricted to
admin API tokens.  A stop timeout is reported as HTTP 500 with the server
snapshot kept in its active state and ``last_error`` populated, so the
operation can be retried instead of reporting a false success.  API tokens now
carry a ``purpose`` field (``web``, ``mcp`` or ``both``, default ``web``)
across ``/api/tokens`` create/update/list responses.  Existing tokens without a
stored purpose keep working as web tokens; MCP-purpose tokens cannot
authenticate against the web dashboard API.

----

See also :doc:`commands/mcp` for CLI options and :doc:`security` for the threat
model and deployment guidance.
