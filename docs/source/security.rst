Security and Hardening Guide
============================

This guide describes Nadzoring's security model, the controls built into the
CLI and dashboard, and the operational steps required to run the web dashboard
safely. It covers the threat model, authentication and sessions, API tokens,
encryption at rest, command execution boundaries, audit logging, the OWASP 2026
self-audit, backups and incident response.

For deployment recipes see :doc:`deployment`; for the cryptographic toolkit
see :doc:`cryptography`; for dashboard UI/API details see
:doc:`web_dashboard`; for the optional Rust acceleration and its
fallback/mutation checks see :doc:`rust_native`.

----

Threat model and trust boundaries
---------------------------------

Nadzoring runs diagnostics and executes catalogued CLI commands. Its web
dashboard is effectively a **local admin panel**: anyone who can call it with
administrator access can execute the configured network commands with the
service user's privileges.

Trust boundaries:

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Boundary
     - Security expectation
   * - Internet / untrusted client -> reverse proxy
     - Terminate TLS, restrict access, apply request/rate limits. Never expose
       the dashboard directly over plain HTTP beyond loopback.
   * - Reverse proxy -> dashboard
     - Keep on loopback or private network. Dashboard validates same-origin
       origin/Fetch Metadata and JSON content type.
   * - Dashboard process -> OS/network
     - Runs as an unprivileged service user; commands execute without a shell
       in isolated subprocesses with bounded time, output and validated argv.
   * - Operator -> dashboard state
     - State and credential files use XDG directories and owner-only
       permissions for sensitive stores; backups must protect secrets.
   * - Browser -> dashboard API
     - Session cookies are ``HttpOnly``/``SameSite=Strict`` (optionally
       ``Secure``), unsafe requests require a CSRF token and same-origin checks.
   * - External targets
     - Only perform active checks against systems you own or are authorised to
       test. The CLI does not modify routing, DNS or firewall settings.

**Non-goals:** the dashboard is not a multi-tenant public SaaS, not a remote
shell, and does not provide circumvention of network blocks. The ``block`` /
``rkn`` commands are read-only diagnostics; registry data from the community
mirror is non-official and a timeout is not proof of blocking.

----

Authentication and access control
---------------------------------

### Creating a dashboard user

The dashboard credential store holds one user (username, scrypt password hash,
optional TOTP secret) in ``$XDG_CONFIG_HOME/nadzoring/web_auth.json`` (mode
``0600``). Create it before starting a protected server:

.. code-block:: bash

   nadzoring web auth setup --username admin
   # password-only alternative:
   nadzoring web auth setup --username admin --no-totp
   # non-interactive provisioning:
   printf '%s\n' "$PASSWORD" | nadzoring web auth setup --username admin --password-stdin
   # rotate / overwrite:
   nadzoring web auth setup --username admin --force
   nadzoring web auth status

The setup command prompts for a password twice (8–1024 characters), prints the
TOTP secret and ``otpauth://totp/Nadzoring:...`` provisioning URI once, and
writes the file atomically. Treat the secret and password as credentials.

### Login behaviour

- The login screen appears **only when a valid user exists**. With no store (or
  ``--debug``) the dashboard runs in local mode. A corrupt store fails closed
  and shows an initialization error rather than an unusable login form. Adding
  or replacing a store requires a server restart because auth state is latched
  at startup.
- Sessions are random server-side tokens stored in an in-memory table (up to
  100 sessions) with configurable lifetime (``session_hours``, default 24 h).
  Cookies use ``HttpOnly``, ``SameSite=Strict`` and ``Secure`` when
  ``cookie_secure``/``--cookie-secure`` is enabled.
- Failed logins are rate-limited per client address: 5 failures per 60 seconds,
  then HTTP 429 with ``Retry-After``. Login responses do not distinguish wrong
  username, password or TOTP code.
- Login, login failures and logout are written to the audit log with secrets
  redacted.
- Unauthenticated API requests receive 401. A corrupt or missing credential
  store after authentication was latched returns 503 rather than opening
  access.

### TOTP

TOTP follows RFC 6238 (HMAC-SHA1, 6 digits, 30-second step) with a ±1 step
verification window. The secret is base32 and can be imported from the
provisioning URI. Username matching is constant-time and Unicode-safe; codes
must be ASCII six-digit strings.

### Development mode

``nadzoring web serve --debug`` disables authentication even if a credential
store exists and prints a debug-mode banner. It is intended for local
development on loopback; a non-loopback bind with ``--debug`` is refused unless
``--insecure-remote`` is also passed. Never use debug mode in production.

### Remote binding rules

- Default bind is loopback ``127.0.0.1:8765``.
- A non-loopback bind requires ``--allow-remote`` and a valid authentication
  store. ``--insecure-remote`` explicitly overrides the auth requirement
  (unsafe; isolated trusted networks only).
- Keep the service behind a TLS reverse proxy (Nginx/Caddy) and enable
  ``--cookie-secure``/HSTS.

----

Sessions, CSRF and request hardening
------------------------------------

- **CSRF:** every state-changing request (POST/PUT/PATCH/DELETE) requires the
  session CSRF token in the ``X-CSRF-Token`` header and a JSON content type.
  ``Origin``/``Sec-Fetch-Site`` checks reject cross-origin requests.
- **CSRF for API tokens:** bearer-token requests use scoped roles instead of a
  browser session and do not require a CSRF header.
- **Request limits:** JSON bodies are limited to 1 MB, nesting depth to 32
  levels, total JSON nodes to 50,000, and non-finite numbers (NaN/Infinity) are
  rejected. Oversized requests return 413; malformed/deep/oversized payloads
  return 400 before handlers run. Query parameters have explicit length bounds.
- **Security headers:** every response gets a strict CSP (self-only scripts and
  connections, inline styles only for the SPA, no framing, ``worker-src
  'none'``), ``X-Content-Type-Options: nosniff``, ``X-Frame-Options: DENY``,
  ``Referrer-Policy: no-referrer``, ``X-Robots-Tag``, ``Permissions-Policy``,
  COOP/CORP, ``X-DNS-Prefetch-Control: off``, ``Origin-Agent-Cluster`` and
  ``Cache-Control: no-store`` for HTML/API. The ``Server`` header is
  ``Nadzoring``. ``crypto_mode`` adds COEP ``require-corp`` and strict no-store.
  HSTS is emitted when secure cookies are enabled.
- **Logout:** destroys the session server-side and sends
  ``Clear-Site-Data: "cache", "cookies", "storage"``.
- **Metrics:** ``/metrics`` can require a bearer token via
  ``[web].metrics_token``, ``NADZORING_METRICS_TOKEN`` or
  ``NADZORING_METRICS_TOKEN_FILE``; otherwise dashboard session auth applies
  when enabled. Use a long random token and separate secret storage.

----

API tokens and roles
--------------------

The Automation view manages scoped bearer tokens for automation:

.. code-block:: text

   GET/POST /api/tokens
   PUT/DELETE /api/tokens/{id}

- Roles: ``admin`` (full access), ``operator`` (read plus run and
  non-administrative writes), ``viewer`` (read-only). Administrative settings
  paths (settings, tokens, backup, notifications, third-party config, retention
  and crypto administration) require ``admin``.
- Plaintext tokens start with ``nz_`` and are shown **once** at creation; only
  a SHA-256 hash and short prefix are stored in ``api_tokens.json`` (mode
  ``0600``). Tokens can expire (1–3650 days), be disabled/renamed or revoked.
- Send them as ``Authorization: Bearer <token>``. Invalid, expired, disabled or
  revoked tokens receive 401; insufficient role receives 403.
- Token limits: up to 100 tokens; names up to 64 printable characters.
- Tokens also carry a ``purpose`` (``web``, ``mcp`` or ``both``; default
  ``web``). The web dashboard API accepts only ``web``/``both`` tokens, while
  the MCP HTTP transport accepts only ``mcp``/``both`` tokens. Legacy records
  without ``purpose`` remain valid web tokens.

----

MCP server security
-------------------

The optional ``nadzoring[mcp]`` extra exposes diagnostics through the Model
Context Protocol.  Its controls mirror the dashboard's trust model:

- **Optional lazy dependency:** importing ``nadzoring`` and running non-MCP
  commands never imports the MCP SDK.  Missing extras fail with an actionable
  install message.
- **Loopback-only HTTP:** stdio is the default transport; Streamable HTTP
  refuses non-loopback bind hosts and validates ``Host`` and ``Origin`` headers
  against the configured loopback address and port to block DNS rebinding and
  cross-origin requests.
- **Mandatory MCP-purpose bearer tokens:** every HTTP request requires
  ``Authorization: Bearer <token>`` for a token whose purpose includes ``mcp``.
  Web-only tokens are rejected.  Viewer tokens are restricted to read-only
  tools and cannot see or invoke mutating tools; operator/admin tokens may call
  mutating tools only when ``--allow-write`` or ``[mcp].allow_mutating = true``
  is active.  Every ``tools/call`` entry in a JSON-RPC batch is checked before
  forwarding, preventing mixed-batch role bypasses.
- **Read-only default and allowlist:** 26 curated tools call domain functions
  in-process.  ``run_command`` is fail-closed: only an explicit allowlist of
  read-only CLI commands is permitted, mutating/long-running/watch commands
  (including looping monitoring commands such as ``network-base
  latency-trend``) are rejected, and hidden/formatting parameters are refused
  before execution.  Subprocesses run without a shell and with bounded
  timeouts/output.
- **Strict schemas and bounded envelopes:** Pydantic models forbid extra
  arguments, enforce finite numbers, bounds, choices and path rules, and any
  schema validation failure is converted to an ``invalid_arguments`` envelope
  rather than an unstructured error.  Results are validated JSON-safe envelopes
  bounded to 2 MB with ``meta.truncated``.  Both ``structuredContent`` and the
  serialized JSON in ``TextContent`` carry the envelope, so clients without
  structured-content support still receive data.  Error text and summaries are
  stripped of ANSI/control characters.  Secrets such as passphrases, private
  keys and signatures are never logged or echoed.
- **Untrusted output:** server instructions and workflow prompts warn models to
  treat DNS, HTTP, certificate and page output as untrusted data.
- **Dashboard integration:** the MCP view shows SDK availability, loopback
  settings, client snippets with absolute local executable paths, copyable MCP
  Inspector commands, MCP-purpose token management and the tool catalogue.
  Snippets use a placeholder token by default; ``nadzoring mcp config --token``
  or ``NADZORING_MCP_TOKEN`` explicitly embeds a real token, and HTTP snippets
  always carry the bearer header.  The dashboard-managed HTTP server exposes
  preflight/start/stop/log endpoints that require admin API tokens, validates
  loopback hosts/ports, captures bounded logs, and honours the dashboard's
  loaded configuration source.

----

Encryption at rest
------------------

Dashboard settings can enable ``encrypt_pipelines`` and ``encrypt_results``.
When enabled, pipeline definitions, version snapshots, run records, artifacts
and saved command results are stored as AES-256-GCM envelopes with
purpose-specific associated data (AAD), so ciphertext cannot be swapped between
stores.

- Key: 32 random bytes stored in ``storage.key`` next to state files, mode
  ``0600``; symlinks are refused and over-permissive modes are tightened with
  a warning.
- Existing plaintext files remain readable and are encrypted on the next save;
  decryption failures return a generic JSON 500 without leaking key material.
- Back up ``storage.key`` separately and protect it. Loss means encrypted data
  cannot be recovered.
- The backup export decrypts artifacts and restores re-encrypt to the saved
  preference; backup bundles themselves should be stored encrypted and
  access-controlled.
- Web credentials use scrypt hashes; TOTP secrets are stored in the 0600 auth
  file and never returned by status APIs.

----

Command execution safety
------------------------

- Commands are resolved from the CLI catalog built from Click metadata. Web
  runs validate parameters (types, choices, ranges, required values, unknown
  keys) before execution and return HTTP 400 on invalid input.
- Subprocesses use argv lists with ``shell=True`` never used, fixed executable
  ``python -m nadzoring``, bounded output (2 MB), timeouts clamped to 1–600 s
  and process-group killing on timeout.
- Long-running loops are clamped to at least one cycle and ``--watch`` is
  ignored for web runs.
- Scheduled monitoring widgets are restricted to monitorable network probes;
  log/history/CSV paths and webhook targets are stripped or rejected from
  scheduled widgets.
- ``thirdparty`` tools run directly as configured binaries without a shell,
  with allow/block argument policies, presets and per-tool timeouts. Validate
  custom tool definitions; do not allow arbitrary root commands to
  unauthenticated users.
- The OWASP self-audit scans the installed package for shell usage, CSRF/role
  checks, safe condition parsing, bounded JSON and atomic writes; missing
  source files fail closed.

----

Audit logging and redaction
---------------------------

Dashboard and CLI activity is recorded in ``$XDG_STATE_HOME/nadzoring/web-events.jsonl``
(JSON Lines). Events cover command runs, monitoring widget create/run/errors,
pipeline create/update/run/errors, reports, exports, settings changes,
logins/login failures/logouts, security audits and alert actions. Each record
has a timestamp, level, event type, message and structured data.

- Sensitive keys (password, secret, token, CSRF, cookie, session, TOTP, etc.)
  are redacted recursively before writing. Private key PEM blocks are redacted
  in pipeline logs/results. Telegram bot tokens are masked in API responses,
  stores and backups.
- Logs rotate to ``web-events.jsonl.1`` at 2 MB. For long-term retention use
  system log rotation and protect file permissions.
- Reports, artifacts and saved results can contain network data; treat them as
  potentially sensitive and include them in access review/backup policy.

----

OWASP 2026 self-audit
---------------------

``nadzoring security owasp`` (and the dashboard OWASP view,
``GET /api/security/owasp``, ``GET /api/security/owasp/export``) audits the
installed package and runtime against three tracks:

- **OWASP Top 10:2025** web categories (the 2026 audit-cycle alias is
  ``OWASP_TOP10_2026``);
- **OWASP GenAI LLM Top 10:2026**;
- **OWASP Top 10 for Agentic Applications 2026**.

It combines static source controls (role/CSRF middleware, scrypt/TOTP auth,
AES-256-GCM envelopes, TLS floor, safe YAML/conditions, shell-free
subprocesses, bounded JSON/timeouts, atomic writes, backup/pipeline validation,
redacted logs, fixed notification endpoint, lockfile/vector-store review) with
runtime checks (authentication enabled, TOTP, Secure cookies, strict
``crypto_mode``, encryption at rest). Reports include category scores,
severity/risk levels, top findings and deduplicated recommendations.

Use in CI::

   nadzoring security owasp --path . --strict -o json --save owasp-report.json
   nadzoring security owasp --framework web -o markdown --save owasp.md

``--strict`` exits non-zero on failed controls; warnings alone do not fail.
Runtime warnings should be resolved for production (enable auth/TOTP/secure
cookies, consider encryption at rest).

----

Secrets, backups and recovery
-----------------------------

What to protect:

- ``web_auth.json`` (password hash + TOTP secret) — ``0600``; rotating it
  invalidates future logins but existing sessions live until expiry.
- ``storage.key`` — required to decrypt at-rest encrypted data; keep separate
  from encrypted state backups.
- API token store ``api_tokens.json`` (hashes only; plaintext is unrecoverable
  — issue a new token if lost).
- Notification config with Telegram token, alerts, pipelines, results,
  artifacts and event logs.

Backup and restore:

.. code-block:: bash

   # Dashboard UI: Automation -> Backup -> Export (complete JSON bundle)
   # API:
   curl -s -b cookies.txt -H "X-CSRF-Token: $CSRF" \
     http://127.0.0.1:8765/api/backup/export -o nadzoring-backup.json
   curl -s -b cookies.txt -X POST -H "X-CSRF-Token: $CSRF" \
     -H 'Content-Type: application/json' \
     --data-binary @nadzoring-backup.json \
     http://127.0.0.1:8765/api/backup/import

Import validates every section and size limit before atomically replacing live
state. Back up the state directory and config, keep auth/storage keys separate
and encrypted, and test restores in a disposable environment.

----

Production hardening checklist
------------------------------

1. Run the dashboard as a dedicated unprivileged user (never root); restrict
   filesystem permissions on state/config/report directories.
2. Keep loopback bind and terminate TLS with Nginx/Caddy (TLS 1.2/1.3, HSTS,
   X-Frame-Options, nosniff, proxy timeouts, ``client_max_body_size 1m``).
3. Create a strong dashboard user with TOTP; enable ``--cookie-secure``; never
   use ``--debug`` or ``--insecure-remote`` in production.
4. Set a long random metrics bearer token via ``NADZORING_METRICS_TOKEN_FILE``
   and restrict ``/metrics`` access at the proxy/network layer.
5. Enable encryption at rest when storing sensitive pipelines/results; back up
   ``storage.key`` separately; set retention limits and prune.
6. Review ``web-events.jsonl``; configure system rotation and monitoring of
   failed logins, 5xx errors and anomalous API token use.
7. Run ``nadzoring security owasp --strict`` in CI and periodically in
   production; fix failed controls and review runtime warnings.
8. Keep dependencies updated (``uv.lock`` and package pins), validate custom
   ``thirdparty`` tools, and limit network capabilities (``NET_RAW`` only if
   ICMP/ARP features are needed).
9. Restrict Kubernetes/Compose networks, ports and secrets; use read-only root
   filesystems, non-root UID, seccomp and network policies as shown in
   ``deploy/``.
10. Define incident response: revoke/rotate API tokens and user passwords, stop
    the service, preserve logs/artifacts, assess affected credentials and
    restore from a verified clean backup.

----

Reporting vulnerabilities
-------------------------

Follow the process in ``SECURITY.md``: report privately through the documented
channel rather than opening a public issue with exploit details. Include the
affected version, environment, impact, reproduction steps and a proposed fix.
Do not include real secrets or personal data in reports.
