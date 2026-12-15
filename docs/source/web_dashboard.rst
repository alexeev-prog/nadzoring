Local Web Dashboard
===================

Nadzoring ships a self-contained web dashboard that wraps every CLI command in
a typed browser UI, adds monitoring charts, persistent reports, activity logs,
search and optional authentication. It is built with ``aiohttp`` and a modular
vanilla-JavaScript frontend (no CDN or runtime frontend dependencies).

Start it with::

   nadzoring web serve

By default the server listens only on ``127.0.0.1:8765``. The bind address,
port and storage paths can be set in ``nadzoring.toml`` under ``[web]`` or
overridden with CLI flags (see :doc:`commands/web`).

Views and features
------------------

**Overview** — aggregate counters for commands, groups, pipelines, reports and
activity events; recent run table and duration bars; latency trend chart from
history; observation status mix; and the command-group grid.

**Console** — a searchable command picker plus dynamic forms generated from
Click metadata. Arguments are typed controls:

- flags render as switches;
- choices render as selects or checkbox pills;
- integers and floats use number inputs with bounds, and bounded ranges also
  get a slider;
- paths use monospace inputs; secrets can be revealed;
- repeated options have add/remove rows and variadic arguments use one value
  per line.

Values are validated in the browser and again on the server before the
subprocess is started. Results show status, duration, timeout flag, a table
with row filtering, a JSON view, raw stdout/stderr, copy/download buttons and
a **Generate report** action. Full command help and a parameter reference
table are available from every console form.

**Network monitoring** — a network-focused tab with five layers:

- **Scheduled monitoring charts** — add monitorable network probes such as
  ``network-base http-ping``, ``network-base ping``, ``network-base
  latency-trend``, ``network-base bandwidth-test`` or ``monitor http/tcp/cert``
  to the chart library. The server scheduler runs each enabled probe on its own
  interval (5–3600 seconds), records normalized observations with a widget id,
  and renders per-target latency series. Charts can be dragged or moved with
  arrow buttons, assigned to groups, edited, run immediately, saved as a layout
  and reset to the default ungrouped layout; live chart polling is configurable
  in Settings;
- quick action chips for ping, HTTP ping, traceroute, interfaces, connections,
  DNS leak test, latency trend, port scan, service monitor and generic report;
- grouped tool menu covering continuous network monitors (``monitor
  http/tcp/cert/run/report``, ``monitor alert-webhook``, ``dns monitor``,
  ``security watch-ssl``, ``arp monitor-spoofing``, latency, DNS leak and
  availability checks), network diagnostics (``network-base ping``,
  ``http-ping``, ``traceroute``, ``route``, ``connections``, ``interface``,
  ``port-scan``, ``port-service``, ``bandwidth-test``, ``domain-info``,
  ``host-to-ip``, ``whois``, ``geolocation``, ``detect-service``,
  ``parse-url``) and DNS/HTTP/TLS checks;
- charts and recent network observations refreshed independently of the active
  form, so running a probe updates charts without clearing inputs or results;
- in-place typed form and structured result panel with export actions.

Web runs force JSON output, clamp cycle counts to at least one iteration and
apply bounded timeouts, so no browser request can hang forever. Running
``nadzoring monitor`` without a subcommand prints the CLI monitoring menu and
exits with status zero.

**Pipelines** — persistent sequential chains of commands. Every step is edited
with the same typed forms and supports a custom label, retries (0–5), an
optional per-step timeout, reordering and removal. Pipelines can stop on the
first error or continue, have an optional default timeout, and can be cloned.
Later steps read earlier results with ``{{steps.N.path}}`` templates, where
``N`` is the zero-based step index and fields include ``data``, ``stdout``,
``stderr``, ``exit_code``, ``error`` and ``timed_out``. Example::

   {{steps.0.data.0.ascii}}

Pipeline runs show per-step attempts, timeouts, durations and full structured
results. Pipelines are stored atomically in
``$XDG_STATE_HOME/nadzoring/pipelines.json``; the store supports up to 100
pipelines with at most 50 steps each.

**Export & integrations** — every result panel (console, monitoring, network
monitoring and pipeline steps) has an **Export** control that converts the
result into:

- **Prometheus** text exposition format with command success, duration, exit
  code and timeout gauges, probe latency/success gauges for observation rows,
  and flattened numeric result metrics with identifier labels;
- **Grafana** dashboard JSON (schemaVersion 39) containing stat panels, a
  metrics time-series panel with a ``DS_PROMETHEUS`` datasource variable and a
  Markdown result preview;
- **JSON**, **CSV**, **Markdown** and **YAML**.

The server performs conversion offline, records an ``export`` event in the
activity log, and the browser downloads the generated file. The default export
format is configurable in Dashboard settings.

**Reports** — generate a report from any command that supports formatted
output and ``--save``. Supported formats are ``html``, ``html_table``,
``json``, ``csv`` and ``markdown``. Report files and ``index.json`` are stored
atomically in the configured reports directory. Reports can be previewed
(HTML in a sandboxed frame; text formats in a monospace reader), downloaded
and deleted. Failed commands return a structured error instead of leaving a
partial file behind.

**History** — filter the JSONL observation history by time window, kind and
target, inspect summary/trend tables, filter records and view latency and
status charts.

**Dashboard settings** — a dedicated Settings tab stores preferences on the
server in ``preferences.json`` next to the activity log. Configurable options:

- **Theme** — ``dark`` (default) or ``light``; previewed immediately.
- **Compact density** — tighter padding, table rows and controls.
- **Show charts** — hide or show chart grids across overview/history/monitoring.
- **Default view** — dashboard, network monitoring, console, pipelines,
  reports, history, logs or help; used when no URL hash is present.
- **Auto-refresh** — disabled (default) or 5–300 seconds; refreshes data in
  dashboard, network monitoring, history, logs and reports when the page is
  visible, no dialog is open, no input is focused and no command is running.
- **Result table rows** — 50, 100, 250 or 500 rows for structured results.
- **Default command timeout** — 1–600 seconds used when run/pipeline/report
  requests omit an explicit timeout.
- **Default export format** — preselects JSON, CSV, Markdown, YAML, Prometheus
  or Grafana in result export controls.
- **Monitoring history window** — 1–168 hours shown in monitoring charts and
  observations.
- **Live chart refresh** — disabled or 5–300 seconds polling of monitoring
  charts while the Network monitoring view is open.

Saving validates every field on the server, writes atomically with owner-only
permissions, logs a ``settings`` event, applies appearance changes immediately
and resets to the built-in defaults on request. The settings page highlights
unsaved changes and validates the timeout inline. Theme toggles in the sidebar
persist the theme preference automatically. Scheduled chart definitions and
their layout are stored atomically in ``monitoring_widgets.json`` next to the
activity log with owner-only permissions.

**Activity log** — the dashboard's work log. Command runs, pipeline changes and
runs, report generation/deletion, login successes/failures and logouts are
written to ``web-events.jsonl`` with severity, message and structured details.
Sensitive keys (password, secret, token, CSRF, cookie, session, TOTP) are
redacted recursively. The view filters by level, event and limit, and entries
are ordered newest first. The log rotates to ``web-events.jsonl.1`` when it
grows beyond 2 MB.

**Help** — in-app guide covering typed arguments, monitoring, pipelines,
reports, security, keyboard shortcuts and a searchable command reference.

**Search** — the console picker has group filtering and text search; the help
command reference, result tables and history records are filterable; and the
global command palette (**Ctrl/⌘ + K**) jumps to any view or searches every
catalog command. Other shortcuts: **Ctrl/⌘ + Enter** runs the active console or
monitoring form, **?** opens help and **Esc** closes dialogs.

**Responsive navigation** — below 1024 px the sidebar becomes an off-canvas
drawer toggled by the topbar burger button, with a close button inside the
drawer, backdrop click-to-close, Escape handling, body scroll locking and
automatic closing after navigating. Modals become bottom sheets on narrow
screens, forms collapse to one column, tables scroll horizontally and the
active route highlights in the mobile drawer.

Prometheus metrics & deployment
-------------------------------

``GET /metrics`` exposes dashboard, run, observation and monitoring widget
metrics in Prometheus exposition format for scraping by Prometheus or
compatible agents. Protect it with ``[web].metrics_token`` or
``NADZORING_METRICS_TOKEN`` / ``NADZORING_METRICS_TOKEN_FILE``. Ready-to-use
Docker, Compose, Nginx, Prometheus, Grafana, Kubernetes and systemd assets are
in ``deploy/``; see :doc:`deployment` for the complete guide.

Appearance
----------

The dashboard uses a neutral graphite palette with a monochrome accent, a
dedicated dark theme (default) and a light theme. The theme choice is stored
in browser storage; CSS transitions, subtle view/modal/toast animations and a
``prefers-reduced-motion`` fallback keep interaction responsive. Charts are
rendered locally as dependency-free SVG elements.

Running and configuration
-------------------------

All startup settings can live in ``nadzoring.toml``::

   [web]
   host = "127.0.0.1"
   port = 8765
   # auth_file = "~/.config/nadzoring/web_auth.json"
   # reports_dir = "~/.local/state/nadzoring/reports"
   # log_file = "~/.local/state/nadzoring/web-events.jsonl"
   session_hours = 24.0
   cookie_secure = false

CLI flags always override the file::

   nadzoring web serve \
     --host 127.0.0.1 --port 8765 \
     --auth-file ~/.config/nadzoring/web_auth.json \
     --reports-dir ~/.local/state/nadzoring/reports \
     --log-file ~/.local/state/nadzoring/web-events.jsonl \
     --session-hours 12 \
     --cookie-secure

Default storage locations follow the XDG base directories:

- dashboard preferences: ``$XDG_STATE_HOME/nadzoring/preferences.json``;
- monitoring chart widgets/layout: ``$XDG_STATE_HOME/nadzoring/monitoring_widgets.json``;
- pipelines: ``$XDG_STATE_HOME/nadzoring/pipelines.json``;
- reports: ``$XDG_STATE_HOME/nadzoring/reports/``;
- activity log: ``$XDG_STATE_HOME/nadzoring/web-events.jsonl``;
- observation history: ``$XDG_STATE_HOME/nadzoring/history.jsonl``;
- authentication store: ``$XDG_CONFIG_HOME/nadzoring/web_auth.json``.

Authentication: password and TOTP
---------------------------------

The dashboard is optional to protect. When an auth-store file exists at
startup, the server latches authentication as required and fails closed if the
store is later corrupted or removed. If no store existed at startup, the
dashboard runs in local mode and creating a store later requires a server
restart.

Create a password and TOTP credential store::

   nadzoring web auth setup
   # or non-interactively for provisioning:
   printf '%s\n' "$PASSWORD" | nadzoring web auth setup --password-stdin

The command prompts for a password twice (8–1024 characters) and prints the
generated TOTP secret plus an ``otpauth://totp/Nadzoring:...`` provisioning URI.
Add the secret to an authenticator app, then log in with username, password
and the six-digit code. Useful options: ``--username``, ``--auth-file``,
``--force`` (overwrite), and ``--no-totp`` (password-only mode). Check the
store at any time::

   nadzoring web auth status

Security properties:

- passwords are stored as scrypt hashes with random salts (owner-only file
  permissions ``0600``);
- TOTP follows RFC 6238 (HMAC-SHA1, 6 digits, 30-second step) with a ±1 step
  verification window;
- sessions are random server-side tokens with ``HttpOnly``,
  ``SameSite=Strict`` cookies and a configurable lifetime; set
  ``cookie_secure = true`` or ``--cookie-secure`` behind HTTPS;
- every state-changing request requires the session CSRF token in the
  ``X-CSRF-Token`` header, a JSON ``Content-Type``, and same-origin ``Origin``
  / Fetch Metadata checks;
- query parameters are length-limited and validated (history window, log
  limit/level/event); login credentials have explicit upper bounds;
- failed logins are rate-limited per client address (five failures per 60
  seconds, then HTTP 429 with ``Retry-After``);
- login responses do not distinguish wrong usernames, passwords or TOTP codes;
- unauthenticated API requests receive HTTP 401, and a corrupt or missing
  auth store returns HTTP 503 rather than opening access.

Remote access and deployment
----------------------------

The dashboard can execute local commands with the privileges of the service
user. Treat it as a local admin panel:

1. Run the dashboard as a dedicated, unprivileged service user (never root).
2. Keep the default loopback bind and put HTTPS in front with Caddy, nginx or
   another reverse proxy.
3. Configure authentication and enable ``--cookie-secure`` / HSTS.
4. Restrict filesystem permissions on the auth store, state directory and
   reports; back up ``web_auth.json`` securely if needed.
5. Monitor ``web-events.jsonl`` and set log rotation at the system level.

Remote binding is refused unless ``--allow-remote`` is given. It also requires
a valid authentication store; ``--insecure-remote`` explicitly overrides the
auth requirement and should only be used on an isolated trusted network.
Plain HTTP must not be exposed beyond loopback.

Example Caddy reverse proxy with automatic TLS::

   dashboard.example.com {
       reverse_proxy 127.0.0.1:8765
       header {
           Strict-Transport-Security "max-age=31536000; includeSubDomains"
           X-Content-Type-Options nosniff
           X-Frame-Options DENY
       }
   }

Example nginx location::

   server {
       listen 443 ssl http2;
       server_name dashboard.example.com;
       ssl_certificate     /etc/letsencrypt/live/dashboard.example.com/fullchain.pem;
       ssl_certificate_key /etc/letsencrypt/live/dashboard.example.com/privkey.pem;

       location / {
           proxy_pass http://127.0.0.1:8765;
           proxy_set_header Host $host;
           proxy_set_header X-Forwarded-Proto https;
           proxy_set_header X-Forwarded-For $remote_addr;
       }
   }

Example systemd unit (adjust paths and user)::

   [Unit]
   Description=Nadzoring local web dashboard
   After=network-online.target

   [Service]
   User=nadzoring
   Group=nadzoring
   WorkingDirectory=/opt/nadzoring
   ExecStart=/opt/nadzoring/.venv/bin/nadzoring web serve \
       --host 127.0.0.1 --port 8765 --cookie-secure
   Restart=on-failure
   NoNewPrivileges=true
   PrivateTmp=true
   ProtectSystem=strict
   ReadWritePaths=/var/lib/nadzoring /home/nadzoring/.config/nadzoring
   Environment=XDG_STATE_HOME=/var/lib/nadzoring/state
   Environment=XDG_CONFIG_HOME=/home/nadzoring/.config
   Environment=NADZORING_CONFIG=/home/nadzoring/.config/nadzoring/nadzoring.toml

   [Install]
   WantedBy=multi-user.target

When using a proxy, remember that per-IP login limiting sees the proxy address;
add rate limiting at the proxy as well if the service is exposed to multiple
users.

Security model and headers
--------------------------

- The dashboard binds loopback by default; remote binds require ``--allow-remote``
  plus authentication (or explicit ``--insecure-remote``).
- Commands run in isolated subprocesses without a shell. Arguments are built
  from validated catalog metadata; unknown parameters, wrong types, missing
  required values and out-of-range numbers are rejected with HTTP 400 before
  execution. Output is bounded to 2 MB and timeouts are clamped to 1–600 s;
  timed-out process groups are killed.
- Long-running loops are clamped to at least one cycle and ``--watch`` is
  ignored by web runs.
- Responses carry ``Content-Security-Policy`` (self-only scripts/connect and
  fonts, inline styles allowed for the SPA, no framing), ``X-Content-Type-Options``,
  ``X-Frame-Options``, ``Referrer-Policy``, ``X-Robots-Tag``,
  ``X-Permitted-Cross-Domain-Policies``, ``Permissions-Policy``,
  ``Cross-Origin-Opener-Policy``, ``Cross-Origin-Resource-Policy`` and
  ``Cache-Control: no-store`` for HTML/API. The ``Server`` header is set to
  ``Nadzoring`` instead of exposing runtime versions. HSTS is added when secure
  cookies are enabled. Downloaded HTML reports are served with a sandboxing CSP.
- Unsafe requests reject cross-origin ``Origin``/``Sec-Fetch-Site`` values and
  non-JSON bodies. Widget commands are limited to monitorable network probes;
  log/history/CSV paths and webhook targets are stripped or rejected from
  scheduled widgets.
- Request bodies are limited to 1 MB; report HTML preview uses a sandboxed
  iframe.
- State files (pipelines, report index, auth store, preferences and monitoring
  widgets) are written atomically with fsync and rename; preferences and widget
  files use owner-only ``0600`` permissions.

HTTP API
--------

The dashboard exposes a JSON API under ``/api``. It is consumed by the UI and
can be scripted. Authentication, when enabled, requires the session cookie and
a CSRF header on unsafe methods (login/status/health are public)::

   curl -s -c cookies.txt -X POST http://127.0.0.1:8765/api/auth/login \
     -H 'Content-Type: application/json' \
     -d '{"username":"admin","password":"...","totp":"123456"}'
   curl -s -b cookies.txt -X POST http://127.0.0.1:8765/api/run \
     -H 'Content-Type: application/json' \
     -H "X-CSRF-Token: $CSRF" \
     -d '{"command":"dns idn","values":{"names":["пример.рф"]}}'

.. list-table::
   :header-rows: 1
   :widths: 28 14 58

   * - Endpoint
     - Method(s)
     - Purpose
   * - ``/api/health``
     - GET
     - Version and liveness (public).
   * - ``/metrics``
     - GET
     - Prometheus exposition metrics for dashboard counters, runs, history
       summaries and monitoring widgets; optional bearer token when
       ``metrics_token``/``NADZORING_METRICS_TOKEN`` is configured, or session
       auth when enabled without a token.
   * - ``/api/auth/status``
     - GET
     - Auth requirement, session state, TOTP flag and CSRF token (public).
   * - ``/api/auth/login``
     - POST
     - Login with username, password and optional TOTP; sets session cookie.
   * - ``/api/auth/logout``
     - POST
     - Destroy session and clear cookie (CSRF required).
   * - ``/api/commands``
     - GET
     - Full command catalog with typed parameters, report metadata,
       ``export_formats`` and ``monitorable_commands``.
   * - ``/api/overview``
     - GET
     - Dashboard counters, recent runs, chart series, history and logs count.
   * - ``/api/history``
     - GET
     - Filtered history (``hours``, ``kind``, ``target``), summary, trend,
       status counts and chart series.
   * - ``/api/logs``
     - GET
     - Activity events with ``limit``, ``level`` and ``event`` filters.
   * - ``/api/run``
     - POST
     - Execute one command; body ``{"command", "values", "timeout"}``.
   * - ``/api/settings``
     - GET, PUT
     - Read preferences/defaults or validate and persist partial/full updates.
   * - ``/api/export``
     - POST
     - Convert a result; body ``{"format", "result"}`` returns ``filename``,
       ``content_type`` and ``content`` for Prometheus, Grafana, JSON, CSV,
       Markdown or YAML.
   * - ``/api/monitoring/widgets``
     - GET, POST
     - List monitoring chart widgets with series/runtime or create a scheduled
       chart probe (``command``, ``values``, ``title``, ``interval_seconds``,
       ``group``, ``enabled``); optional ``?hours=`` window.
   * - ``/api/monitoring/widgets/{id}``
     - PUT, DELETE
     - Update widget fields or remove a chart.
   * - ``/api/monitoring/widgets/{id}/run``
     - POST
     - Run one chart probe immediately and record its observations.
   * - ``/api/monitoring/layout``
     - POST
     - Save chart order and groups; body
       ``{"widgets": [{"id": "...", "group": "..."}]}``.
   * - ``/api/monitoring/reset``
     - POST
     - Reset chart grouping/order to ``General`` and alphabetical titles.
   * - ``/api/pipelines``
     - GET, POST
     - List or create pipelines.
   * - ``/api/pipelines/{id}``
     - PUT, DELETE
     - Update or delete a pipeline.
   * - ``/api/pipelines/{id}/run``
     - POST
     - Execute a stored pipeline with optional ``timeout``.
   * - ``/api/reports``
     - GET, POST
     - List or generate reports (command, values, format, title, timeout).
   * - ``/api/reports/{id}``
     - DELETE
     - Delete a report and its file.
   * - ``/api/reports/{id}/download``
     - GET
     - Download a report; ``?inline=1`` previews it in the browser.

Error responses use ``{"error": "..."}``; validation errors return 400,
authentication 401, CSRF 403, missing resources 404, report generation failures
422 and rate limiting 429.

Troubleshooting
---------------

- **The page loads but API calls return 401** — authentication is enabled;
  sign in, or restart the server after updating/removing ``web_auth.json``.
- **Remote bind is refused** — configure authentication with
  ``nadzoring web auth setup`` and pass ``--allow-remote``, or use loopback with
  a reverse proxy.
- **Reports are missing after a failed command** — no partial artifact is
  stored; inspect the command result and ``/api/logs`` for the failure detail.
- **A monitoring command looks stuck** — web runs clamp cycles and enforce the
  command timeout; lower the form's ``timeout`` value for slow networks.
- **Styles or scripts look stale** — hard-refresh the browser; static assets
  are versioned by query string in ``index.html``.