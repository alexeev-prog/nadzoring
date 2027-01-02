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

**Console** — a searchable command picker with **All / Favorites / Recent**
tabs, persistent favorites and the last 50 executed commands with their values
(restore a recent command with one click or clear the history from the Recent
tab). Dynamic forms are generated from Click metadata. Arguments are typed
controls:

- flags render as switches;
- choices render as selects or checkbox pills;
- integers and floats use number inputs with bounds, and bounded ranges also
  get a slider;
- paths use monospace inputs; secrets can be revealed;
- repeated options have add/remove rows and variadic arguments accept one value
  per line or whitespace-separated values (both the browser and server split
  them into tokens).

Values are validated in the browser and again on the server before the
subprocess is started. Every console form and pipeline step has a **Runtime**
selector — **Auto** (Rust when the optional ``nadzoring-native`` extension is
installed, otherwise Python), **Rust native** (requires the extension; the
form warns and the server returns a clear failure if it is missing) or
**Python** (forces pure-Python helpers). The selected runtime is sent as
``runtime`` in ``POST /api/run`` and shown in copied CLI commands as
``nadzoring --runtime <mode> ...``. Results show status, duration, timeout
flag, a table with text search and per-column filtering, a JSON view, raw
stdout/stderr, **Copy CLI** / copy JSON / download buttons, **Save encrypted**,
export controls and a **Generate report** action. Runs executed with encryption enabled expose
an ``encrypted_result_id`` and show an encryption badge/toast. The **Saved
encrypted results** panel below the console lists encrypted command results
stored on the server, fetches and displays decrypted payloads on demand,
supports delete/refresh and a command filter (``GET /api/results?command=...``).
The console header contains an **Encrypt result** switch (off by default) that
toggles ``encrypt_results`` and sends a per-request ``encrypt`` boolean to
``POST /api/run``, overriding automatic result storage for that run. All
dashboard dropdowns use site-styled, keyboard-accessible custom menus; malformed
variadic tokens and ``http-ping`` URL errors are reported without crashing the
command. Table
column widths can be dragged directly on column borders (also with arrow
keys/Home on the resize handle and double-click to reset) and are remembered in
`ui_state`. Full command help and a parameter reference table are available
from every console form.

**Header workspace tabs** — every opened view is represented as a tab in the
dashboard header bar, with up to eight pinned tabs. Use the **+** button to
open the tab picker and add any view, click a tab to switch, click its × to
close it, or use the tab manager to close selected tabs, all other tabs or
all tabs. Views can open as a **preview tab** that replaces an untouched
preview tab instead of growing the strip; interacting with the view promotes
it to a pinned tab. Open tabs and the preview state are persisted in
``ui_state`` and honour the **Header tab bar** setting. A single collapse button in the header controls
the sidebar (collapse/expand on desktop, drawer on mobile) with animated
transitions and cascading navigation/view motion.

**Cryptography** — a dedicated view with tabbed sections, a visual workflow
graph and a secret-free preview:

- **Workflow** — run an Alice → Bob hybrid cryptography scenario
  (RSA-2048 OAEP + AES-256-GCM encryption and Ed25519 signing/verification).
  Participant names are randomly generated from a built-in pool (Alice, Bob,
  Carol, Dave, Eve, …), can be edited or re-randomized with one click, and a
  message is encrypted, signed, decrypted and verified in memory. **Saved
  scenarios** can be created, loaded, edited and deleted; they persist in
  dashboard UI state. Results show participant cards with public-key
  fingerprints, an SVG **workflow graph** with sender/recipient lanes,
  colour-coded nodes, edge labels and animated flow, a **step timing chart**
  with grid lines, and a resizable **data preview** panel (message,
  ciphertext preview/length, decrypted text, signature preview, verification
  badge and hash algorithm). Graph, chart, preview and role labels follow the
  dashboard language (English or Russian) selected in Settings. Private keys
  are discarded and never returned by the API, stored in events or included
  in exported JSON. The OAEP hash algorithm (SHA-256/384/512) is selectable.
- **Symmetric** — authenticated encryption and decryption
  (`aes-256-gcm` or `chacha20-poly1305`) with a scrypt-derived key.
- **Keys & certificates** — generate RSA/EC/Ed25519/Ed448 key pairs, create
  self-signed certificates with SANs and validity days, inspect PEM/DER
  certificates against the dashboard cryptographic policy with optional
  hostname matching, and encrypt/decrypt text or `nzasym:v1:` tokens with
  RSA-OAEP + AES-256-GCM.
- **Sign & verify** — sign text with a private key and verify a signature with
  a public key.
- **SSH & random** — generate OpenSSH key pairs, compute SHA256 public-key
  fingerprints and generate CSPRNG bytes in hex or base64.
- **Pipelines** — cryptographic pipeline templates (`crypto-handshake` for key
  material, certificate, hashing and secure randomness; `crypto-audit` for
  TLS/SSH checks) can be created as editable pipelines with one click, or
  **Create pipeline from workflow** builds a pipeline from the current
  scenario. The Workflow tab and the cryptographic pipelines cover both
  interactive workflows and repeatable CI/CD-style pipelines.

The Cryptographic workbench in Dashboard settings remains available as a
compact alternative. All operations are backed by `/api/crypto/*`; private keys
and passphrases are never written to the activity log.

**OWASP 2026 (Web + GenAI/Agentic)** — a dedicated compliance view backed by
``GET /api/security/owasp`` (optional ``?framework=all|web|genai|llm|agentic``).
It shows the aggregate score and status, passed/warning/failed control
counters, generated timestamp, framework filter buttons and one section per
track:

- **OWASP Top 10:2025** (the latest published web edition; the 2026 audit-cycle
  alias is ``OWASP_TOP10_2026``): access control, security misconfiguration,
  software supply chain, cryptographic failures, injection, insecure design,
  authentication failures, data integrity, logging/alerting and mishandling of
  exceptional conditions.
- **OWASP GenAI LLM Top 10:2026**: prompt injection, sensitive information
  disclosure, excessive agency, supply chain, data/model poisoning, unbounded
  consumption, misinformation, hidden context exposure, vector/embedding
  weaknesses and improper output handling.
- **OWASP Top 10 for Agentic Applications 2026**: agent goal hijack, tool misuse,
  identity/privilege abuse, agentic supply chain, unexpected code execution,
  memory/context poisoning, insecure inter-agent communication, cascading
  failures, human-agent trust exploitation and rogue agents.

Each section shows its own score and category cards with every control's
evidence, severity, risk level and recommendation. An **analysis** panel
summarizes the cross-framework risk level, project/runtime scope and risk
breakdown, prioritizes top findings and aggregates deduplicated
recommendations. **Download JSON** and **Download Markdown** buttons export the
report through ``GET /api/security/owasp/export`` (``format=json|markdown``,
optional ``framework=``) with a filename, content type and audit event. The
self-audit combines static source controls
from the installed package (shell-free subprocess execution and catalog
validation, CSRF and role checks, scrypt/TOTP authentication, AES-256-GCM
envelopes, TLS floor, safe YAML/condition parsing, request limits, hardened
headers and cookie flags, atomic writes, backup/pipeline validation, redacted
audit logging, fixed Telegram endpoint, lockfile and vector-store review) with
current runtime hardening checks (authentication enabled, TOTP, Secure cookies,
``crypto_mode``, encryption at rest). A **Re-run audit** button refreshes the
report and records a ``security`` audit event without exposing secrets. The
same report is available from the CLI with ``nadzoring security owasp`` and in
the command reference.

**Network monitoring** — a network-focused tab with five layers:

- **Scheduled monitoring charts** — add monitorable network probes such as
  ``network-base http-ping``, ``network-base ping``, ``network-base
  latency-trend``, ``network-base bandwidth-test`` or ``monitor http/tcp/cert``
  to the chart library. The server scheduler runs each enabled probe on its own
  interval (5–3600 seconds), records normalized observations with a widget id,
  and renders per-target latency series as **line**, **area** or **bar** charts.
  Charts can be dragged or moved with arrow buttons, assigned to groups, edited,
  run immediately, saved as a layout and reset to the default ungrouped layout;
  live chart polling is configurable in Settings;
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

**MCP server** — a dedicated view showing SDK availability, loopback endpoint
settings, mutating-tool status, ready-to-paste Claude Desktop/Cursor/OpenCode
snippets for stdio and HTTP with resolved absolute local executable paths,
copyable MCP Inspector commands, MCP-purpose token management (create,
enable/disable, revoke; plaintext shown once) and a searchable
tool/prompt/resource catalogue with descriptions, input schemas and
annotations.  The view also controls the loopback HTTP server: preflight check
(SDK, loopback host, free port), start and stop buttons, live server state and
uptime, last error and captured server logs.  Backed by
``GET /api/mcp/status``, ``GET /api/mcp/catalog``, ``POST /api/mcp/preflight``,
``POST /api/mcp/server/start``, ``POST /api/mcp/server/stop`` and
``GET /api/mcp/logs``.  Server preflight, start and stop require an admin API
token.  If a stop exceeds its deadline the API returns HTTP 500 with the last
error while keeping the server state active for a retry.
`/api/tokens` includes a ``purpose`` field (``web``, ``mcp`` or ``both``,
default ``web``) and the MCP view lists only tokens whose purpose includes MCP.

**Automation** — a tabbed view (Alerts, Notifications, API tokens, Alert
history and Backup) for alert rules, Telegram delivery, API tokens and backups:

- **Alerts** — create, edit, enable/disable, test and delete rules for
  pipeline failures, monitoring widget failures and latency thresholds.
  Latency rules target a probe kind (or all kinds) and trigger when the latest
  observation matches the threshold comparison (``>=``, ``>``, ``<=`` or
  ``<``); every rule has an optional target filter, description (up to 240
  characters), severity (``info``, ``warning`` or ``critical``), a cooldown
  (0–86400 seconds), a Telegram toggle and an enable switch. **Test** dispatches
  a synthetic alert immediately; **Check alerts** evaluates stored latency
  observations; every trigger (including tests) is recorded in the alert
  history tab and the activity log.
- **Notifications** — configure a Telegram bot token, chat id and subscribed
  events (``pipeline_failure``, ``monitoring_failure``, ``command_failure`` and
  ``alert``). The token is stored server-side in ``notifications.json`` and is
  never returned by the API (only ``telegram_bot_token_configured`` is
  exposed). A test message can be sent from the UI; failures are reported
  without blocking the dashboard.
- **API tokens** — create scoped bearer tokens with an optional expiry
  (1–3650 days), rename or disable them, and revoke them permanently. The
  plaintext token is shown once at creation; only its SHA-256 hash and prefix
  are stored. Roles are ``admin`` (full access), ``operator`` (read plus run
  and non-administrative writes) and ``viewer`` (read-only); settings, API
  tokens, backups, notifications, third-party configuration and retention
  management require ``admin``.
- **Alert history** — newest-first list of persisted alert events with
  timestamps, severity, test badges, rule names, kinds and messages.
- **Backup** — export the complete dashboard state as one JSON bundle
  (preferences, UI state, pipelines, versions, run history, artifacts,
  monitoring widgets, alert rules, notification settings, API token hashes
  and third-party tool configuration) and import it back. Imports validate
  every section and size limit before atomically replacing live state, and
  report restored counts.

**External tools** — a tabbed editor (Tool cards / Raw JSON) for the
``[thirdparty]`` section of ``nadzoring.toml``. Tools can be filtered, added,
removed, enabled or disabled with binary path, description, timeout, default
arguments, allowed/blocked argument lists and presets; availability and
resolved executable path are shown from the server. The Raw JSON tab lets you
edit or paste the complete tool configuration, with validation before applying.
Saving validates every field, writes the managed ``[thirdparty]`` block
atomically with owner-only permissions while preserving unrelated
configuration, and reloads the effective tool list.

**Command catalog** — the CLI groups ``crypto`` (symmetric/asymmetric
encryption, keys, certificates, signatures, SSH and TLS/HTTPS/SSH checks),
``infosec`` (cryptographic policy and TLS/certificate auditing plus
hashing), ``pentest`` (safe authorized TLS,
header, subdomain and exposure checks), ``networking`` (subnet, MAC, resolve
and port-service tools), ``security hash``, ``network-base subnet/mac`` and
``http tls`` appear automatically in the dynamic catalog alongside existing
groups.

**Pipelines** — CI/CD-style, stage-aware command pipelines with icons, logs
and artifacts. Pipelines are edited as ordered stage cards; each stage and
step can be added, renamed, moved, edited and removed. Steps use the same
typed forms as the console and support a stable ``id``, custom label,
condition expression, retries (0–5), optional per-step timeout,
``continue_on_error``, a **runtime** selector (inherit pipeline default,
``auto``, ``native`` or ``python``), named artifacts and a **matrix** of up to
8 axes with 50 values each and at most 100 combinations. The pipeline editor
also has a default runtime selector, and the toolbar has a run-wide runtime
override for the next run (``auto``, ``native`` or ``python``). These choices
are stored as ``runtime`` on the pipeline and steps and passed to
``POST /api/pipelines/{id}/run`` and ``/stream``; an explicit run override
takes precedence over step and pipeline values. The step editor includes a
visual matrix builder (axis/value rows with a live combination count), a
visual condition builder (operand/operator/value chooser with example chips
and AND/OR combining) alongside the advanced expression input. Matrix variants run as separate
step entries (``step[axis=value]``), with ``{{matrix.<axis>}}`` available in
values, conditions, artifact content and runner inputs. Built-in pipeline
templates can be listed and instantiated with a custom name. Each save records
a snapshot (up to 50 versions per pipeline) so versions can be listed,
inspected, structurally/unified diffed and restored from the editor or API.
Pipeline inputs (JSON) and
variables are editable in the editor and available to templates and
conditions:

- ``{{inputs.name}}`` and ``{{variables.name}}`` for run-time data;
- ``{{steps.0.data.0.field}}`` / ``{{steps.0.stdout}}`` for indexed results;
- ``{{steps.<id>.stdout}}``, ``{{steps.<id>.data}}`` and
  ``{{steps.<id>.ok}}`` for named results;
- safe conditions such as ``{{steps.idn.ok}} == true``,
  ``{{inputs.count}} > 1``, ``in`` / ``not in``, ``contains``,
  ``startswith`` / ``endswith``, ``and`` / ``or`` / ``not`` and parentheses
  (no Python ``eval``).

A run renders a horizontal stage track with status icons, a consolidated run
log panel, stage-grouped step cards (stdout, stderr, structured data, error,
attempts, condition and duration) and an artifacts panel with preview and
download actions. Runs can execute synchronously or stream progress over
Server-Sent Events (``POST /api/pipelines/{id}/stream``), and an active
streaming run can be cancelled by run id. Recent run history is persisted and
can be opened to inspect previous logs, stages and artifacts. Pipelines can be
imported from a YAML/JSON file or pasted content (**Import**) and exported to a
portable configuration file (**Export** / ``GET /api/pipelines/{id}/export``);
the CLI groups ``pipeline`` and ``thirdparty`` are also available in the
dynamic command catalog.

The pipeline editor uses tabs (**Builder** and **CI/CD conversion**) and a
separate **Convert CI/CD** toolbar button that opens a modal dialog with a
choice of **GitHub Actions** (``.github/workflows/<slug>.yml``) or **GitLab
CI/CD** (``.gitlab-ci.yml``). Both the tab and modal preview generated
configurations with inputs/variables, matrices, retries, timeouts and warnings
for untranslated conditions; generated YAML can be copied or downloaded
directly. Built-in templates include `crypto-handshake` and `crypto-audit`
alongside DNS, web and network templates.

Pipelines are stored atomically in
``$XDG_STATE_HOME/nadzoring/pipelines.json`` (up to 100 pipelines with at most
50 steps / 20 stages); versions are kept in ``pipeline-versions.json`` (last 50
snapshots per pipeline), run history is stored in ``pipeline-runs.json`` (last
100 runs) and captured artifacts under ``pipeline-artifacts/<run-id>/`` with
owner-only files.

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

**Dashboard settings** — a tabbed Settings view (Appearance, Behavior &
monitoring, Cryptography, Security & storage and Integrations) stores
preferences on the server in ``preferences.json`` next to the activity log.
Configurable options:

- **Theme** — ``dark`` (default) or ``light``; previewed immediately.
- **Accent colour** — graphite (default), blue, teal, violet, amber, rose,
  emerald or indigo, or a custom ``#RRGGBB`` colour; previewed immediately and
  applied to buttons, switches, selection states and focus highlights in both
  themes.
- **Interface scale** — 90%, 100%, 110% or 120%; scales the entire interface.
- **Corner style** — ``sharp``, ``default`` or ``round`` border-radius presets.
- **Collapsed sidebar** — start with a compact icon-only sidebar; a single
  header toggle expands/collapses it (or opens the mobile drawer) with smooth
  animated transitions and the sidebar width can be dragged and is remembered.
- **Interface animations** — enable/disable cascading view and navigation
  animations, workflow edge motion and modal/toast transitions (reduced-motion
  preferences always win).
- **Header tab bar** — show or hide the header workspace tabs; tabs are
  created with the **+** button picker, switched by click, closed with their ×
  button, and managed in bulk (close selected/others/all) from the tab manager.
  Untouched views open as replaceable preview tabs; tabs are persisted in UI
  state.
- **Language** — English (default) or Russian for the dashboard interface.
- **Compact density** — tighter padding, table rows and controls.
- **Show charts** — hide or show chart grids across overview/history/monitoring.
- **Default view** — dashboard, network monitoring, console, pipelines,
  reports, history, logs, OWASP Top 10 or help; used when no URL hash is
  present.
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
- **Cryptographic security mode** — ``crypto_mode`` adds
  ``Cross-Origin-Embedder-Policy: require-corp`` and no-store caching for all
  responses (alongside the always-on COOP/CORP, X-DNS-Prefetch-Control, Origin-
  Agent-Cluster and strict CSP headers). The CLI ``[security]`` policy also
  controls TLS minimum version, forward secrecy, key-size and hash allowlists.
- **Cryptography & keys** — default symmetric cipher
  (``aes-256-gcm``/``chacha20-poly1305``), asymmetric key algorithm
  (RSA/EC/Ed25519/Ed448), RSA key size, EC curve, hash algorithm, SSH key
  algorithm, self-signed certificate validity (1–3650 days), TLS minimum
  version (1.2/1.3), minimum key bits, forward-secrecy requirement and allowed
  certificate hashes. The **Crypto workbench** uses these defaults to encrypt
  and decrypt text, generate key pairs and create self-signed certificates
  through ``/api/crypto/*``; passphrases and private keys are never written to
  the activity log.
- **Encryption at rest** — ``encrypt_pipelines`` stores pipelines, version
  snapshots, run records and artifacts encrypted with AES-256-GCM and
  purpose-bound associated data; ``encrypt_results`` automatically stores each
  new command result encrypted and enables the console saved-results panel.
  Existing plaintext files remain readable and are encrypted on the next save;
  the 32-byte key is stored in ``storage.key`` next to the state files with
  ``0600`` permissions and symlinks are rejected. Back up ``storage.key``
  separately: without it encrypted data cannot be recovered. The backup export
  decrypts artifacts and the restore re-encrypts them according to the saved
  preference.
- **Retention** — ``retention_days`` (0 keeps everything; up to 3650 days),
  ``max_pipeline_runs`` (1–1000) and ``max_artifact_mb`` (1–10240 MiB) bound
  stored runs, reports, JSONL history/events and pipeline artifacts. Policies
  run at dashboard startup and on demand with **Prune now**
  (``POST /api/retention/prune``); pruning is immediate and irreversible.
- **UI state** — favourites, console history/mode, tab selections, picker,
  sidebar, monitoring-list and crypto-preview widths, table widths and other
  compact layout preferences are stored in the bounded ``ui_state`` object of
  preferences and mirrored to browser storage for instant first paint. The
  console picker, pipelines list, monitoring tools list, sidebar and crypto
  preview panel are resizable by dragging their split handles (or with arrow
  keys/Home, double-click to reset).

Saving validates every field on the server, writes atomically with owner-only
permissions, logs a ``settings`` event, applies appearance changes immediately
and resets to the built-in defaults on request. The settings page highlights
unsaved changes and validates numeric inputs inline. Theme toggles in the
sidebar persist the theme preference automatically. Scheduled chart definitions
and their layout are stored atomically in ``monitoring_widgets.json`` next to
the activity log with owner-only permissions.

**Activity log** — the dashboard's work log. Command runs, pipeline changes and
runs, report generation/deletion, login successes/failures and logouts are
written to ``web-events.jsonl`` with severity, message and structured details.
Sensitive keys (password, secret, token, CSRF, cookie, session, TOTP) are
redacted recursively. The view filters by level, event and limit, and entries
are ordered newest first. The log rotates to ``web-events.jsonl.1`` when it
grows beyond 2 MB.

**Help** — in-app guide covering typed arguments, monitoring, CI/CD-style
pipelines, cryptography and CI/CD conversion, external tools, reports,
security, keyboard shortcuts and a searchable command reference.

**Search** — the console picker has group filtering and text search; the help
command reference, result tables (text plus column dropdown) and history
records are filterable; and the global command palette (**Ctrl/⌘ + K**) jumps
to any view or searches every catalog command. Other shortcuts: **Ctrl/⌘ + Enter**
runs the active console or monitoring form, **/** focuses command search,
**Alt+1…9/0** switches views, **?** opens help and **Esc** closes dialogs.
Dialogs trap focus, restore focus on close and expose resizable table headers
to keyboard users. Interface strings are available in English and Russian
(**)Settings → Language**), including dynamically rendered pages and toasts.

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
dedicated dark theme (default) and a light theme. A matching set of accent
presets (blue, teal, violet, amber and rose) can be selected in Settings and
persists server-side alongside the theme. Appearance choices are cached in
browser storage for instant first paint; CSS transitions, subtle
view/modal/toast animations and a ``prefers-reduced-motion`` fallback keep
interaction responsive. Charts are rendered locally as dependency-free SVG
elements.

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

Local development without login (ignores an existing credential store)::

   nadzoring web serve --debug

Default storage locations follow the XDG base directories:

- dashboard preferences: ``$XDG_STATE_HOME/nadzoring/preferences.json``;
- monitoring chart widgets/layout: ``$XDG_STATE_HOME/nadzoring/monitoring_widgets.json``;
- pipelines: ``$XDG_STATE_HOME/nadzoring/pipelines.json``;
- pipeline versions: ``$XDG_STATE_HOME/nadzoring/pipeline-versions.json``;
- pipeline run history: ``$XDG_STATE_HOME/nadzoring/pipeline-runs.json``;
- pipeline artifacts: ``$XDG_STATE_HOME/nadzoring/pipeline-artifacts/``;
- alert rules: ``$XDG_STATE_HOME/nadzoring/alerts.json``;
- notification settings: ``$XDG_STATE_HOME/nadzoring/notifications.json``;
- API token hashes: ``$XDG_STATE_HOME/nadzoring/api_tokens.json``;
- reports: ``$XDG_STATE_HOME/nadzoring/reports/``;
- activity log: ``$XDG_STATE_HOME/nadzoring/web-events.jsonl``;
- observation history: ``$XDG_STATE_HOME/nadzoring/history.jsonl``;
- authentication store: ``$XDG_CONFIG_HOME/nadzoring/web_auth.json``;
- third-party tool configuration: ``[thirdparty]`` in ``nadzoring.toml``.

Authentication: password and TOTP
---------------------------------

The dashboard is optional to protect. When a valid auth-store file exists at
startup, the server latches authentication as required and fails closed if the
store is later corrupted or removed. If no store existed at startup, the
dashboard runs in local mode and creating a store later requires a server
restart. ``nadzoring web serve --debug`` explicitly disables authentication
even when a credential store exists; use it only for local development.

Creating a user
~~~~~~~~~~~~~~~

The credential store holds one dashboard user. Create it before starting the
server::

   nadzoring web auth setup --username admin
   # or non-interactively for provisioning:
   printf '%s\n' "$PASSWORD" | nadzoring web auth setup \
       --username admin --password-stdin

The command prompts for a password twice (8–1024 characters) and prints the
generated TOTP secret plus an ``otpauth://totp/Nadzoring:...`` provisioning URI.
Add the secret to an authenticator app, then log in with username, password
and the six-digit code. Useful options: ``--username`` (1–64 letters, digits,
dots, dashes, underscores; default ``admin``), ``--auth-file``, ``--force``
(overwrite), and ``--no-totp`` (password-only mode). Check the store at any
time::

   nadzoring web auth status

The login screen opens only when a valid user exists in the credential store.
Without a user (or with ``--debug``) the dashboard starts in local mode; a
corrupt store fails closed and shows an initialization error rather than an
unusable login form. Create or rotate a user with ``web auth setup --force``
and restart the server.

If the dashboard shows the login screen on first start even though you never
created a user, inspect ``nadzoring web auth status``: it reports the exact
``auth_file`` path (by default ``$XDG_CONFIG_HOME/nadzoring/web_auth.json``).
A stale file — for example one created by an old installation or a test run —
is enough for the server to latch authentication as required at startup.
Remove that file (or pass a different ``--auth-file``) and restart
``nadzoring web serve``; the dashboard then opens directly without a form.
For a deliberate local-only bypass without deleting the file use
``nadzoring web serve --debug``.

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
  auth store returns HTTP 503 rather than opening access;
- scoped API tokens authenticate with ``Authorization: Bearer <token>``.
  Tokens are stored only as SHA-256 hashes plus a short prefix, can expire or
  be disabled/revoked, and enforce ``admin``, ``operator`` or ``viewer``
  roles; administrative settings paths require ``admin``.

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
``--debug`` disables authentication and is therefore restricted to loopback
unless ``--insecure-remote`` is also passed. Plain HTTP must not be exposed
beyond loopback.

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
- Request bodies are limited to 1 MB, JSON nesting depth to 32 levels, total
  JSON nodes to 50,000 and non-finite numbers (NaN/Infinity) are rejected;
  oversized requests receive a JSON 413 response and invalid/deeply
  nested/oversized payloads receive 400 before any handler runs. Responses
  include strict CSP directives (``worker-src 'none'``, ``manifest-src
  'self'``, ``media-src 'none'``) and logout clears site data with
  ``Clear-Site-Data``. Report HTML preview uses a sandboxed iframe. UI state accepted through settings is size/key-limited JSON with
  non-finite numbers rejected. Telegram bot tokens are masked in API responses
  and notification/alerts/token stores, backups and the third-party section
  written to ``nadzoring.toml`` use owner-only permissions and atomic writes.
  Backup import validates the complete bundle (including artifact size,
  UTF-8/base64, pipeline/widget/token limits and path traversal) before
  replacing live state.
- The dashboard exposes an OWASP 2026 self-audit covering OWASP Top 10:2025,
  GenAI LLM Top 10:2026 and Agentic Applications 2026 (``GET
  /api/security/owasp``, downloadable JSON/Markdown via
  ``GET /api/security/owasp/export`` and the **OWASP Top 10** view) and CLI
  command ``nadzoring security owasp``. It checks installed source controls
  and runtime settings, fails closed when source files are missing, warns about
  disabled hardening (authentication, TOTP, Secure cookies, strict crypto mode,
  encryption at rest), reports lockfile/vector-store governance, includes
  severity/risk, top-findings and recommendations analysis, and records a
  ``security`` audit event.
- Subprocess helpers use argv lists without ``shell=True`` (including the
  Windows ``route``/``tracert`` paths); the OWASP audit scans the package for
  shell usage as an A03 control.
- State files (pipelines, pipeline versions/runs, report index, auth store,
  preferences, monitoring widgets, alerts, notification settings and API tokens)
  are written atomically with fsync and rename; preferences, widgets, alerts,
  notifications, tokens, pipeline artifacts, versions and encrypted stores use
  owner-only ``0600`` permissions. Artifact names and run ids are validated
  before resolving files under the artifact directory, and artifact downloads
  are served with a sandboxing CSP. When encryption at rest is enabled,
  pipelines, versions, runs, artifacts and saved command results are stored as
  AES-256-GCM envelopes with purpose-specific AAD; the storage key lives in
  ``storage.key`` (``0600``, symlinks refused), and decryption failures return a
  generic JSON 500 without leaking key material.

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
       ``export_formats``, ``monitorable_commands``, ``runtimes`` and
       ``native`` availability/function metadata.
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
     - Execute one command; body ``{"command", "values", "timeout",
       "runtime"}`` where ``runtime`` is ``auto``, ``native`` or ``python``.
   * - ``/api/security/owasp``
     - GET
     - OWASP 2026 self-audit report (Web Top 10:2025, GenAI LLM Top 10:2026,
       Agentic Applications 2026) with optional ``framework`` filter, category
       scores, project controls, runtime hardening checks, severity/risk
       analysis, top findings and recommendations.
   * - ``/api/security/owasp/export``
     - GET
     - Download the OWASP report as JSON or Markdown (``format=json|markdown``,
       optional ``framework=all|web|genai|llm|agentic``); returns filename,
       content type, content, status and score and records a security event.
   * - ``/api/settings``
     - GET, PUT
     - Read preferences/defaults or validate and persist partial/full updates
       (theme, accent presets or custom hex, language, retention limits,
       cryptographic mode, bounded ``ui_state`` and all other settings).
   * - ``/api/crypto/status``
     - GET
     - Effective cryptographic policy and supported algorithms.
   * - ``/api/crypto/workflow``
     - POST
     - Run the visual Alice → Bob workflow with optional ``participants``,
       ``message`` and ``hash_algorithm``; returns nodes, edges, timings and a
       secret-free preview (random participant names when omitted).
   * - ``/api/crypto/encrypt``, ``/api/crypto/decrypt``
     - POST
     - Symmetric encrypt/decrypt using dashboard cipher defaults.
   * - ``/api/crypto/encrypt-asymmetric``, ``/api/crypto/decrypt-asymmetric``
     - POST
     - Hybrid RSA-OAEP + AES-256-GCM encryption and decryption.
   * - ``/api/crypto/keypair``, ``/api/crypto/certificate``
     - POST
     - Generate asymmetric key pairs or self-signed certificates using saved
       algorithm, key-size, curve, hash and validity defaults.
   * - ``/api/crypto/certificate/inspect``
     - POST
     - Inspect a PEM/DER certificate against the dashboard cryptographic
       policy with optional hostname matching.
   * - ``/api/crypto/sign``, ``/api/crypto/verify``
     - POST
     - Sign text or verify a base64 signature with PEM keys.
   * - ``/api/crypto/ssh-keypair``, ``/api/crypto/ssh-fingerprint``
     - POST
     - Generate OpenSSH key pairs or compute SHA256 public-key fingerprints.
   * - ``/api/crypto/random``
     - POST
     - Generate secure random bytes in hex or base64.
   * - ``/api/retention/prune``
     - POST
     - Apply configured retention policies immediately and return counts of
       removed runs, reports, history records, events and artifacts.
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
   * - ``/api/thirdparty/tools``
     - GET, PUT
     - Return effective third-party tools with availability/path, or validate
       and save the tool definitions and default timeout into ``nadzoring.toml``.
   * - ``/api/notifications``
     - GET, PUT
     - Read public Telegram settings and supported events, or validate and save
       token/chat id/event subscriptions.
   * - ``/api/notifications/test``
     - POST
     - Send a test Telegram message (optional ``message``) and report delivery
       failures as HTTP 502.
   * - ``/api/alerts``
     - GET, POST
     - List or create alert rules (``pipeline_failure``,
       ``monitoring_failure`` or ``latency_threshold``).
   * - ``/api/alerts/{id}``
     - PUT, DELETE
     - Update or delete an alert rule.
   * - ``/api/alerts/check``
     - POST
     - Evaluate latency threshold rules against recent observations and return
       triggered alerts.
   * - ``/api/alerts/history``
     - GET
     - Recent alert trigger events from the activity log (``limit`` 1–200).
   * - ``/api/alerts/{id}/test``
     - POST
     - Dispatch a synthetic test alert through logging and Telegram delivery.
   * - ``/api/tokens``
     - GET, POST
     - List token metadata/roles or create a token; plaintext is returned once.
   * - ``/api/tokens/{id}``
     - PUT, DELETE
     - Rename, change role, enable/disable or revoke an API token.
   * - ``/api/backup/export``
     - GET
     - Download a complete JSON backup bundle with attachment filename.
   * - ``/api/backup/import``
     - POST
     - Validate and restore a backup bundle supplied directly or under
       ``{"backup": {...}}``; returns restored counts.
   * - ``/api/pipelines``
     - GET, POST
     - List or create pipelines (stages, inputs, variables, conditions and
       artifacts supported).
   * - ``/api/pipelines/import``
     - POST
     - Import a portable pipeline from ``{"content": "<yaml-or-json>"}``,
       ``{"pipeline": {...}}`` or a raw pipeline object.
   * - ``/api/pipelines/templates``
     - GET
     - List built-in pipeline templates.
   * - ``/api/pipelines/templates/{template_id}``
     - GET
     - Return one built-in template document; ``?name=`` overrides its title.
   * - ``/api/pipelines/{id}``
     - PUT, DELETE
     - Update or delete a pipeline; updates record a new version snapshot.
   * - ``/api/pipelines/{id}/export``
     - GET
     - Download a portable pipeline config (``?format=yaml|json``).
   * - ``/api/pipelines/{id}/convert/{target}``
     - GET
     - Convert a stored pipeline to ``github`` (GitHub Actions) or ``gitlab``
       (GitLab CI/CD) YAML with filename, content and conversion warnings.
   * - ``/api/pipelines/{id}/run``
     - POST
     - Execute a stored pipeline with optional ``timeout``, ``inputs`` and a
       run-wide ``runtime`` override (``auto``, ``native`` or ``python``);
       returns stage summaries, logs, artifacts metadata and a run id.
   * - ``/api/pipelines/{id}/runs``
     - GET
     - List persisted runs for a pipeline (newest first, compact summaries).
   * - ``/api/pipelines/runs/{run_id}``
     - GET
     - Return one stored run with steps, stages, logs and artifact metadata.
   * - ``/api/pipelines/runs/{run_id}/artifacts/{name}``
     - GET
     - Download a captured artifact; ``?inline=1`` previews it.
   * - ``/api/pipelines/runs/{run_id}/cancel``
     - POST
     - Request cancellation of an active streaming pipeline run.
   * - ``/api/pipelines/{id}/versions``
     - GET
     - List stored version summaries for a pipeline.
   * - ``/api/pipelines/{id}/versions/{version}``
     - GET
     - Return one version snapshot document.
   * - ``/api/pipelines/{id}/diff``
     - GET
     - Compare two versions (``from`` and ``to`` query values); returns
       structured changes and a unified diff.
   * - ``/api/pipelines/{id}/versions/{version}/restore``
     - POST
     - Replace the pipeline definition with a stored version and record the
       restored state as a new version.
   * - ``/api/pipelines/{id}/stream``
     - POST
     - Execute a pipeline and stream progress as Server-Sent Events, ending
       with a ``saved`` event containing the persisted run.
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
authentication 401, CSRF 403 (or 403 for insufficient API token role), missing
resources 404, payloads over 1 MB return 413, report generation failures 422,
rate limiting 429 and Telegram delivery failures 502.

Troubleshooting
---------------

- **The page loads but API calls return 401** — authentication is enabled;
  sign in, or restart the server after updating/removing ``web_auth.json``.
  Use ``nadzoring web serve --debug`` to bypass authentication locally.
- **The login form does not appear** — no valid user exists; create one with
  ``nadzoring web auth setup --username admin`` and restart the server.
- **Remote bind is refused** — configure authentication with
  ``nadzoring web auth setup`` and pass ``--allow-remote``, or use loopback with
  a reverse proxy.
- **Reports are missing after a failed command** — no partial artifact is
  stored; inspect the command result and ``/api/logs`` for the failure detail.
- **A monitoring command looks stuck** — web runs clamp cycles and enforce the
  command timeout; lower the form's ``timeout`` value for slow networks.
- **Styles or scripts look stale** — hard-refresh the browser; static assets
  are versioned by query string in ``index.html``.