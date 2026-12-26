Pipelines Guide
===============

Pipelines turn Nadzoring commands into repeatable, stage-aware workflows. A
pipeline is a portable YAML or JSON document that can be validated against the
live CLI catalog, executed from the terminal or dashboard, persisted with
version history, streamed over SSE, converted to GitHub Actions/GitLab CI/CD,
and imported/exported between machines.

Read this guide together with the command reference in
:doc:`commands/pipeline` and the dashboard API in :doc:`web_dashboard`.

----

Core concepts
-------------

**Pipeline** — a named document with metadata, inputs, variables, optional
matrix axes and ordered stages/steps.

**Stage** — a visual grouping with a name and optional description. Stages
group steps in the UI, logs and run summaries but execute in definition order.

**Step** — one catalogued Nadzoring command with validated ``values``,
optional ``condition``, ``retries``, ``timeout``, ``continue_on_error``,
``artifacts``, ``matrix`` and ``runtime`` (``auto``/``native``/``python``;
omitted means inherit the pipeline runtime). Step ids are stable identifiers
used for templates, logs and artifacts.

**Context** — data available while a step's values/conditions/artifacts are
resolved:

- ``{{inputs.<name>}}`` — declared defaults overridden by CLI/API inputs;
- ``{{variables.<name>}}`` — constants resolved in order at start;
- ``{{steps.<index>.<field>}}`` — previous step by zero-based index;
- ``{{steps.<id>.<field>}}`` — previous step by id;
- ``{{matrix.<axis>}}`` — current matrix value for the expanded variant.

Step result fields: ``command``, ``ok``, ``exit_code``, ``duration_ms``,
``stdout``, ``stderr``, ``data``, ``error``, ``timed_out``, ``values``.

**Artifact** — a named text or JSON snapshot captured after a step succeeds
from a template value (bounded to 1 MB; larger content is truncated with a
marker). Artifacts are stored per run in the dashboard and downloadable via
the API.

**Run** — an execution result with ``ok``, status, step entries, stage
summaries, logs, artifacts, resolved inputs/variables and total duration.
Saved run history keeps the last 100 runs per store.

----

Complete schema
---------------

.. code-block:: yaml

   version: 1
   name: dns-inspect
   description: Resolve a domain and capture a summary artifact
   stop_on_error: true
   timeout: 60
   runtime: auto          # auto | native | python
   inputs:
     domain: example.com
   variables:
     source: cli
     banner: "audit:{{inputs.domain}}"
   stages:
     - name: Inspect
       description: Resolve and validate the domain
       steps:
         - id: resolve
           label: Resolve DNS records
           command: dns resolve
           values:
             domains: ["{{inputs.domain}}"]
             record_types: ["A", "MX", "TXT"]
           retries: 0
           timeout: 20
           continue_on_error: false
           artifacts:
             - name: dns.json
               content: "{{steps.resolve.data}}"
         - id: verify
           label: Verify A record exists
           command: dns resolve
           values:
             domains: ["{{inputs.domain}}"]
             record_types: ["A"]
           runtime: python   # explicit per-step override
           condition: "{{steps.resolve.ok}} == true and {{steps.resolve.data.0.records}} contains example"
     - name: Matrix
       steps:
         - id: probe
           command: network-base ping
           values:
             addresses: ["{{matrix.host}}"]
           matrix:
             host: ["127.0.0.1", "localhost"]

Field reference:

.. list-table::
   :header-rows: 1
   :widths: 20 25 55

   * - Field
     - Limits
     - Meaning
   * - ``version``
     - ``1``
     - Format version (optional in stored dashboards).
   * - ``name`` / ``description``
     - 100 / 500 chars
     - Identifying metadata.
   * - ``stop_on_error``
     - bool, default true
     - Stop after a failed step unless the step sets
       ``continue_on_error: true``.
   * - ``timeout``
     - 0 < value <= 600 s
     - Fallback per-step timeout.
   * - ``runtime``
     - ``auto`` / ``native`` / ``python``
     - Default Rust/Python runtime for accelerated helpers in this pipeline.
       ``native`` requires the optional ``nadzoring-native`` extension.
   * - ``inputs`` / ``variables``
     - up to 50 keys each
     - JSON-compatible values; keys match ``^[A-Za-z_][A-Za-z0-9_-]{0,63}$``.
   * - ``stages``
     - up to 20; names <= 64 chars
     - Named groups of steps; a flat ``steps`` list with ``stage`` fields is
       also accepted for backward compatibility.
   * - step ``id``
     - ``^[A-Za-z_][A-Za-z0-9_-]{0,63}$``
     - Unique reference id; generated as ``step_N`` when omitted.
   * - step ``command``
     - catalog id
     - Must exist in the live CLI catalog (for example ``dns idn``).
   * - step ``values``
     - object
     - Parameter values validated against catalog metadata (types, ranges,
       choices, required parameters).
   * - step ``condition``
     - <= 1000 chars
     - Safe expression evaluated without ``eval``; see below.
   * - step ``retries``
     - 0–5
     - Attempts to repeat after a failure before marking the step failed.
   * - step ``timeout``
     - 0 < value <= 600 s
     - Overrides pipeline/CLI timeout for this step.
   * - step ``continue_on_error``
     - bool
     - Continue with later steps after failure.
   * - step ``artifacts``
     - up to 10 per step
     - List of ``{name, content}``; name matches
       ``^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$``.
   * - step ``matrix``
     - 8 axes, 50 values/axis, 100 combinations
     - Expands one step into variants ``step[axis=value]`` with
       ``{{matrix.axis}}`` substituted.
   * - step ``runtime``
     - optional: ``auto`` / ``native`` / ``python``
     - Overrides the pipeline runtime for this step; omitted inherits it.
       Run-wide dashboard/API overrides take precedence over both.

Overall limits: 50 steps per pipeline (after matrix expansion storage limit is
applied to definitions), 100 stored pipelines, 1 MB per artifact, and JSON
depth 10 for inputs/variables. Validation runs on create/import/update and
``pipeline validate``.

----

Templates and data passing
--------------------------

Templates use ``{{path}}`` with dotted or bracket indexing. The resolver uses
safe path lookup (no attribute access, no expressions):

- ``{{inputs.domain}}`` -> resolved pipeline input;
- ``{{variables.source}}`` -> resolved variable;
- ``{{steps.0.exit_code}}`` / ``{{steps.resolve.ok}}``;
- ``{{steps.resolve.data.0.records}}`` / ``{{steps.resolve.stdout}}``;
- ``{{matrix.host}}`` -> per-variant matrix axis value.

Missing paths render as empty strings, so a typo does not crash execution but
usually fails validation of the resulting command parameter. Templates are
resolved recursively in step values, artifact content and variable values
(in order).

Conditions use a separate safe grammar (no Python ``eval``) supporting
comparisons ``==``, ``!=``, ``>``, ``>=``, ``<``, ``<=``, membership
``in``/``not in``, string checks ``contains``, ``startswith``,
``endswith``, boolean operators ``and``, ``or``, ``not`` and parentheses.
A false condition marks the step ``skipped`` with a neutral successful result
and empty outputs; an invalid condition fails the step.

Examples::

   condition: "{{steps.resolve.ok}} == true"
   condition: "{{inputs.mode}} in ['fast', 'full']"
   condition: "{{steps.headers.data.0.grade}} != 'F' and {{steps.status.ok}} == true"

----

Execution semantics
-------------------

``execute_pipeline`` (Python) and ``pipeline run`` (CLI) run steps
sequentially:

1. Resolve ``inputs`` defaults and runtime overrides, then resolve variables in
   order into the context. The effective Rust/Python runtime for each step is
   the run override, then the step ``runtime``, then the pipeline ``runtime``,
   then ``auto``; ``native`` fails the step with a clear error if the Rust
   extension is not installed, while ``python`` forces pure-Python helpers.
   The resolved runtime is forwarded to the subprocess (``NADZORING_RUNTIME``)
   and to in-process template/condition helpers.
2. Expand every step's matrix into deterministic variants. Matrix variants run
   as separate step entries; the last variant value is recorded by step id for
   later templates.
3. For each step, evaluate the condition. Invalid conditions fail the step.
4. Validate/resolve values through the same catalog metadata as the web
   dashboard, build argv without a shell, execute in an isolated subprocess,
   capture bounded stdout/stderr plus parsed JSON data, and redact private key
   material and secret fields (``private_key``, ``private_key_pem``,
   ``password``, ``passphrase``) from results/logs/artifacts.
5. Collect declared artifacts from the post-step context.
6. On failure, retry up to ``retries`` times; respect ``continue_on_error`` and
   ``stop_on_error``. Then produce logs, stage summaries and a run outcome.

A skipped step has status ``skipped``, ``condition_met: false``, empty output
fields and counts as successful for the pipeline outcome. A failed required
step makes the pipeline ``ok: false`` and the CLI exit non-zero.

----

CLI workflow
------------

.. code-block:: bash

   # Discover built-in templates and write one to a file
   nadzoring pipeline templates
   nadzoring pipeline init audit.yaml --template dns-audit --name audit

   # Validate before running (prints stage/step/input counts)
   nadzoring pipeline validate audit.yaml

   # Execute with input overrides (JSON literals are parsed)
   nadzoring pipeline run audit.yaml \
       --input domain=example.com --input retries=2 --timeout 30

   # Import into the dashboard store, list, inspect and export
   nadzoring pipeline import audit.yaml
   nadzoring pipeline list
   nadzoring pipeline show audit
   nadzoring pipeline export audit --file exported.yaml --format yaml

   # Convert to CI/CD YAML
   nadzoring pipeline convert audit.yaml --target github
   nadzoring pipeline convert audit.yaml --target gitlab --file .gitlab-ci.yml

``pipeline run`` emits one row per executed step (stage, step id, command,
status, attempts, duration, condition result, artifact names, error). Invalid
files, unknown commands/parameters or invalid input syntax raise a clear
Click error before execution.

Built-in templates:

- ``dns-audit`` — DNS records + IDN + TLS certificate check;
- ``web-health`` — HTTP status, security headers and HSTS;
- ``network-baseline`` — matrix ping of local hosts + interface capture;
- ``crypto-handshake`` — SSH key, self-signed certificate, hash and random
  bytes (fully offline);
- ``crypto-audit`` — TLS policy audit + SSH banner probe.

----

Dashboard and API integration
-----------------------------

The **Pipelines** view (and ``/api/pipelines`` API) provides:

- stage cards with reorder, add/rename/edit/remove for stages and steps;
- the same typed forms as the console for step values, plus a visual matrix
  builder and condition builder with expression input;
- inputs/variables editing, templates listing/instantiation, import from
  pasted/file YAML or JSON and export;
- run logs, stage track, step cards, artifact preview/download, run history
  and artifact storage under
  ``$XDG_STATE_HOME/nadzoring/pipeline-artifacts/<run-id>/``;
- version snapshots (last 50 per pipeline) with list/inspect/diff/restore;
- streaming execution over Server-Sent Events with cancellation by run id;
- CI/CD conversion tab and modal for GitHub Actions and GitLab CI/CD.

Important endpoints:

- ``GET/POST /api/pipelines`` — list/create;
- ``POST /api/pipelines/import`` — import YAML/JSON;
- ``GET /api/pipelines/templates`` and
  ``/api/pipelines/templates/{id}``;
- ``PUT/DELETE /api/pipelines/{id}`` — update (records a version) / delete;
- ``POST /api/pipelines/{id}/run`` and
  ``POST /api/pipelines/{id}/stream`` (SSE with ``saved`` final event);
- ``GET /api/pipelines/{id}/runs`` and
  ``GET /api/pipelines/runs/{run_id}`` (plus artifact download and cancel);
- ``GET /api/pipelines/{id}/versions``, ``.../{version}``,
  ``.../diff`` and ``POST .../{version}/restore``;
- ``GET /api/pipelines/{id}/export?format=yaml|json`` and
  ``GET /api/pipelines/{id}/convert/{github|gitlab}``.

Python API::

   import asyncio

   import nadzoring.pipeline as pipeline
   import nadzoring.web as web

   entries = web.build_catalog()
   index = web.catalog_index(entries)
   document = pipeline.get_template("crypto-handshake", name="Crypto handshake")
   normalized = pipeline.normalise_pipeline(document, index)
   result = asyncio.run(pipeline.execute_pipeline(normalized, entries=entries))
   assert result["ok"] is True
   print([(step["id"], step["status"]) for step in result["steps"]])

   github = pipeline.convert_pipeline(normalized, "github", index=index)

----

CI/CD conversion
----------------

``pipeline convert TARGET --target github|gitlab`` renders catalog commands as
shell-safe quoted argv arrays (no shell injection of user values where values
are static/literal), preserving:

- stage/job structure;
- inputs and variables as ``NADZORING_INPUT_*`` / ``NADZORING_VAR_*``
  environment variables referenced by generated commands;
- matrix axes as CI matrix expansions;
- step timeouts using ``timeout``;
- retries using a shell retry loop;
- ``continue_on_error`` in GitLab CI/CD output.

**Limitations to review before committing generated YAML:**

- step conditions are not translated one-to-one; conversion records warnings
  for each condition so you can replace them with CI job rules or explicit
  checks;
- references to ``{{steps.*}}`` outputs cannot be resolved statically and are
  reported as warnings;
- generated commands call ``python -m nadzoring`` and require the package to be
  installed in the CI runner;
- command parameters are validated at conversion time against the live
  catalog; unknown commands or parameters fail conversion;
- generated files are printed to stdout or written with ``--file``; existing
  files require ``--force``.

Example::

   nadzoring pipeline convert pipeline.yaml --target github --file .github/workflows/dns-audit.yml
   nadzoring pipeline convert pipeline.yaml --target gitlab --file .gitlab-ci.yml

----

Artifacts, logs and redaction
-----------------------------

- Artifacts accept strings (saved as ``text/plain; charset=utf-8``) or
  structured values (serialized as indented JSON). Total content per artifact
  is capped at 1 MB; oversized content is truncated and marked
  ``truncated: true``.
- Logs capture stdout, stderr and a system summary per step, with stage/step
  identifiers and levels.
- Private key PEM blocks and fields named ``private_key``,
  ``private_key_pem``, ``password`` or ``passphrase`` are replaced with
  ``[redacted]`` in logs, results and artifacts.
- The dashboard stores artifacts with owner-only permissions; when
  ``encrypt_pipelines``/``encrypt_results`` are enabled, stores are written as
  AES-256-GCM envelopes with purpose-specific associated data.

----

Storage, versions and retention
-------------------------------

- Store: ``$XDG_STATE_HOME/nadzoring/pipelines.json`` (100 pipelines max).
- Versions: ``pipeline-versions.json`` (last 50 snapshots per pipeline).
- Runs: ``pipeline-runs.json`` (last 100 runs).
- Artifacts: ``pipeline-artifacts/<run-id>/``.
- Retention policy in dashboard settings bounds stored runs, reports, history,
  events and artifacts; run pruning on startup or via
  ``POST /api/retention/prune``.
- File writes are atomic (fsync + rename) with owner-only modes for sensitive
  state. With ``encrypt_pipelines`` enabled, definitions, versions, runs and
  artifacts are encrypted using ``storage.key``; back up that key separately.

----

Troubleshooting
---------------

- **"Unknown parameter for ..."** — the step ``values`` key does not exist in
  the command's catalog metadata. Run ``nadzoring <group> <command> --help`` or
  paste the command into the dashboard form to see valid names.
- **"Unknown pipeline command"** — use the exact catalog id (for example
  ``dns resolve``, not ``dns-resolve``). ``nadzoring pipeline show`` and the
  dashboard picker show valid ids.
- **Pipeline fails immediately after update** — a new required parameter was
  added or validation rules tightened; run ``nadzoring pipeline validate file``
  and inspect the message.
- **Condition skipped a step unexpectedly** — print the resolved context via
  ``pipeline run -o json`` and check boolean/string types: JSON numbers and
  booleans are compared by type, and strings from templates are text.
- **Matrix expands to too many steps** — reduce axes/values; the hard limit is
  100 combinations per step and 50 steps per pipeline.
- **CI job fails on a template/condition** — inspect the conversion warnings
  printed by ``pipeline convert`` and replace dynamic step outputs/conditions
  with explicit CI steps or scripts.
- **Artifact is truncated** — content exceeded 1 MB; save a report via ``--save``
  or hash/summarize it inside the step instead.
- **Run history/artifacts are missing** — check retention settings and confirm
  the dashboard service user can write the state directory.
