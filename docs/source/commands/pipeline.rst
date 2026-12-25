Pipeline Commands
=================

.. note::

   Read the complete :doc:`../pipelines` guide for the full schema,
   templates, conditions, matrices, artifacts, versioning, streaming API and
   CI/CD conversion limitations.

The ``pipeline`` group creates, validates, executes and exchanges portable
YAML/JSON pipeline configurations. Pipelines are stage-aware, pass data from
previous steps, support safe conditions, retries, per-step timeouts,
``continue_on_error``, structured logs and captured artifacts. Saved pipeline
files can be imported into the dashboard or executed from the CLI.

.. code-block:: bash

   nadzoring pipeline --help
   nadzoring pipeline init scan.yaml --name scan
   nadzoring pipeline validate scan.yaml
   nadzoring pipeline run scan.yaml --input domain=example.com
   nadzoring pipeline import scan.yaml
   nadzoring pipeline list
   nadzoring pipeline show scan.yaml
   nadzoring pipeline export scan --file exported.yaml --format yaml

Configuration format
--------------------

.. code-block:: yaml

   version: 1
   name: dns-inspect
   description: Resolve a domain and capture a summary artifact
   stop_on_error: true
   timeout: 60
   inputs:
     domain: example.com
   variables:
     source: cli
   stages:
     - name: Inspect
       description: Run the first check
       steps:
         - id: idn
           label: Check IDN
           command: dns idn
           values:
             names: ["{{inputs.domain}}"]
           retries: 0
           timeout: 10
           continue_on_error: false
           artifacts:
             - name: idn-summary.json
               content:
                 domain: "{{inputs.domain}}"
                 result: "{{steps.idn.data}}"
     - name: Verify
       steps:
         - id: verify
           command: dns idn
           values:
             names: ["{{inputs.domain}}"]
           condition: "{{steps.idn.ok}} == true"

Sections and fields:

- ``version`` — configuration format version (``1``); optional in stored
  dashboard records;
- ``name`` and ``description`` — bounded identifying metadata;
- ``stop_on_error`` — default failure behavior (can be overridden per step by
  ``continue_on_error``);
- ``timeout`` — fallback step timeout in seconds (maximum 600);
- ``inputs`` — named values overridden from the CLI with ``--input KEY=VALUE``
  or from dashboard run API; use ``{{inputs.name}}``;
- ``variables`` — constants resolved in order at pipeline start; use
  ``{{variables.name}}``;
- ``stages`` — ordered stage groups with nested ``steps`` (a flat ``steps``
  list with optional ``stage`` fields is also accepted and remains compatible
  with dashboard storage);
- step ``id`` — unique reference name; auto-generated as ``step_N`` when
  omitted;
- step ``command``/``values`` — a catalogued CLI command and its validated
  parameters;
- step ``condition`` — optional safe expression. Supported operators are
  ``==``, ``!=``, ``>``, ``>=``, ``<``, ``<=``, ``in``, ``not in``,
  ``contains``, ``startswith``, ``endswith`` combined with ``and``, ``or``,
  ``not`` and parentheses. There is no Python ``eval``;
- step ``artifacts`` — named content values captured after execution; string
  content is saved as text and structured content as JSON, bounded to 1 MB
  with truncation metadata.

Data passing
------------

Templates in step values and artifact content support:

- ``{{inputs.name}}``, ``{{variables.name}}``;
- previous step results by zero-based index: ``{{steps.0.data.0.hostname}}``,
  ``{{steps.0.stdout}}``, ``{{steps.0.exit_code}}``;
- previous step results by step id: ``{{steps.idn.stdout}}``,
  ``{{steps.idn.ok}}``, ``{{steps.idn.data}}``.

Step result context fields include ``command``, ``ok``, ``exit_code``,
``duration_ms``, ``stdout``, ``stderr``, ``data``, ``error``, ``timed_out``
and ``values``. A skipped step exposes a neutral successful result with empty
output.

CLI commands
------------

``pipeline init FILE [--name NAME] [--force]``
   Write a valid sample pipeline configuration (YAML unless ``.json``).

``pipeline validate FILE``
   Validate a configuration against the live CLI catalog, reporting stage,
   step and input counts.

``pipeline show TARGET``
   Show a normalized exported configuration. ``TARGET`` can be a YAML/JSON
   file or a pipeline id/name from the dashboard store.

``pipeline list [--store PATH]``
   List pipelines saved in the dashboard store.

``pipeline run FILE [--input KEY=VALUE]... [--timeout SECONDS]``
   Execute a pipeline file and print one row per step with stage, id, status,
   attempts, duration, condition result, artifact names and error. The CLI
   exits non-zero when the pipeline fails. ``--input`` values parse JSON
   literals (``true``, numbers, lists) and fall back to strings.

``pipeline import FILE [--name NAME] [--store PATH]``
   Validate and import a configuration into the dashboard pipeline store,
   making it immediately available in the Pipelines view.

``pipeline export TARGET --file PATH [--format yaml|json] [--force]``
   Export a stored pipeline or configuration file to a portable file.

``pipeline convert TARGET --target github|gitlab [--file PATH] [--force]``
   Convert a pipeline file or stored dashboard pipeline to **GitHub Actions**
   (``.github/workflows/<slug>.yml``) or **GitLab CI/CD** (``.gitlab-ci.yml``)
   YAML. The command prints the generated YAML and filename, or writes it to
   ``--file`` (refusing to overwrite unless ``--force`` is given). Commands are
   rendered as shell-safe argv arrays using catalog metadata, with inputs,
   variables, matrices, retries and timeouts preserved; untranslatable
   templates or conditions are reported as warnings.

Built-in templates (``pipeline templates``) include ``dns-audit``,
``web-health``, ``network-baseline``, ``crypto-handshake`` and
``crypto-audit``.

Dashboard integration
---------------------

The Pipelines view supports stages, step conditions, inputs/variables,
artifacts, icons, run logs, run history and artifact preview/download. Import
a configuration from the UI (**Import**) or API, or export any saved pipeline
with the **Export** button (``GET /api/pipelines/{id}/export``). Pipeline runs
return stage summaries and structured logs, and persist artifacts under
``$XDG_STATE_HOME/nadzoring/pipeline-artifacts/`` with run history in
``pipeline-runs.json``.
