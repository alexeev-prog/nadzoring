Third-Party Tool Commands
=========================

The ``thirdparty`` group manages external network utilities configured in
``nadzoring.toml``. Built-in definitions are available for ``nmap``, ``ssh``,
``curl``, ``wget``, ``ping``, ``ifconfig``, ``ip``, ``dig`` and
``traceroute``; custom tools can be added with the same configuration table.
Arguments are passed directly with no shell, output is captured as structured
stdout/stderr/exit-code data, and a failed external program makes the CLI exit
non-zero.

.. code-block:: bash

   nadzoring thirdparty --help
   nadzoring thirdparty list
   nadzoring thirdparty show nmap
   nadzoring thirdparty check
   nadzoring thirdparty run ip --preset addr
   nadzoring thirdparty run nmap -sV example.com

Configuration
-------------

.. code-block:: toml

   [thirdparty]
   default_timeout = 30.0
   disabled = ["traceroute"]

   [thirdparty.tools.nmap]
   binary = "/usr/bin/nmap"
   description = "Custom nmap policy"
   enabled = true
   args = ["-Pn"]
   allowed_args = ["-sV", "-sC", "-p", "-T4", "-Pn"]
   blocked_args = ["--script"]
   timeout = 120.0
   presets = { quick = ["-T4", "-F"], service = ["-sV", "-sC"] }

Each ``[thirdparty.tools.<name>]`` table accepts:

- ``binary`` — executable name, absolute/relative path or ``~/...`` path;
- ``description`` — human-readable description shown by ``list``/``show``;
- ``enabled`` — disable execution while keeping configuration;
- ``args`` — default arguments prepended to every invocation;
- ``allowed_args`` — optional option prefixes; when non-empty only matching
  options (and positional values) are allowed;
- ``blocked_args`` — option prefixes rejected even when allowlisted;
- ``timeout`` — per-tool timeout in seconds (maximum 3600);
- ``presets`` — named argument groups selected with ``--preset``.

Top-level ``disabled`` disables built-in or custom tools. Invalid entries are
ignored so a partial configuration never breaks unrelated commands.

Commands
--------

``thirdparty list [--available]``
   List configured tools with binary path, availability, timeout, argument
   policy and presets. ``--available`` keeps only executables present locally.

``thirdparty show TOOL``
   Show the effective configuration and policy for one tool.

``thirdparty check [TOOL]``
   Check whether one or all configured executables are available.

``thirdparty run TOOL [--preset NAME] [--timeout SECONDS] [ARGUMENTS...]``
   Execute a tool and return structured fields: ``tool``, ``command``,
   ``argv``, ``preset``, ``status`` (``ok``/``failed``/``timeout``/``error``),
   ``ok``, ``exit_code``, ``duration_ms``, ``stdout``, ``stderr``,
   ``timed_out`` and ``error``. Arguments after the tool name are passed
   verbatim without a shell; use ``--`` before arguments that collide with
   Nadzoring's own options when needed.

Examples::

   nadzoring thirdparty run curl -sS -I https://example.com
   nadzoring thirdparty run ip addr show
   nadzoring thirdparty run ping -c 1 example.com --timeout 5
   nadzoring thirdparty list -o json
