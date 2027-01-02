Configuration Commands
======================

Nadzoring reads optional defaults from ``nadzoring.toml``.  The path is
resolved from ``--config``, then ``NADZORING_CONFIG``, then
``$XDG_CONFIG_HOME/nadzoring/nadzoring.toml`` (falling back to
``~/.config/nadzoring/nadzoring.toml``).  Missing or malformed files never
stop a command: built-in defaults are used instead.

.. code-block:: bash

   nadzoring config --help

----

config show
-----------

Print the effective configuration and the file it came from.

.. code-block:: bash

   nadzoring config show
   nadzoring --config ./nadzoring.toml config show -o json

config path
-----------

Print the resolved configuration path and whether the file exists.

config init
-----------

Write a commented template.  Existing files are preserved unless ``--force``
is passed.

.. list-table::
   :header-rows: 1
   :widths: 25 15 60

   * - Option
     - Default
     - Description
   * - ``--path``
     - XDG config dir
     - Destination file
   * - ``--force``
     - off
     - Overwrite an existing file

Supported keys
--------------

.. code-block:: toml

   [cli]
   output = "table"
   no_color = false
   proxy = "socks5://127.0.0.1:1080"

   [timeouts]
   timeout = 30.0
   connect = 5.0
   read = 10.0

   [dns]
   nameservers = ["8.8.8.8", "1.1.1.1"]

   [monitor]
   interval = 60.0
   webhook_url = "https://example.com/alerts"
   history_file = "~/.local/state/nadzoring/history.jsonl"

   [thirdparty]
   default_timeout = 30.0
   disabled = ["traceroute"]

   [thirdparty.tools.nmap]
   binary = "/usr/bin/nmap"
   description = "Network scanner"
   enabled = true
   args = ["-Pn"]
   allowed_args = ["-sV", "-p", "-T4"]
   blocked_args = ["--script"]
   timeout = 120.0
   presets = { quick = ["-T4", "-F"], service = ["-sV"] }

   [web]
   host = "127.0.0.1"
   port = 8765

   [mcp]
   allow_mutating = false
   host = "127.0.0.1"
   port = 8766

Proxy and timeout precedence
----------------------------

1. Explicit command-line options (``--timeout``, ``--connect-timeout``,
   ``--read-timeout``, ``--proxy``).
2. ``NADZORING_PROXY`` environment variable for proxies.
3. Values from ``nadzoring.toml``.
4. Built-in defaults.

The root ``--proxy`` option applies to every command, including library
connectors that use ``urllib`` and ``requests``.
