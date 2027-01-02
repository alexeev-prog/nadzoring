MCP Commands
============

The ``mcp`` group provides the optional MCP server, catalogue inspection and
client configuration snippets.  Install the extra first::

   pip install "nadzoring[mcp]"

.. code-block:: bash

   nadzoring mcp --help
   nadzoring mcp serve [OPTIONS]
   nadzoring mcp tools [OPTIONS]
   nadzoring mcp config [OPTIONS]
   nadzoring mcp inspector [OPTIONS] [EXTRA_ARGS]...

``nadzoring mcp serve``
-----------------------

Serve Nadzoring tools, prompts and resources over stdio (default) or loopback
Streamable HTTP.

**Options:**

.. list-table::
   :header-rows: 1
   :widths: 25 60 15

   * - Option
     - Description
     - Default
   * - ``--transport [stdio|http]``
     - Protocol transport.  HTTP requires MCP-purpose bearer tokens.
     - ``stdio``
   * - ``--host TEXT``
     - Loopback bind host for HTTP.  ``[mcp].host`` is used when omitted.
     - ``127.0.0.1``
   * - ``--port INTEGER``
     - HTTP port (1–65535).  ``[mcp].port`` is used when omitted.
     - ``8766``
   * - ``--allow-write``
     - Register gated mutating tools (crypto, config init, pipeline).
     - ``False``

Only loopback hosts (``127.0.0.1``, ``::1``, ``localhost``) are accepted for
HTTP; non-loopback binds are refused.  HTTP endpoints require
``Authorization: Bearer <MCP_TOKEN>`` where the token purpose is ``mcp`` or
``both``.

``nadzoring mcp tools``
-----------------------

List exposed tools, prompts and resources with their annotations.  The global
``-o json`` option returns structured JSON; the default is a table.  Tool
exposure follows ``[mcp].allow_mutating``.

.. code-block:: bash

   nadzoring mcp tools
   nadzoring mcp tools -o json

``nadzoring mcp config``
------------------------

Print ready-to-paste client JSON snippets for Claude Desktop and Cursor
(``mcpServers``) plus OpenCode (``mcp.servers``), in both stdio and HTTP
variants.  The command emits one JSON document with ``stdio`` and ``http``
sections, each keyed by ``claude_desktop``, ``cursor`` and ``opencode``.
Local stdio snippets contain the resolved absolute path to the ``nadzoring``
executable.  HTTP snippets always include an ``Authorization: Bearer ...``
header: by default the header contains ``<MCP_TOKEN>``; pass ``--token`` or set
``NADZORING_MCP_TOKEN`` to embed a real MCP-purpose token.  The OpenCode HTTP
variant uses ``"type": "remote"`` and sets ``"oauth": false`` so the bearer
header is used.

.. code-block:: bash

   nadzoring mcp config
   nadzoring mcp config --token "$NADZORING_MCP_TOKEN"
   nadzoring --config ~/.config/nadzoring/nadzoring.toml mcp config

``nadzoring mcp inspector``
---------------------------

Launch the official MCP Inspector (``npx --yes @modelcontextprotocol/inspector``).
Node.js and ``npx`` must be available.  The default web UI attaches to a stdio
server started from the resolved absolute ``nadzoring`` path; use ``--mode tui``
or ``--mode cli`` for terminal interfaces.  Extra arguments are passed through
to Inspector; use ``--`` to separate them from the Nadzoring options.

**Options:**

.. list-table::
   :header-rows: 1
   :widths: 25 60 15

   * - Option
     - Description
     - Default
   * - ``--transport [stdio|http]``
     - Transport used to connect Inspector.  HTTP requires a running loopback server and token.
     - ``stdio``
   * - ``--mode [web|cli|tui]``
     - Inspector interface.
     - ``web``
   * - ``--host TEXT``
     - Loopback host for HTTP.  ``[mcp].host`` is used when omitted.
     - ``127.0.0.1``
   * - ``--port INTEGER``
     - HTTP port.  ``[mcp].port`` is used when omitted.
     - ``8766``
   * - ``--token TEXT``
     - MCP bearer token for HTTP (or ``NADZORING_MCP_TOKEN``).
     - none
   * - ``--allow-write``
     - Expose gated mutating tools in stdio mode.
     - ``False``

.. code-block:: bash

   nadzoring mcp inspector
   nadzoring mcp inspector --mode cli -- --method tools/list
   nadzoring mcp inspector --transport http --token "$NADZORING_MCP_TOKEN"
