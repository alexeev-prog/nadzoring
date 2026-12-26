Web Dashboard Commands
======================

The ``web`` group provides the local dashboard server and its credential
management commands.

.. code-block:: bash

   nadzoring web --help
   nadzoring web serve [OPTIONS]
   nadzoring web auth setup [OPTIONS]
   nadzoring web auth status [OPTIONS]

``nadzoring web serve``
-----------------------

Start the local aiohttp dashboard. It serves the SPA, the JSON API, generated
reports and the activity log.

**Options:**

.. list-table::
   :header-rows: 1
   :widths: 25 70 15

   * - Option
     - Description
     - Default
   * - ``--host TEXT``
     - Bind address. ``[web].host`` or ``127.0.0.1`` is used when omitted.
     - ``127.0.0.1``
   * - ``--port INTEGER``
     - TCP port (1–65535). ``[web].port`` or ``8765`` is used when omitted.
     - ``8765``
   * - ``--open``
     - Open the dashboard in the default browser after starting.
     - ``False``
   * - ``--allow-remote``
     - Allow a non-loopback bind. Requires a valid authentication store.
     - ``False``
   * - ``--insecure-remote``
     - Allow a non-loopback bind without authentication (unsafe; only for
       isolated trusted networks).
     - ``False``
   * - ``--debug``
     - Run without authentication even when a credential store exists.
       Intended for local development; a non-loopback bind also requires
       ``--insecure-remote``.
     - ``False``
   * - ``--auth-file PATH``
     - Credential store path (password + TOTP).
     - ``[web].auth_file`` or XDG config path
   * - ``--reports-dir PATH``
     - Directory for generated report files and ``index.json``.
     - ``[web].reports_dir`` or XDG state ``reports/``
   * - ``--log-file PATH``
     - JSONL activity/audit log path.
     - ``[web].log_file`` or XDG state ``web-events.jsonl``
   * - ``--session-hours FLOAT``
     - Authenticated session lifetime in hours (0.01–720).
     - ``[web].session_hours`` or ``24``
   * - ``--cookie-secure / --no-cookie-secure``
     - Mark the session cookie ``Secure`` and emit HSTS. Enable behind HTTPS.
     - ``[web].cookie_secure`` or ``False``
   * - ``--quiet``
     - Suppress the startup banner (still logs to the activity file).
     - ``False``

``--proxy``, ``--save``, ``--output``, ``--no-color`` and ``--verbose`` are
available through the shared CLI decorator but are not needed for the server.

The Prometheus endpoint is controlled by ``[web]`` configuration and the
environment:

- ``metrics_enabled`` (default ``true``) enables ``GET /metrics``;
- ``metrics_token`` or ``NADZORING_METRICS_TOKEN`` requires
  ``Authorization: Bearer <token>``;
- ``NADZORING_METRICS_TOKEN_FILE`` reads the bearer token from an owner-only
  file (recommended for Docker secrets, Kubernetes and systemd).

Example::

   $ nadzoring web serve
   Nadzoring dashboard: http://127.0.0.1:8765 (local, no authentication)

   $ nadzoring web serve --host 127.0.0.1 --port 9000 \
       --auth-file ~/.config/nadzoring/web_auth.json --cookie-secure

   $ nadzoring web serve --debug
   Nadzoring dashboard: http://127.0.0.1:8765 (debug mode, authentication disabled)

Creating a dashboard user
-------------------------

The dashboard stores exactly one login in the credential file
(``$XDG_CONFIG_HOME/nadzoring/web_auth.json`` by default). Create it before
starting the server when you want authentication:

1. Run ``nadzoring web auth setup``. The command prompts for a password twice
   (8–1024 characters). Pass ``--username NAME`` to choose the login name
   (default ``admin``), or ``--no-totp`` for password-only login.
2. Save the generated ``totp_secret`` or ``otpauth://totp/Nadzoring:...`` URI
   into an authenticator application. The secret is shown once and is stored
   in the owner-only credential file.
3. Start (or restart) ``nadzoring web serve``. Because a valid credential
   store exists, the dashboard opens the sign-in screen and asks for the
   username, password and six-digit code.

Non-interactive provisioning::

   printf '%s\n' "$PASSWORD" | nadzoring web auth setup \
       --username admin --password-stdin
   nadzoring web auth status

The sign-in form is shown only when a valid user is present in the credential
store. If no store exists (or ``--debug`` disables authentication), the
dashboard opens directly in local mode; a corrupt or unreadable store fails
closed and shows an initialization error instead of an unusable login form.
Use ``--force`` to replace an existing user.

``nadzoring web auth setup``
----------------------------

Create or overwrite a password and TOTP credential store.

**Options:**

.. list-table::
   :header-rows: 1
   :widths: 25 75

   * - Option
     - Description
   * - ``--username TEXT``
     - Login name (1–64 letters, digits, dots, dashes, underscores).
       Default ``admin``.
   * - ``--auth-file PATH``
     - Destination credential file.
   * - ``--force``
     - Overwrite an existing credential store.
   * - ``--no-totp``
     - Disable TOTP and use password-only login.
   * - ``--password-stdin``
     - Read the password from standard input for non-interactive provisioning.

The command prompts for a password twice when ``--password-stdin`` is not
given. Its JSON/table output contains the generated ``totp_secret`` and
``otp_uri`` (shown once) for import into an authenticator application.

``nadzoring web auth status``
-----------------------------

Inspect the resolved credential file without revealing secrets. The output
reports ``auth_file``, ``exists``, ``valid``, ``username``, ``totp_enabled``
and an ``error`` when the file is corrupt.

See :doc:`../web_dashboard` for the full UI guide, configuration, security
model and HTTP API reference, and :doc:`../deployment` for Docker, Compose,
Nginx, Prometheus, Grafana, Kubernetes and systemd deployment instructions.