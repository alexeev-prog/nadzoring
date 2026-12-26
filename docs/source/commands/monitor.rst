Monitoring Commands
===================

The ``monitor`` group provides a unified loop for HTTP, TCP and certificate
checks.  Every cycle can be appended to a JSONL log, recorded in history and
sent to a webhook when a probe degrades or fails.

.. code-block:: bash

   nadzoring monitor --help

monitor http
------------

.. code-block:: bash

   nadzoring monitor http https://example.com --interval 30 --cycles 10 \
       --max-latency 500 --log-file monitor.jsonl --webhook https://hooks.example/alert

Options: ``--interval/-i``, ``--cycles/-c`` (0 = infinite), ``--expected-status``,
``--max-latency``, ``--log-file/-l``, ``--history``, ``--no-history``,
``--webhook``.

monitor tcp
-----------

Probe a TCP port, measure connect time and read the first banner line::

   nadzoring monitor tcp example.com:443 --interval 60 --log-file tcp.jsonl

Use ``--port/-p`` to override a ``host:port`` target.

monitor cert
------------

Track certificate expiry::

   nadzoring monitor cert example.com --days-before 14 --interval 3600

monitor run
-----------

Run a suite of targets from YAML or TOML::

   nadzoring monitor run monitor.yaml --cycles 3

.. code-block:: yaml

   interval: 60
   cycles: 0
   log_file: monitor.jsonl
   targets:
     - kind: http
       target: https://example.com
       expected_status: 200
     - kind: tcp
       target: example.com:443
     - kind: cert
       target: example.com
       days_before: 14

monitor report
--------------

Aggregate any generic monitoring log (JSONL) per target: samples,
success percentage, p50/p95 latency and last status::

   nadzoring monitor report monitor.jsonl --hours 24

monitor alert-webhook
---------------------

Send a test event through the webhook connector::

   nadzoring monitor alert-webhook https://hooks.example/alert --message "test"

Watch mode
----------

Commands with ``--watch`` (for example ``dns resolve``, ``network-base ping``,
``http status``, ``isitup is-down``) repeat themselves and annotate rows with
``cycle`` and ``change`` (``new``, ``same`` or ``changed``)::

   nadzoring network-base ping example.com --watch --interval 10 --cycles 5
