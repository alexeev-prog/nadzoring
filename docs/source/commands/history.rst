History and Trend Commands
==========================

Observations are stored as JSON Lines, one record per line, with the shape::

   {"timestamp": "...", "kind": "http", "target": "https://example.com",
    "status": "ok", "latency_ms": 123.4, "details": {...}}

The default file is ``$XDG_STATE_HOME/nadzoring/history.jsonl``.  Monitoring,
latency sampling and availability checks append to the same file, so one set
of commands can inspect all of them.

.. code-block:: bash

   nadzoring history --help
   nadzoring history path
   nadzoring history show --hours 24 --kind http --limit 20
   nadzoring history summary --hours 24
   nadzoring history trend --metric latency
   nadzoring history trend --metric success -f ./history.jsonl
