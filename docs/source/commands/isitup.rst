Availability Commands
=====================

isitup is-down
--------------

Check whether a website is currently reachable over HTTPS or HTTP, and report
the local uptime percentage from stored availability observations.  The check
uses your own network path and does not query third-party downtime trackers.

.. code-block:: bash

   nadzoring isitup is-down example.com
   nadzoring is-down example.com          # top-level alias
   nadzoring isitup is-down example.com --hours 24 --watch --cycles 5

Options: ``--hours`` (look-back window), ``--history``, ``--no-history``,
plus the shared ``--watch`` options.
