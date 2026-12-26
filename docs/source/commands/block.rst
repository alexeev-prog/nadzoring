Blocking Diagnostics (block / rkn)
==================================

The ``block`` group provides read-only diagnostics for suspected Roskomnadzor
(RKN) and ISP filtering.  The same group is registered under the short alias
``rkn``::

   nadzoring block --help
   nadzoring rkn check example.com

The commands do not change DNS settings, routing, firewall rules, or TLS
behaviour.  They answer a narrower question: **which layer of the path failed,
and what evidence supports that conclusion?**

----

How detection works
-------------------

DNS layer
~~~~~~~~~

``block dns`` resolves a name through the operating system resolver and
through an out-of-band control path: DNS-over-HTTPS by default, with public
UDP resolvers as a fallback.  The following outcomes are distinguished:

- ``dns_blocked`` — the system resolver fails (``NXDOMAIN``, ``SERVFAIL`` or
  a timeout), while the control path returns records.
- ``dns_sinkhole`` — the system resolver returns ``0.0.0.0``, a loopback or
  private address, or a known block-page network such as ``78.17.32.0/19`` or
  ``109.70.27.0/24``.
- ``dns_divergent`` — both paths answer, but with disjoint address sets.  This
  is reported as suspicious, not proven: CDN and geolocation routing produce
  the same pattern.
- ``dns_unverified`` — the system path answered, but no control path was
  available.

When a sinkhole or blocked DNS answer is detected, the transport probes use
the control-resolved addresses.  This separates a DNS-only block from an
IP-level block.

TCP layer
~~~~~~~~~

``block tcp`` connects to every resolved address separately.  A completed
handshake is ``tcp_connected``.  Timeouts and resets on every address are
reported as ``tcp_filtered``; a refused connection only proves that the port
is reachable and closed, so it is not treated as a block.

TLS/SNI layer
~~~~~~~~~~~~~

``block tls`` performs two handshakes to the same address:

1. with the real server name in the TLS ClientHello (SNI);
2. with SNI omitted, or with a neutral ``--sni-control`` name.

The canonical DPI-on-SNI signature is: TCP connects, the real-SNI handshake is
reset or silently dropped, and the control handshake succeeds.  The command
also reports a certificate that does not cover the requested host, which is
consistent with TLS interception (corporate proxies produce the same result).

HTTP layer
~~~~~~~~~~

``block http`` follows redirects and inspects a bounded body preview.  A
response is treated as a block page when it returns HTTP ``451``, redirects to
a known block-page host, or contains specific markers such as
«доступ ограничен».  A marker on an ordinary ``200`` page is reported as
evidence but is not sufficient on its own.

QUIC layer
~~~~~~~~~~

``block quic`` sends a QUIC long-header probe with a reserved version.  A
Version Negotiation response proves that UDP/443 is passing.  A timeout is
reported as suspicious, not as proof: servers may ignore invalid probes and
some paths silently drop UDP.

Registry and provider
~~~~~~~~~~~~~~~~~~~~~

``block registry`` queries the community ``reestr.rublacklist.net`` mirror.
The official registry has no public query API, so the result is marked
``official: false``.  A registry entry is a legal restriction; it does not prove
that the current ISP enforces it.

``block provider`` reports the current public IP, ASN, organization, local
outbound IP and default gateway.  This helps distinguish a local resolver or
router issue from an operator-wide policy.

----

Command reference
-----------------

``block check``
~~~~~~~~~~~~~~~

.. code-block:: text

   nadzoring block check TARGET [TARGET ...] [OPTIONS]

Runs the DNS, TCP, TLS, HTTP and QUIC layers and prints one summary row per
target plus one row per layer.

Options:

.. list-table::
   :header-rows: 1
   :widths: 24 60

   * - Option
     - Description
   * - ``--port`` / ``-p``
     - Override the target TCP port (default: from the URL, otherwise 443).
   * - ``--no-http``
     - Skip the HTTP block-page probe.
   * - ``--no-quic``
     - Skip the QUIC/UDP-443 probe.
   * - ``--registry``
     - Also query the public Rublacklist mirror.  The mirror is downloaded per
       target; this is slower than the network probes.
   * - ``--control-resolver``
     - Public UDP resolver used as a control path (repeatable).
   * - ``--no-doh``
     - Disable DNS-over-HTTPS as the primary control path.
   * - ``--sni-control``
     - Neutral SNI for the TLS control handshake.
   * - ``--summary-only``
     - Print only the summary row per target.

Examples:

.. code-block:: bash

   nadzoring block check example.com
   nadzoring rkn check https://example.com/path --summary-only
   nadzoring block check example.com --registry --output json
   nadzoring block check example.com --no-quic --timeout 20

``block dns``, ``block tcp``, ``block tls``, ``block http``, ``block quic``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Each command runs one layer and returns a single row per target:

.. code-block:: bash

   nadzoring block dns example.com
   nadzoring block tcp example.com --port 443
   nadzoring block tls example.com --sni-control control.example
   nadzoring block http https://example.com/
   nadzoring block quic example.com

``block provider``
~~~~~~~~~~~~~~~~~~

.. code-block:: bash

   nadzoring block provider
   nadzoring block provider --timeout 15 --output json

``block registry``
~~~~~~~~~~~~~~~~~~

.. code-block:: bash

   nadzoring block registry example.com
   nadzoring block registry example.com --no-dpi

``block protocols``
~~~~~~~~~~~~~~~~~~~

Probes a set of TCP service ports and QUIC/443.  A closed port is reported as
``port_closed`` and is not treated as filtering; only timeouts and resets on
an otherwise reachable path are suspicious.

.. code-block:: bash

   nadzoring block protocols example.com
   nadzoring block protocols example.com --ports 80,443,22,25565

``block methods``
~~~~~~~~~~~~~~~~~

Lists documented blocking techniques and their observable signatures.  Use
``--layer`` to filter the catalogue:

.. code-block:: bash

   nadzoring block methods
   nadzoring block methods --layer tls

----

Output schema
-------------

Every command returns an array of rows with stable keys:

.. code-block:: json

   [
     {
       "target": "example.com",
       "layer": "summary",
       "status": "blocked",
       "reason": "tls_sni_blocked",
       "detail": "Real-SNI handshake was reset ...",
       "confidence": "high",
       "duration_ms": 1234.56
     }
   ]

``layer`` is ``summary`` for the verdict row and one of ``network``, ``dns``,
``tcp``, ``tls``, ``http``, ``quic``, ``registry`` or ``provider`` for evidence
rows.  ``status`` is ``ok``, ``blocked``, ``suspicious``, ``listed``,
``inconclusive``, ``skipped`` or ``error``.  Parse ``reason`` rather than the
human-readable ``detail``.

Common verdict tokens:

.. list-table::
   :header-rows: 1
   :widths: 28 62

   * - Verdict
     - Meaning
   * - ``not_blocked``
     - Every completed layer passed.
   * - ``dns_blocked``
     - DNS filtering; transport to control-resolved addresses may still work.
   * - ``dns_sinkholed``
     - DNS returned a sinkhole or block-page address.
   * - ``ip_blocked``
     - TCP could not connect to any resolved address.
   * - ``tls_sni_blocked``
     - TCP and the control TLS handshake work, but the real-SNI handshake does not.
   * - ``tls_intercepted``
     - A handshake completed with a certificate that does not cover the host.
   * - ``http_blockpage`` / ``http_legal_block``
     - A block page or HTTP 451 was observed.
   * - ``partial_block``
     - QUIC/UDP-443 looks filtered while HTTPS works.
   * - ``registry_listed``
     - The domain is present in the community registry mirror.
   * - ``network_down``
     - The control connection also failed; the local network is down.
   * - ``inconclusive``
     - The evidence is insufficient for a stronger claim.

----

Limitations
-----------

- A timeout is not proof.  A down server, a host firewall and a middlebox can
  produce the same TCP, TLS or QUIC result.  Confidence is reported separately.
- CDN and geolocation routing can make DNS answers differ without filtering.
- DNS caches may keep a previous answer for the TTL duration.
- Corporate TLS inspection produces the same certificate-mismatch signature as
  a network middlebox.
- ECH hides the SNI; in that case the TLS layer reports what it can observe and
  the other layers become more important.
- The registry mirror is community-maintained and may lag behind the official
  registry.  The result is always marked ``official: false``.
- Provider and registry commands send the target or public IP to third-party
  services.  Use ``--no-doh``, ``--no-http``, ``--no-quic`` or omit
  ``--registry`` when that is not acceptable.

The commands are diagnostic only.  They do not provide circumvention
instructions and do not modify the system.

----

block status
------------

Return one verdict row per target and a script-friendly exit code:

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Exit code
     - Meaning
   * - ``0``
     - Not blocked
   * - ``1``
     - Suspicious or listed (registry, divergence, interception)
   * - ``2``
     - Blocked
   * - ``3``
     - Inconclusive
   * - ``4``
     - Error or invalid target

.. code-block:: bash

   nadzoring block status example.com
   nadzoring block status example.com --registry -o json

block report
------------

Build a full layer-by-layer report.  Combine with Markdown or HTML output and
``--save`` to produce an attachable report::

   nadzoring block report example.com -o markdown --save block-report.md
   nadzoring block report example.com -o html --save block-report.html
