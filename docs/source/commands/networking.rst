Networking Utilities
====================

The ``networking`` group contains offline address tools and small
name-resolution/service lookups.

.. code-block:: bash

   nadzoring networking --help

networking subnet
-----------------

Calculate network address, netmask, broadcast address, host range, capacity
and scope flags for an IPv4 or IPv6 CIDR block.

.. code-block:: bash

   nadzoring networking subnet 192.168.1.10/24
   nadzoring networking subnet 2001:db8::/64

networking mac
--------------

Validate a 48-bit MAC address in colon, hyphen, Cisco dotted or plain format
and report its OUI, multicast/unicast and local/global administration flags.

networking ip-info
------------------

Classify an IPv4/IPv6 address and show compressed/exploded forms, scope flags
(private, global, loopback, link-local, multicast, reserved, unspecified),
reverse pointer, integer value and maximum prefix length.

.. code-block:: bash

   nadzoring networking ip-info 192.168.1.10
   nadzoring networking ip-info 2001:db8::1 -o json

networking subnet-split
-----------------------

Split a CIDR block into smaller subnets with ``--prefix`` and an optional
``--limit`` (default 256, maximum 10000).

.. code-block:: bash

   nadzoring networking subnet-split 192.168.0.0/24 --prefix 26
   nadzoring networking subnet-split 2001:db8::/64 --prefix 66 --limit 8

networking cidr-contains
------------------------

Check whether an IP address belongs to a CIDR network. Add ``--within`` to
exit non-zero when the address is outside the network.

.. code-block:: bash

   nadzoring networking cidr-contains 192.168.1.0/24 192.168.1.42
   nadzoring networking cidr-contains 192.168.1.0/24 10.0.0.1 --within

networking mac-format
---------------------

Validate and format a MAC address in ``colon``, ``hyphen``, ``plain`` or
Cisco dotted notation.

.. code-block:: bash

   nadzoring networking mac-format aa-bb-cc-dd-ee-ff --style cisco

networking resolve
------------------

Resolve a hostname to its IPv4 address.

networking service
------------------

Map a TCP port number to its well-known service name.

Additional network commands in ``network-base`` include ``tcp-ping``
(repeated TCP connect latency/loss to a host with ``--port``/``--samples``)
and ``mtr`` (repeated traceroute with ``--cycles``, ``--max-hops``,
``--per-hop-timeout`` and ``--sudo``).

The same ``subnet`` and ``mac`` helpers are also available under the existing
``network-base`` group (``nadzoring network-base subnet`` and
``nadzoring network-base mac``), and ``http tls`` / ``security hash`` extend
the existing HTTP and security groups.
