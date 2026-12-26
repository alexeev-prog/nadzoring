ASN and BGP Commands
====================

ASN lookups use Team Cymru's DNS service (TXT records), so they need no API
key and no extra dependency.

asn ip
------

.. code-block:: bash

   nadzoring asn ip 8.8.8.8
   nadzoring asn ip 2001:4860:4860::8888

asn route-announce
------------------

Resolve the origin ASN and description for a CIDR prefix::

   nadzoring asn route-announce 8.8.8.0/24
