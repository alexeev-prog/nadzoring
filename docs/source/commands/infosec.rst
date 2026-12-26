Information Security Commands
=============================

The ``infosec`` group exposes cryptographic policy controls, remote TLS
posture auditing and offline hash utilities.

.. code-block:: bash

   nadzoring infosec --help

infosec policy
--------------

Show the effective `[security]` policy loaded from ``nadzoring.toml``:
cryptographic mode flag, minimum TLS version, forward-secrecy requirement,
minimum key size, allowed certificate hashes and the effective cipher profile.

infosec crypto-audit
--------------------

Connect to a TLS endpoint and validate the negotiated protocol version, cipher
suite forward secrecy and the presented certificate against the configured
policy.  Use ``--port`` for non-standard ports and ``--timeout`` /
``--connect-timeout`` for slow endpoints.

.. code-block:: bash

   nadzoring infosec crypto-audit example.com --port 443

infosec hash
------------

Compute a SHA-256, SHA-384 or SHA-512 digest for text or a file without
sending data over the network.

.. code-block:: bash

   nadzoring infosec hash "hello world"
   nadzoring infosec hash --algorithm sha512 --file ./artifact.bin

.. note::

   The cryptographic security policy is configured in the ``[security]``
   section of ``nadzoring.toml``::

      [security]
      crypto_mode = true
      min_tls_version = "1.3"
      require_forward_secrecy = true
      min_key_bits = 3072
      allowed_hashes = ["sha256", "sha384", "sha512"]
