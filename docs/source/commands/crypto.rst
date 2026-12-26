Cryptography, SSH and HTTPS Commands
====================================

.. note::

   See the :doc:`../cryptography` guide for algorithms, encrypted token
   formats, policy checks, dashboard workflows and operational limits.

The ``crypto`` group provides offline symmetric and asymmetric encryption,
key and certificate generation, certificate inspection, digital signatures,
OpenSSH key helpers, secure random generation and TLS/HTTPS/SSH endpoint
checks.

.. code-block:: bash

   nadzoring crypto --help

crypto encrypt / decrypt
------------------------

Encrypt text, a file or standard input with an authenticated symmetric cipher
(``aes-256-gcm`` or ``chacha20-poly1305``) and an scrypt-derived key.  The
command returns a versioned ``nzsym:v1:`` token and ``decrypt`` restores
UTF-8 text or base64 for binary data.

.. code-block:: bash

   nadzoring crypto encrypt --text "secret data" --passphrase "correct horse"
   nadzoring crypto encrypt --file ./artifact.bin --algorithm chacha20-poly1305 --passphrase "pass"
   nadzoring crypto decrypt "nzsym:v1:..." --passphrase "correct horse"

crypto asym-encrypt / asym-decrypt
----------------------------------

Encrypt data with hybrid RSA-OAEP (SHA-2 family) and AES-256-GCM using an RSA
public key PEM file, and decrypt the resulting ``nzasym:v1:`` token with the
matching private key.

.. code-block:: bash

   nadzoring crypto asym-encrypt --text "secret" --public-key public.pem
   nadzoring crypto asym-decrypt "nzasym:v1:..." --private-key private.pem

crypto keygen
-------------

Generate RSA, EC (P-256/P-384/P-521), Ed25519 or Ed448 key pairs and
optionally write PEM files.  Private key outputs are created with owner-only
``0600`` permissions.

.. code-block:: bash

   nadzoring crypto keygen --algorithm rsa --key-size 3072 --private-key-out key.pem --public-key-out pub.pem
   nadzoring crypto keygen --algorithm ec --curve secp384r1
   nadzoring crypto keygen --algorithm ed25519

crypto cert-create / cert-inspect
---------------------------------

Create a self-signed X.509 certificate with SAN entries and inspect PEM or DER
certificates against the active ``[security]`` policy (key strength, signature
hash, validity and optional hostname match).

.. code-block:: bash

   nadzoring crypto cert-create example.com --san www.example.com --days 365 --cert-out cert.pem --key-out key.pem
   nadzoring crypto cert-inspect --file cert.pem --hostname www.example.com
   nadzoring crypto cert-inspect --hostname example.com -- "$(cat cert.pem)"

crypto sign / verify
--------------------

Sign data with RSA-PSS, ECDSA or EdDSA and verify the base64 signature against
a public key PEM file.

.. code-block:: bash

   nadzoring crypto sign --text "release notes" --key private.pem --hash sha256
   nadzoring crypto verify --text "release notes" --signature "<base64>" --key public.pem

crypto ssh-keygen / ssh-fingerprint
-----------------------------------

Generate OpenSSH ``ed25519`` or ``rsa`` key pairs with optional comments and
write private/public key files (private key mode ``0600``).  Compute the
OpenSSH ``SHA256:`` fingerprint of a public key line or file.

.. code-block:: bash

   nadzoring crypto ssh-keygen --algorithm ed25519 --comment user@host --private-key-out id_ed25519 --public-key-out id_ed25519.pub
   nadzoring crypto ssh-fingerprint --file id_ed25519.pub

crypto random
-------------

Generate 1–1024 cryptographically secure random bytes encoded as hex or
base64.

.. code-block:: bash

   nadzoring crypto random --bytes 32 --encoding hex

crypto tls-audit / https-audit / ssh-banner
-------------------------------------------

Audit a TLS endpoint against the cryptographic policy, combine TLS, HTTP
security header and HSTS checks for an HTTPS URL, or read and parse an SSH
server banner.

.. code-block:: bash

   nadzoring crypto tls-audit example.com --port 443
   nadzoring crypto https-audit https://example.com
   nadzoring crypto ssh-banner example.com --port 22

.. note::

   Tokens and keys are offline unless a network audit command is used.
   Passphrases and private key material are never written to dashboard
   activity logs.
