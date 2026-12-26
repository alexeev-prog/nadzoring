Cryptography Guide
==================

Nadzoring includes an offline cryptography toolkit and remote TLS/SSH audit
commands. The offline primitives are also exposed through the dashboard
cryptography view and ``/api/crypto/*`` endpoints. This guide documents the
algorithms, token formats, key and certificate handling, policy checks,
dashboard workflow and operational limits.

See :doc:`commands/crypto`, :doc:`commands/infosec` and
:doc:`web_dashboard` for the CLI/API reference details.

----

Safety model
------------

- **Offline by default.** Encryption, decryption, key generation, signing,
  verification, SSH helpers, random generation and certificate creation run
  locally without network access.
- **Endpoint audits are read-only.** ``tls-audit``, ``https-audit`` and
  ``ssh-banner`` connect to the target endpoint and inspect its response.
- **Private keys stay local.** CLI output options write private keys with
  owner-only ``0600`` permissions. Dashboard API responses never return private
  key material generated for key-pair/certificate endpoints that include it
  only when explicitly requested/returned by CLI; pipeline logs and results
  redact PEM private keys and names such as ``private_key``, ``password`` and
  ``passphrase`` (see :doc:`security`).
- **No password recovery.** There is no backdoor, escrow or key derivation from
  metadata. Lost passphrases or private keys mean the data cannot be decrypted.
- **Use strong passphrases.** Symmetric tokens derive a 256-bit key with scrypt
  (N=16384, r=8, p=1) and a random 16-byte salt; the passphrase is never stored.

----

Algorithms and parameters
--------------------------

.. list-table::
   :header-rows: 1
   :widths: 24 76

   * - Purpose
     - Supported values / construction
   * - Symmetric authenticated encryption
     - ``aes-256-gcm`` (default) or ``chacha20-poly1305``. 256-bit key derived
       with scrypt from a non-empty passphrase and random salt; 96-bit nonce;
       fixed associated data ``nadzoring-crypto-v1``.
   * - Hybrid asymmetric encryption
     - RSA-OAEP (MGF1 with SHA-256/384/512, selected ``--hash``) wrapping a
       random 256-bit data key; payload encrypted with AES-256-GCM.
   * - Key pairs
     - RSA 2048–8192 bits, EC ``secp256r1``/``secp384r1``/``secp521r1``,
       Ed25519, Ed448.
   * - Signatures
     - RSA-PSS (SHA-256/384/512), ECDSA (SHA-256/384/512), Ed25519/Ed448
       (pure EdDSA). Signatures are base64-encoded.
   * - Passwords (dashboard auth)
     - scrypt password hashes with random salt, owner-only credential store;
       RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30-second period, ±1 window).
   * - Hashing
     - SHA-256, SHA-384, SHA-512 for text or files (streamed in 64 KiB chunks).
   * - Certificate creation
     - Self-signed X.509 v3 with Common Name, SAN DNS names, BasicConstraints
       CA=false, digitalSignature/keyEncipherment KeyUsage, configurable
       validity 1–3650 days and signature hash.
   * - SSH helpers
     - OpenSSH Ed25519 or RSA (2048+ bits) key pairs, optional comment, SHA256
       public-key fingerprints (``SHA256:`` base64).
   * - Random bytes
     - CSPRNG via ``secrets.token_bytes``, 1–1024 bytes, hex or base64.
   * - Storage at rest (dashboard)
     - AES-256-GCM envelopes with purpose-bound AAD and a 32-byte key stored in
       ``storage.key`` (``0600``); see :doc:`security`.

----

Encrypted token formats
-----------------------

Both formats are versioned, URL-safe base64-encoded JSON payloads with a text
prefix.

**Symmetric token — ``nzsym:v1:``**::

   nzsym:v1:<base64(JSON)>
   JSON: {
     "algorithm": "aes-256-gcm" | "chacha20-poly1305",
     "salt": "<base64 16 bytes>",
     "nonce": "<base64 12 bytes>",
     "ciphertext": "<base64>"
   }

Decryption recomputes the scrypt key from the supplied passphrase and salt,
then verifies the GCM/Poly1305 authentication tag. A wrong passphrase or
modified token yields a generic decryption error.

**Hybrid asymmetric token — ``nzasym:v1:``**::

   nzasym:v1:<base64(JSON)>
   JSON: {
     "hash_algorithm": "sha256" | "sha384" | "sha512",
     "wrapped_key": "<base64 RSA-OAEP encrypted 32-byte key>",
     "nonce": "<base64 12 bytes>",
     "ciphertext": "<base64 AES-256-GCM ciphertext>"
   }

Asymmetric encryption requires an RSA public key; decryption requires the
matching RSA private key. The token records the OAEP hash so the decryptor uses
the same parameters.

Tokens are self-contained strings and can be stored in files, configuration or
transferred through chat; treat them as secrets. The dashboard CLI command can
encrypt text, a file or standard input and restore UTF-8 text or base64 for
binary data.

----

CLI recipes
-----------

Symmetric encryption::

   nadzoring crypto encrypt --text "secret data" --passphrase "correct horse"
   nadzoring crypto encrypt --file ./artifact.bin \
       --algorithm chacha20-poly1305 --passphrase "pass"
   nadzoring crypto decrypt "nzsym:v1:..." --passphrase "correct horse"

Key generation::

   nadzoring crypto keygen --algorithm rsa --key-size 3072 \
       --private-key-out key.pem --public-key-out pub.pem
   nadzoring crypto keygen --algorithm ec --curve secp384r1
   nadzoring crypto keygen --algorithm ed25519

Asymmetric encryption and signatures::

   nadzoring crypto asym-encrypt --text "secret" --public-key pub.pem
   nadzoring crypto asym-decrypt "nzasym:v1:..." --private-key key.pem
   nadzoring crypto sign --text "release notes" --key key.pem --hash sha256
   nadzoring crypto verify --text "release notes" --signature "<base64>" --key pub.pem

Certificate workflow::

   nadzoring crypto cert-create example.com --san www.example.com \
       --days 365 --cert-out cert.pem --key-out key.pem
   nadzoring crypto cert-inspect --file cert.pem --hostname www.example.com
   nadzoring crypto cert-inspect --hostname example.com -- "$(cat cert.pem)"

SSH and randomness::

   nadzoring crypto ssh-keygen --algorithm ed25519 --comment user@host \
       --private-key-out id_ed25519 --public-key-out id_ed25519.pub
   nadzoring crypto ssh-fingerprint --file id_ed25519.pub
   nadzoring crypto random --bytes 32 --encoding hex

Hashing (also under ``infosec`` and ``security``)::

   nadzoring infosec hash --algorithm sha512 --file ./artifact.bin
   nadzoring security hash "hello world"
   nadzoring infosec hash --file artifact.bin

----

Remote endpoint audits
----------------------

The cryptographic policy is configured in ``[security]``::

   [security]
   crypto_mode = true
   min_tls_version = "1.3"       # or "1.2"
   require_forward_secrecy = true
   min_key_bits = 3072           # RSA/DSA minimum; EC minimum is 256
   allowed_hashes = ["sha256", "sha384", "sha512"]

Inspect the effective policy::

   nadzoring infosec policy

Audit TLS and certificate posture::

   nadzoring infosec crypto-audit example.com --port 443
   nadzoring crypto tls-audit example.com --port 443
   nadzoring pentest tls example.com

Audit HTTPS headers/HSTS/TLS together::

   nadzoring crypto https-audit https://example.com
   nadzoring pentest headers https://example.com

Inspect an SSH server banner::

   nadzoring crypto ssh-banner example.com --port 22

``crypto_mode`` tightens the TLS client context (TLS floor, strong PFS cipher
profile, compression disabled, certificate and hostname verification enabled)
and is also reported by the OWASP runtime checks. The audit result includes
the negotiated TLS version, cipher, forward-secrecy flag, certificate checks
(key strength, signature hash, validity, hostname) and structured ``checks``
with pass/fail details.

----

Dashboard cryptography view
---------------------------

The **Cryptography** view offers:

- **Workflow** — a visual Alice → Bob scenario: RSA-2048 OAEP + AES-256-GCM
  encryption and Ed25519 signing/verification with editable participants,
  message and hash algorithm. Results include public-key fingerprints, an SVG
  workflow graph with sender/recipient lanes, a step timing chart and a
  resizable secret-free preview (message, ciphertext preview/length, decrypted
  text, signature preview, verification badge). Private keys are discarded and
  never returned by the API, logged or exported. Scenarios can be saved,
  loaded, edited and deleted in UI state.
- **Symmetric** — encrypt/decrypt text with the configured default cipher and
  passphrase.
- **Keys & certificates** — generate key pairs and self-signed certificates
  using the saved defaults; inspect PEM/DER certificates against the policy
  with optional hostname matching; hybrid RSA-OAEP + AES-256-GCM encrypt/decrypt
  for text or ``nzasym:v1:`` tokens.
- **Sign & verify** — sign text with a private key and verify against a public
  key.
- **SSH & random** — OpenSSH key pairs, SHA256 fingerprints and CSPRNG bytes
  in hex/base64.
- **Pipelines** — one-click cryptographic pipeline templates
  (``crypto-handshake``, ``crypto-audit``) or **Create pipeline from workflow**
  to turn the current scenario into an editable pipeline.

API endpoints are documented in :doc:`web_dashboard`;
private keys and passphrases are never written to the activity log. All
cryptographic operations are also covered by the OWASP 2026 self-audit,
including AES-256-GCM envelopes, TLS floor, scrypt/TOTP authentication and
secure random generation.

----

Python API
----------

.. code-block:: python

   from nadzoring.security import (
       asymmetric_decrypt,
       asymmetric_encrypt,
       create_self_signed_certificate,
       generate_keypair,
       hash_text,
       inspect_certificate,
       secure_random,
       sign_data,
       symmetric_decrypt,
       symmetric_encrypt,
       verify_signature,
   )

   token = symmetric_encrypt(b"secret", "passphrase", algorithm="aes-256-gcm")
   assert symmetric_decrypt(token, "passphrase") == b"secret"

   keypair = generate_keypair("rsa", key_size=3072)
   envelope = asymmetric_encrypt(b"secret", keypair["public_key_pem"])
   assert asymmetric_decrypt(envelope, keypair["private_key_pem"]) == b"secret"

   signature = sign_data(b"release notes", keypair["private_key_pem"])
   assert verify_signature(b"release notes", signature, keypair["public_key_pem"])

   cert = create_self_signed_certificate("example.com", san=("www.example.com",))
   report = inspect_certificate(cert["certificate_pem"], hostname="example.com")
   print(report["valid"], report["checks"])

   print(hash_text("hello")["digest"])
   print(secure_random(32, encoding="hex"))

   from nadzoring.security.crypto import CryptoPolicy, audit_tls

   policy = CryptoPolicy(min_tls_version="1.3", min_key_bits=3072)
   print(audit_tls("example.com", 443, policy=policy))

----

Limits and operational notes
----------------------------

- **Passphrases are not validated for strength** by the crypto commands; use a
  long unique passphrase and a password manager. The dashboard login does
  enforce 8–1024 characters.
- **scrypt cost dominates small-payload encryption.** Each ``nzsym`` encrypt or
  decrypt performs scrypt (~30 ms on a typical modern CPU in the benchmark
  environment). Throughput for small files is therefore KDF-bound; hashing
  large files with SHA-256 is much faster (see :doc:`benchmarks`).
- **RSA key generation is probabilistic and variable.** 2048–4096-bit key
  generation can take tens to hundreds of milliseconds; EC/Ed25519 are
  sub-millisecond.
- **Certificate validity bounds:** 1–3650 days; normal names up to 253
  characters; SAN entries must be non-empty. ``inspect_certificate`` validates
  against the active policy and reports key strength, signature hash, validity
  and hostname checks (wildcard DNS matching supported).
- **SSH:** Nadzoring generates OpenSSH-format keys without passphrase
  encryption; protect the private key file (``0600``) and prefer Ed25519.
- **No post-quantum algorithms** are currently implemented. Plan key rotation
  and keep the library current.
- **Remote audits need network access** and respect the command timeout
  (connect/read/lifetime). Self-signed/internal endpoints can be inspected
  with the non-verifying certificate command options where documented; policy
  audits remain strict.
- **Backups:** if dashboard encryption at rest is enabled, back up
  ``storage.key`` separately from state files. Without the key, encrypted
  pipelines, results and artifacts cannot be recovered.
