"""Authenticated encryption helpers for data stored at rest.

The dashboard uses these helpers to encrypt pipeline definitions, pipeline
version snapshots, run records, artifacts and saved command results with
AES-256-GCM.  Every encrypted value is bound to a purpose-specific AAD so
ciphertexts cannot be swapped between stores.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import secrets
import string
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from nadzoring.logger import get_logger
from nadzoring.utils.storage import atomic_write_json, atomic_write_text

logger = get_logger(__name__)

ENCRYPTED_FORMAT: str = "nadzoring-encrypted"
ENCRYPTED_VERSION: int = 1
ENCRYPTION_ALGORITHM: str = "AES-256-GCM"
STORAGE_KEY_BYTES: int = 32
_NONCE_BYTES: int = 12
_STORAGE_KEY_FILENAME: str = "storage.key"
_OWNER_ONLY_MODE: int = 0o600
_FILE_MODE_MASK: int = 0o777
_GROUP_OTHER_WRITE_BITS: int = 0o77


class StorageEncryptionError(ValueError):
    """Raised when encrypted storage data or its key is invalid."""


class StorageDataError(StorageEncryptionError):
    """Raised when a stored JSON document is malformed or unreadable."""


def storage_key_path(base_path: str | Path) -> Path:
    """Return the default storage key path next to a store or log file.

    Args:
        base_path: Store or log file path in the state directory.

    Returns:
        Path to ``storage.key`` in the same parent directory.
    """
    return Path(base_path).expanduser().parent / _STORAGE_KEY_FILENAME


def generate_storage_key() -> bytes:
    """Generate a fresh random 256-bit storage key."""
    return secrets.token_bytes(STORAGE_KEY_BYTES)


def encode_storage_key(key: bytes) -> str:
    """Encode a storage key as base64 text.

    Raises:
        TypeError: When ``key`` is not bytes.
        StorageEncryptionError: When ``key`` is not 32 bytes long.
    """
    if not isinstance(key, bytes):
        raise TypeError("storage key must be bytes")
    if len(key) != STORAGE_KEY_BYTES:
        raise StorageEncryptionError(f"Storage key must be {STORAGE_KEY_BYTES} bytes")
    return base64.b64encode(key).decode("ascii")


def decode_storage_key(text: str) -> bytes:
    """Decode a base64 or hexadecimal storage key.

    Raises:
        TypeError: When ``text`` is not text.
        StorageEncryptionError: When the key cannot be decoded or is invalid.
    """
    if not isinstance(text, str):
        raise TypeError("storage key text must be a string")
    cleaned = text.strip()
    if len(cleaned) == STORAGE_KEY_BYTES * 2 and all(character in string.hexdigits for character in cleaned):
        key = bytes.fromhex(cleaned)
        if len(key) == STORAGE_KEY_BYTES:
            return key
    try:
        key = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise StorageEncryptionError("Invalid storage key encoding") from exc
    if len(key) != STORAGE_KEY_BYTES:
        raise StorageEncryptionError(f"Storage key must be {STORAGE_KEY_BYTES} bytes")
    return key


def _require_key(key: bytes) -> bytes:
    """Validate an encryption key type and length."""
    if not isinstance(key, bytes):
        raise TypeError("storage key must be bytes")
    if len(key) != STORAGE_KEY_BYTES:
        raise StorageEncryptionError(f"Storage key must be {STORAGE_KEY_BYTES} bytes")
    return key


def _require_aad(aad: str) -> bytes:
    """Validate and encode associated authenticated data."""
    if not isinstance(aad, str):
        raise TypeError("aad must be a string")
    if not aad:
        raise StorageEncryptionError("aad must not be empty")
    return aad.encode("utf-8")


def load_storage_key(path: str | Path, *, create: bool = False) -> bytes:
    """Load a storage key file, optionally generating it when absent.

    On POSIX systems overly permissive key files are tightened to ``0600``.
    Symlinked key files are refused to avoid key-redirection attacks.

    Args:
        path: Storage key file path.
        create: Create a new random key file when it does not exist.

    Returns:
        Decoded 32-byte encryption key.

    Raises:
        StorageEncryptionError: When the key file is unsafe, missing without
            ``create`` or contains an invalid key.
    """
    destination = Path(path).expanduser()
    if destination.is_symlink():
        raise StorageEncryptionError("Storage key path must not be a symlink")
    if not destination.exists():
        if not create:
            raise StorageEncryptionError(f"Storage key file not found: {destination}")
        key = generate_storage_key()
        try:
            atomic_write_text(destination, f"{encode_storage_key(key)}\n", mode=_OWNER_ONLY_MODE)
        except OSError as exc:
            raise StorageEncryptionError(f"Cannot write storage key file: {exc}") from exc
        return key
    if not destination.is_file():
        raise StorageEncryptionError("Storage key path is not a regular file")
    if os.name == "posix":
        mode = destination.stat().st_mode & _FILE_MODE_MASK
        if mode & _GROUP_OTHER_WRITE_BITS:
            logger.warning("Tightening overly permissive storage key permissions: %s", destination)
            try:
                destination.chmod(_OWNER_ONLY_MODE)
            except OSError as exc:
                raise StorageEncryptionError(f"Cannot secure storage key permissions: {exc}") from exc
    try:
        text = destination.read_text(encoding="utf-8")
    except OSError as exc:
        raise StorageEncryptionError(f"Cannot read storage key file: {exc}") from exc
    return decode_storage_key(text)


def is_encrypted_envelope(value: Any) -> bool:
    """Return whether a parsed JSON value is an encrypted storage envelope."""
    return isinstance(value, dict) and value.get("format") == ENCRYPTED_FORMAT


def encrypt_bytes(data: bytes, key: bytes, *, aad: str = "nadzoring-storage-v1") -> dict[str, Any]:
    """Encrypt bytes with AES-256-GCM and return a JSON-serialisable envelope.

    Raises:
        TypeError: When ``data`` is not bytes or ``key`` has an invalid type.
        StorageEncryptionError: When ``key`` has an invalid length or ``aad``
            is empty.
    """
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    validated = _require_key(key)
    associated = _require_aad(aad)
    nonce = os.urandom(_NONCE_BYTES)
    ciphertext = AESGCM(validated).encrypt(nonce, data, associated)
    return {
        "format": ENCRYPTED_FORMAT,
        "version": ENCRYPTED_VERSION,
        "algorithm": ENCRYPTION_ALGORITHM,
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }


def decrypt_bytes(envelope: Any, key: bytes, *, aad: str = "nadzoring-storage-v1") -> bytes:
    """Decrypt an encrypted envelope produced by :func:`encrypt_bytes`.

    Raises:
        TypeError: When ``key`` or ``aad`` has an invalid type.
        StorageEncryptionError: When the envelope is malformed, tampered with,
            uses a wrong key/AAD or fails authentication.
    """
    validated = _require_key(key)
    associated = _require_aad(aad)
    if not isinstance(envelope, dict):
        raise StorageEncryptionError("Encrypted envelope must be an object")
    if (
        envelope.get("format") != ENCRYPTED_FORMAT
        or envelope.get("version") != ENCRYPTED_VERSION
        or envelope.get("algorithm") != ENCRYPTION_ALGORITHM
    ):
        raise StorageEncryptionError("Unsupported encrypted storage envelope")
    nonce_text = envelope.get("nonce")
    ciphertext_text = envelope.get("ciphertext")
    if not isinstance(nonce_text, str) or not isinstance(ciphertext_text, str):
        raise StorageEncryptionError("Encrypted envelope is missing payload fields")
    try:
        nonce = base64.b64decode(nonce_text, validate=True)
        ciphertext = base64.b64decode(ciphertext_text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise StorageEncryptionError("Encrypted envelope has invalid base64") from exc
    if len(nonce) != _NONCE_BYTES or not ciphertext:
        raise StorageEncryptionError("Encrypted envelope has invalid payload sizes")
    try:
        return AESGCM(validated).decrypt(nonce, ciphertext, associated)
    except InvalidTag as exc:
        raise StorageEncryptionError("Encrypted storage data failed authentication") from exc


def encrypt_json_value(value: Any, key: bytes, *, aad: str) -> dict[str, Any]:
    """Serialise a JSON value and encrypt it into an envelope."""
    try:
        encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise TypeError("Storage value must be JSON serialisable") from exc
    return encrypt_bytes(encoded, key, aad=aad)


def decrypt_json_value(envelope: Any, key: bytes, *, aad: str) -> Any:
    """Decrypt an envelope and parse its JSON payload."""
    raw = decrypt_bytes(envelope, key, aad=aad)
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise StorageEncryptionError("Decrypted storage payload is not valid JSON") from exc


def write_storage_json(
    path: str | Path,
    value: Any,
    *,
    key: bytes | None,
    aad: str,
    encrypted: bool = True,
    mode: int = 0o600,
) -> Path:
    """Write a JSON document either encrypted or as plaintext atomically.

    Raises:
        StorageEncryptionError: When encryption is requested without a key.
    """
    destination = Path(path).expanduser()
    if encrypted:
        if key is None:
            raise StorageEncryptionError("Storage encryption key is required")
        envelope = encrypt_json_value(value, key, aad=aad)
        return atomic_write_json(destination, envelope, mode=mode)
    return atomic_write_json(destination, value, mode=mode)


def read_storage_json(path: str | Path, *, key: bytes | None, aad: str) -> Any:
    """Read a JSON document, transparently decrypting an envelope.

    Plaintext JSON documents remain readable for backward compatibility.

    Raises:
        StorageEncryptionError: When the document is encrypted and no key is
            available or decryption fails.
    """
    destination = Path(path).expanduser()
    try:
        raw = json.loads(destination.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise
    except (UnicodeDecodeError, ValueError) as exc:
        raise StorageDataError("Stored JSON document is malformed") from exc
    if is_encrypted_envelope(raw):
        if key is None:
            raise StorageEncryptionError("Encrypted storage requires a key")
        return decrypt_json_value(raw, key, aad=aad)
    return raw


def encode_storage_bytes(data: bytes, *, key: bytes | None, aad: str, encrypted: bool) -> bytes:
    """Encode arbitrary bytes for storage, encrypting when requested."""
    if not encrypted:
        return data
    if key is None:
        raise StorageEncryptionError("Storage encryption key is required")
    envelope = encrypt_bytes(data, key, aad=aad)
    return json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def decode_storage_bytes(raw: bytes, *, key: bytes | None, aad: str) -> bytes:
    """Decode stored bytes, decrypting an envelope when detected.

    Raises:
        StorageEncryptionError: When an encrypted payload is found and the key
            is missing or authentication fails.
    """
    if not raw.lstrip().startswith(b"{"):
        return raw
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        logger.warning("Cannot parse stored JSON payload: %s", exc)
        return raw
    if not is_encrypted_envelope(parsed):
        return raw
    if key is None:
        raise StorageEncryptionError("Encrypted storage requires a key")
    return decrypt_bytes(parsed, key, aad=aad)


def storage_path_is_encrypted(path: str | Path) -> bool:
    """Return whether an existing JSON file holds an encrypted envelope.

    Args:
        path: JSON document path.

    Returns:
        ``True`` when the file exists, parses as JSON and is an encrypted
        storage envelope; ``False`` when the file is missing or plaintext.

    Raises:
        StorageDataError: When an existing file cannot be read or parsed.
        StorageEncryptionError: When the file is unreadable.
    """
    destination = Path(path).expanduser()
    try:
        text = destination.read_text(encoding="utf-8")
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise StorageEncryptionError(f"Cannot read stored JSON document: {exc}") from exc
    try:
        raw = json.loads(text)
    except (UnicodeDecodeError, ValueError) as exc:
        raise StorageDataError("Stored JSON document is malformed") from exc
    return is_encrypted_envelope(raw)


def load_storage_json_auto(path: str | Path, *, key: bytes | None = None, aad: str) -> Any:
    """Load JSON, auto-discovering the sibling storage key when encrypted.

    Args:
        path: JSON document path.
        key: Explicit key or ``None`` to try ``storage.key`` next to the file.
        aad: Associated authenticated data for this store.

    Returns:
        Parsed JSON value.

    Raises:
        FileNotFoundError: When the document does not exist.
        StorageEncryptionError: When decryption fails or the key is missing.
    """
    destination = Path(path).expanduser()
    try:
        return read_storage_json(destination, key=key, aad=aad)
    except StorageEncryptionError:
        if key is not None:
            raise
        sibling = storage_key_path(destination)
        if not sibling.exists():
            raise
        return read_storage_json(destination, key=load_storage_key(sibling, create=False), aad=aad)


def write_storage_json_auto(
    path: str | Path,
    value: Any,
    *,
    key: bytes | None = None,
    encrypt: bool | None = None,
    aad: str,
    mode: int = 0o600,
) -> Path:
    """Write JSON, preserving encryption mode when ``encrypt`` is omitted.

    When ``encrypt`` is ``None`` an existing encrypted file stays encrypted
    and a new/plaintext file stays plaintext.  When encryption is requested
    and no key is supplied, a sibling ``storage.key`` is created or loaded.

    Args:
        path: Destination JSON path.
        value: JSON-serialisable value.
        key: Optional explicit encryption key.
        encrypt: ``True`` encrypt, ``False`` plaintext, ``None`` preserve mode.
        aad: Associated authenticated data for this store.
        mode: POSIX permissions for the written file.

    Returns:
        Written path.

    Raises:
        TypeError: When ``encrypt`` is not a boolean or ``None``.
        StorageEncryptionError: When encryption is requested without key
            availability or key creation fails.
    """
    if encrypt is not None and not isinstance(encrypt, bool):
        raise TypeError("encrypt must be a boolean or None")
    destination = Path(path).expanduser()
    existing_encrypted = False
    if encrypt is None:
        existing_encrypted = storage_path_is_encrypted(destination)
        use_encrypted = existing_encrypted
    else:
        use_encrypted = encrypt
        if use_encrypted:
            existing_encrypted = destination.exists() and storage_path_is_encrypted(destination)
    use_key = key
    if use_encrypted and use_key is None:
        use_key = load_storage_key(storage_key_path(destination), create=not existing_encrypted)
    return write_storage_json(
        destination,
        value,
        key=use_key,
        aad=aad,
        encrypted=use_encrypted,
        mode=mode,
    )
