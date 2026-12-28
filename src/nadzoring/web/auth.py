"""Password, TOTP and auth-store primitives for the local web dashboard."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

from nadzoring.config import default_config_path
from nadzoring.history import utc_now
from nadzoring.web.storage import atomic_write_json

_SCHEME: str = "scrypt"
_SCRYPT_N: int = 16384
_SCRYPT_MIN_N: int = 1024
_SCRYPT_MAX_N: int = 1048576
_SCRYPT_R: int = 8
_SCRYPT_P: int = 1
_SCRYPT_MAX_R: int = 16
_MIN_HASH_BYTES: int = 16
_SCRYPT_DKLEN: int = 32
_SCRYPT_SALT_BYTES: int = 16
_MIN_PASSWORD_LENGTH: int = 8
_MAX_PASSWORD_LENGTH: int = 1024
_USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_TOTP_PERIOD: int = 30
_TOTP_DIGITS: int = 6
_TOTP_SECRET_BYTES: int = 20
_MIN_TOTP_SECRET_BYTES: int = 16
_TOTP_OFFSET_MASK: int = 0xF
_TOTP_BINARY_MASK: int = 0x7FFFFFFF
_TOTP_ISSUER: str = "Nadzoring"
_PRIVATE_FILE_MODE: int = 0o600


class AuthError(ValueError):
    """Raised when the authentication store cannot be read or validated."""


@dataclass(frozen=True)
class AuthConfig:
    """Stored dashboard credentials.

    Attributes:
        username: Login name.
        password_hash: Encoded scrypt password hash.
        totp_secret: Base32 TOTP secret, or ``None`` when TOTP is disabled.
        updated_at: ISO-8601 timestamp of the last credential update.
    """

    username: str
    password_hash: str
    totp_secret: str | None = None
    updated_at: str = ""

    @property
    def totp_enabled(self) -> bool:
        """Whether TOTP is required for this account."""
        return bool(self.totp_secret)

    def verify(self, username: str, password: str, totp: str | None = None) -> bool:
        """Verify a username, password and optional TOTP code.

        Args:
            username: Submitted login name.
            password: Submitted plaintext password.
            totp: Submitted TOTP code when TOTP is enabled.

        Returns:
            ``True`` only when every enabled factor matches.
        """
        username_ok = _constant_time_text_equal(username, self.username)
        password_ok = verify_password(password, self.password_hash)
        totp_ok = True if self.totp_secret is None else verify_totp(self.totp_secret, totp or "")
        return username_ok and password_ok and totp_ok

    def to_dict(self) -> dict[str, object]:
        """Return the JSON representation of the credential store."""
        return {
            "version": 1,
            "username": self.username,
            "password_hash": self.password_hash,
            "totp_secret": self.totp_secret,
            "updated_at": self.updated_at,
        }


def default_auth_path() -> Path:
    """Return the default dashboard auth-store path.

    Returns:
        ``web_auth.json`` in the Nadzoring XDG config directory.
    """
    return default_config_path().parent / "web_auth.json"


def _b64encode(value: bytes) -> str:
    """Encode bytes as standard base64 text."""
    return base64.b64encode(value).decode("ascii")


def _constant_time_text_equal(left: str, right: str) -> bool:
    """Compare two text values without leaking timing or raising on Unicode."""
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def _decode_secret(secret: str) -> bytes:
    """Decode a base32 TOTP secret.

    Args:
        secret: Base32 secret, optionally containing spaces or hyphens.

    Returns:
        Decoded secret bytes.

    Raises:
        ValueError: When the secret is empty or invalid base32.
    """
    cleaned = secret.strip().replace(" ", "").replace("-", "").upper()
    if not cleaned:
        raise ValueError("TOTP secret is empty")
    padding = "=" * (-len(cleaned) % 8)
    try:
        decoded = base64.b32decode(cleaned + padding, casefold=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid TOTP secret") from exc
    return decoded


def hash_password(password: str, *, salt: bytes | None = None) -> str:
    """Hash a password with scrypt and a random salt.

    Args:
        password: Plaintext password.
        salt: Optional explicit salt, mainly for deterministic tests.

    Returns:
        Encoded hash string containing parameters, salt and derived key.

    Raises:
        ValueError: When the password length is outside accepted bounds.
    """
    if not isinstance(password, str) or not _MIN_PASSWORD_LENGTH <= len(password) <= _MAX_PASSWORD_LENGTH:
        raise ValueError(
            f"Password must be between {_MIN_PASSWORD_LENGTH} and {_MAX_PASSWORD_LENGTH} characters",
        )
    password_salt = secrets.token_bytes(_SCRYPT_SALT_BYTES) if salt is None else salt
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=password_salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    return f"{_SCHEME}${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${_b64encode(password_salt)}${_b64encode(derived)}"


def _decode_hash_bytes(parts: list[str]) -> tuple[bytes, bytes]:
    salt = base64.b64decode(parts[4], validate=True)
    expected = base64.b64decode(parts[5], validate=True)
    return salt, expected


def _parse_password_hash(encoded: str) -> tuple[int, int, int, bytes, bytes]:
    """Parse an encoded password hash, rejecting unsafe parameters."""
    parts = encoded.split("$")
    if len(parts) != 6 or parts[0] != _SCHEME:
        raise ValueError("Unsupported password hash format")
    try:
        n_value = int(parts[1])
        r_value = int(parts[2])
        p_value = int(parts[3])
        salt, expected = _decode_hash_bytes(parts)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("Malformed password hash") from exc
    if not (
        _SCRYPT_MIN_N <= n_value <= _SCRYPT_MAX_N
        and 1 <= r_value <= _SCRYPT_MAX_R
        and 1 <= p_value <= 4
    ):
        raise ValueError("Unsafe password hash parameters")
    if len(salt) < 8 or len(expected) < _MIN_HASH_BYTES:
        raise ValueError("Malformed password hash")
    return n_value, r_value, p_value, salt, expected


def verify_password(password: str, encoded: str) -> bool:
    """Verify a plaintext password against an encoded scrypt hash.

    Args:
        password: Submitted plaintext password.
        encoded: Stored hash string.

    Returns:
        ``True`` when the password matches; malformed hashes return ``False``.
    """
    if not isinstance(password, str) or len(password) > _MAX_PASSWORD_LENGTH:
        return False
    try:
        n_value, r_value, p_value, salt, expected = _parse_password_hash(encoded)
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n_value,
            r=r_value,
            p=p_value,
            dklen=len(expected),
        )
    except (ValueError, TypeError, binascii.Error):
        return False
    return hmac.compare_digest(derived, expected)


def generate_totp_secret(length: int = _TOTP_SECRET_BYTES) -> str:
    """Generate a random unpadded base32 TOTP secret.

    Args:
        length: Number of random bytes (at least 16).

    Returns:
        Uppercase base32 secret.

    Raises:
        ValueError: When ``length`` is too small.
    """
    if length < _MIN_TOTP_SECRET_BYTES:
        raise ValueError(f"TOTP secret length must be at least {_MIN_TOTP_SECRET_BYTES} bytes")
    return base64.b32encode(secrets.token_bytes(length)).decode("ascii").rstrip("=")


def totp_code(
    secret: str,
    *,
    timestamp: float | None = None,
    digits: int = _TOTP_DIGITS,
    period: int = _TOTP_PERIOD,
) -> str:
    """Compute a time-based one-time password (RFC 6238, HMAC-SHA1).

    Args:
        secret: Base32 secret.
        timestamp: UNIX timestamp; current time when omitted.
        digits: Number of output digits.
        period: Time step in seconds.

    Returns:
        Zero-padded one-time password.

    Raises:
        ValueError: When inputs are invalid.
    """
    if not 1 <= digits <= 10:
        raise ValueError("TOTP digits must be between 1 and 10")
    if period <= 0:
        raise ValueError("TOTP period must be positive")
    now = time.time() if timestamp is None else timestamp
    if now < 0:
        raise ValueError("TOTP timestamp must not be negative")
    key = _decode_secret(secret)
    counter = int(now // period)
    digest = hmac.new(key, counter.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = digest[-1] & _TOTP_OFFSET_MASK
    binary = int.from_bytes(digest[offset : offset + 4], "big") & _TOTP_BINARY_MASK
    return str(binary % (10**digits)).zfill(digits)


def verify_totp(
    secret: str,
    code: str,
    *,
    timestamp: float | None = None,
    window: int = 1,
    digits: int = _TOTP_DIGITS,
    period: int = _TOTP_PERIOD,
) -> bool:
    """Verify a TOTP code with a configurable time-step window.

    Args:
        secret: Base32 secret.
        code: Submitted one-time password.
        timestamp: UNIX timestamp; current time when omitted.
        window: Number of time steps tolerated in either direction.
        digits: Number of code digits.
        period: Time step in seconds.

    Returns:
        ``True`` when the code matches within the window.
    """
    if window < 0 or not isinstance(code, str):
        return False
    candidate = code.strip()
    if not candidate.isascii() or not candidate.isdigit() or len(candidate) != digits:
        return False
    now = time.time() if timestamp is None else timestamp
    try:
        for offset in range(-window, window + 1):
            expected = totp_code(secret, timestamp=now + offset * period, digits=digits, period=period)
            if _constant_time_text_equal(candidate, expected):
                return True
    except ValueError:
        return False
    return False


def totp_uri(secret: str, username: str, *, issuer: str = _TOTP_ISSUER) -> str:
    """Build an ``otpauth://`` provisioning URI for authenticator apps.

    Args:
        secret: Base32 TOTP secret.
        username: Account label.
        issuer: Token issuer name.

    Returns:
        Provisioning URI with algorithm, digits and period parameters.
    """
    _decode_secret(secret)
    clean_secret = secret.strip().replace(" ", "").replace("-", "").upper().rstrip("=")
    label = quote(f"{issuer}:{username}", safe="")
    issuer_encoded = quote(issuer, safe="")
    return (
        f"otpauth://totp/{label}?secret={clean_secret}&issuer={issuer_encoded}"
        f"&algorithm=SHA1&digits={_TOTP_DIGITS}&period={_TOTP_PERIOD}"
    )


def _validated_password_hash(password_hash: object) -> str:
    """Validate a stored password hash and return it as text."""
    if not isinstance(password_hash, str):
        raise AuthError("Authentication store has no password hash")
    try:
        _parse_password_hash(password_hash)
    except ValueError as exc:
        raise AuthError("Authentication store has an invalid password hash") from exc
    return password_hash


def _validated_totp_secret(totp_secret: object) -> str | None:
    """Validate an optional stored TOTP secret."""
    if totp_secret is None:
        return None
    if not isinstance(totp_secret, str):
        raise AuthError("Authentication store has an invalid TOTP secret")
    try:
        _decode_secret(totp_secret)
    except ValueError as exc:
        raise AuthError("Authentication store has an invalid TOTP secret") from exc
    return totp_secret


def _config_from_mapping(data: object) -> AuthConfig:
    """Validate a parsed auth-store mapping."""
    if not isinstance(data, dict):
        raise AuthError("Authentication store must be a JSON object")
    username = data.get("username")
    updated_at = data.get("updated_at", "")
    if not isinstance(username, str) or not _USERNAME_PATTERN.fullmatch(username):
        raise AuthError("Authentication store has an invalid username")
    password_hash = _validated_password_hash(data.get("password_hash"))
    totp_secret = _validated_totp_secret(data.get("totp_secret"))
    if not isinstance(updated_at, str):
        raise AuthError("Authentication store has an invalid timestamp")
    return AuthConfig(username=username, password_hash=password_hash, totp_secret=totp_secret, updated_at=updated_at)


def load_auth(path: str | Path | None = None) -> AuthConfig | None:
    """Load the credential store.

    Args:
        path: Explicit path, or the default XDG location.

    Returns:
        Parsed credentials, or ``None`` when the file does not exist.

    Raises:
        AuthError: When an existing file is unreadable or invalid.
    """
    destination = default_auth_path() if path is None else Path(path).expanduser()
    try:
        raw = destination.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except UnicodeDecodeError as exc:
        raise AuthError("Authentication store is not valid UTF-8") from exc
    except OSError as exc:
        raise AuthError(f"Cannot read authentication store: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise AuthError("Authentication store is not valid JSON") from exc
    return _config_from_mapping(data)


def save_auth(config: AuthConfig, path: str | Path | None = None) -> Path:
    """Atomically save credentials with owner-only permissions.

    Args:
        config: Credentials to persist.
        path: Explicit path, or the default XDG location.

    Returns:
        The written path.
    """
    destination = default_auth_path() if path is None else Path(path).expanduser()
    return atomic_write_json(destination, config.to_dict(), mode=_PRIVATE_FILE_MODE)


def setup_auth(
    username: str,
    password: str,
    *,
    path: str | Path | None = None,
    enable_totp: bool = True,
) -> tuple[AuthConfig, str | None]:
    """Create and persist a new dashboard credential store.

    Args:
        username: Login name.
        password: Plaintext password (8-1024 characters).
        path: Explicit auth-store path.
        enable_totp: Generate and require a TOTP secret.

    Returns:
        Tuple of the stored config and the generated TOTP secret (or ``None``).

    Raises:
        ValueError: When username or password fails validation.
    """
    if not isinstance(username, str) or not _USERNAME_PATTERN.fullmatch(username):
        raise ValueError("Username must contain 1-64 letters, digits, dots, dashes or underscores")
    secret = generate_totp_secret() if enable_totp else None
    config = AuthConfig(
        username=username,
        password_hash=hash_password(password),
        totp_secret=secret,
        updated_at=utc_now(),
    )
    save_auth(config, path)
    return config, secret
