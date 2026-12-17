"""Hashed API tokens and role primitives for dashboard automation."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from nadzoring.history import utc_now
from nadzoring.logger import get_logger
from nadzoring.web.storage import atomic_write_json

logger = get_logger(__name__)

ROLE_CHOICES: tuple[str, ...] = ("viewer", "operator", "admin")
MAX_TOKENS: int = 100
TOKEN_NAME_LIMIT: int = 80
TOKEN_PREFIX: str = "ndz_"
_TOKEN_ID_RE = re.compile(r"^[0-9a-f]{12}$")
_TOKEN_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class ApiToken:
    """Stored API-token metadata; the plaintext token is never persisted.

    Attributes:
        id: Stable token identifier.
        name: Human-readable token label.
        role: Access role (``viewer``, ``operator`` or ``admin``).
        token_hash: Hex SHA-256 digest of the plaintext token.
        prefix: Short non-secret prefix shown in the UI.
        created_at: ISO-8601 creation timestamp.
        last_used_at: ISO-8601 timestamp of the latest authenticated request.
        expires_at: Optional ISO-8601 expiry timestamp.
    """

    id: str
    name: str
    role: str
    token_hash: str
    prefix: str
    created_at: str
    last_used_at: str | None = None
    expires_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return the full persisted representation, including the hash."""
        return {
            "id": self.id,
            "name": self.name,
            "role": self.role,
            "token_hash": self.token_hash,
            "prefix": self.prefix,
            "created_at": self.created_at,
            "last_used_at": self.last_used_at,
            "expires_at": self.expires_at,
        }

    def public_dict(self) -> dict[str, Any]:
        """Return a safe representation without the token hash."""
        return {
            "id": self.id,
            "name": self.name,
            "role": self.role,
            "prefix": self.prefix,
            "created_at": self.created_at,
            "last_used_at": self.last_used_at,
            "expires_at": self.expires_at,
        }


def tokens_path(log_file: str | Path) -> Path:
    """Return the token store path next to the dashboard event log."""
    return Path(log_file).expanduser().parent / "api_tokens.json"


def _hash_token(raw: str) -> str:
    """Return a hex SHA-256 digest for a plaintext token."""
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _iso_now(now: datetime | None) -> str:
    """Return a second-precision ISO timestamp from an optional datetime."""
    value = now or datetime.now(UTC)
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).replace(microsecond=0).isoformat()


def _parse_timestamp(value: str | None) -> datetime | None:
    """Parse an ISO timestamp, returning ``None`` for empty or invalid text."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _valid_token_record(raw: Any) -> ApiToken | None:
    """Validate one stored token mapping."""
    if not isinstance(raw, dict):
        return None
    token_id = raw.get("id")
    name = raw.get("name")
    role = raw.get("role")
    token_hash = raw.get("token_hash")
    prefix = raw.get("prefix")
    created_at = raw.get("created_at")
    last_used_at = raw.get("last_used_at")
    expires_at = raw.get("expires_at")
    if not isinstance(token_id, str) or not _TOKEN_ID_RE.fullmatch(token_id):
        return None
    if not isinstance(name, str) or not name or len(name) > TOKEN_NAME_LIMIT:
        return None
    if not isinstance(role, str) or role not in ROLE_CHOICES:
        return None
    if not isinstance(token_hash, str) or not _TOKEN_HASH_RE.fullmatch(token_hash):
        return None
    if not isinstance(prefix, str) or not prefix:
        return None
    if not isinstance(created_at, str) or not created_at:
        return None
    if last_used_at is not None and not isinstance(last_used_at, str):
        return None
    if expires_at is not None and not isinstance(expires_at, str):
        return None
    return ApiToken(
        id=token_id,
        name=name,
        role=role,
        token_hash=token_hash,
        prefix=prefix,
        created_at=created_at,
        last_used_at=last_used_at,
        expires_at=expires_at,
    )


def load_tokens(path: str | Path) -> list[ApiToken]:
    """Load valid API tokens, ignoring corrupt records and files."""
    destination = Path(path).expanduser()
    try:
        raw = json.loads(destination.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        logger.warning("Cannot read API tokens %s: %s", destination, exc)
        return []
    if not isinstance(raw, list):
        return []
    return [token for item in raw if (token := _valid_token_record(item)) is not None]


def save_tokens(tokens: list[ApiToken], path: str | Path) -> Path:
    """Atomically persist API tokens with owner-only permissions."""
    return atomic_write_json(
        Path(path).expanduser(),
        [token.to_dict() for token in tokens],
        mode=0o600,
    )


def create_token(
    name: str,
    role: str,
    *,
    path: str | Path,
    expires_in_days: int | None = None,
    now: datetime | None = None,
) -> tuple[ApiToken, str]:
    """Create and persist a new API token.

    Args:
        name: Human-readable unique token name.
        role: Access role (``viewer``, ``operator`` or ``admin``).
        path: Token store path.
        expires_in_days: Optional lifetime in days (1-3650).
        now: Optional current time, mainly for deterministic tests.

    Returns:
        Pair of stored token metadata and the one-time plaintext token.

    Raises:
        TypeError: When a field has an invalid type.
        ValueError: When validation fails or the token store is full.
    """
    if not isinstance(name, str):
        raise TypeError("token name must be a string")
    cleaned = name.strip()
    if not cleaned or len(cleaned) > TOKEN_NAME_LIMIT:
        raise ValueError(f"token name must be 1-{TOKEN_NAME_LIMIT} characters")
    if any(ord(character) < 32 or ord(character) == 127 for character in cleaned):
        raise ValueError("token name contains control characters")
    if not isinstance(role, str) or role not in ROLE_CHOICES:
        raise ValueError(f"role must be one of: {', '.join(ROLE_CHOICES)}")
    if expires_in_days is not None and (
        isinstance(expires_in_days, bool)
        or not isinstance(expires_in_days, int)
        or not 1 <= expires_in_days <= 3650
    ):
        raise ValueError("expires_in_days must be an integer from 1 to 3650")
    destination = Path(path).expanduser()
    tokens = load_tokens(destination)
    if len(tokens) >= MAX_TOKENS:
        raise ValueError(f"API token limit of {MAX_TOKENS} reached")
    if any(token.name == cleaned for token in tokens):
        raise ValueError(f"API token name already exists: {cleaned}")
    current = now or datetime.now(UTC)
    if current.tzinfo is None:
        current = current.replace(tzinfo=UTC)
    raw = f"{TOKEN_PREFIX}{secrets.token_urlsafe(24)}"
    prefix = raw[:12]
    existing_ids = {token.id for token in tokens}
    token_id = secrets.token_hex(6)
    while token_id in existing_ids:
        token_id = secrets.token_hex(6)
    expires_at = (
        (current.astimezone(UTC) + timedelta(days=expires_in_days)).replace(microsecond=0).isoformat()
        if expires_in_days is not None
        else None
    )
    token = ApiToken(
        id=token_id,
        name=cleaned,
        role=role,
        token_hash=_hash_token(raw),
        prefix=prefix,
        created_at=_iso_now(current),
        last_used_at=None,
        expires_at=expires_at,
    )
    save_tokens([*tokens, token], destination)
    return token, raw


def revoke_token(token_id: str, *, path: str | Path) -> bool:
    """Delete one token by id, returning whether a record was removed."""
    if not isinstance(token_id, str) or not _TOKEN_ID_RE.fullmatch(token_id):
        return False
    destination = Path(path).expanduser()
    tokens = load_tokens(destination)
    remaining = [token for token in tokens if token.id != token_id]
    if len(remaining) == len(tokens):
        return False
    save_tokens(remaining, destination)
    return True


def verify_token(
    raw: str,
    *,
    path: str | Path,
    now: datetime | None = None,
    persist_usage: bool = True,
) -> ApiToken | None:
    """Verify a plaintext API token and optionally record its last use."""
    if not isinstance(raw, str) or not raw.startswith(TOKEN_PREFIX) or len(raw) > 256:
        return None
    destination = Path(path).expanduser()
    tokens = load_tokens(destination)
    digest = _hash_token(raw)
    matched = next((token for token in tokens if hmac.compare_digest(digest, token.token_hash)), None)
    if matched is None:
        return None
    current = now or datetime.now(UTC)
    if current.tzinfo is None:
        current = current.replace(tzinfo=UTC)
    if matched.expires_at is not None:
        expires = _parse_timestamp(matched.expires_at)
        if expires is None or expires <= current:
            return None
    if not persist_usage:
        return matched
    updated = replace(matched, last_used_at=_iso_now(current))
    save_tokens([updated if token.id == matched.id else token for token in tokens], destination)
    return updated


def list_tokens(path: str | Path) -> list[dict[str, Any]]:
    """Return public metadata for all stored tokens."""
    return [token.public_dict() for token in load_tokens(path)]
