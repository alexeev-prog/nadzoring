"""Scoped API tokens for dashboard automation."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

from nadzoring.history import utc_now
from nadzoring.logger import get_logger
from nadzoring.web.storage import atomic_write_json

logger = get_logger(__name__)

TOKEN_ROLES: tuple[str, ...] = ("admin", "operator", "viewer")
TOKEN_PURPOSES: tuple[str, ...] = ("web", "mcp", "both")
_DEFAULT_PURPOSE: str = "web"
_MAX_TOKENS: int = 100
_NAME_LIMIT: int = 64
_LEGACY_NAME_LIMIT: int = 80
_TOKEN_PREFIX: str = "nz_"
_LEGACY_TOKEN_PREFIX: str = "ndz_"
_ID_RE = re.compile(r"^[a-f0-9]{12}$")
_MAX_EXPIRY_DAYS: int = 3650
_OWNER_ONLY_MODE: int = 0o600
_FIRST_PRINTABLE_CODE: int = 32
_TOKEN_ENTROPY_BYTES: int = 32
_PREFIX_LENGTH: int = 12
_ADMIN_PATH_PREFIXES: tuple[str, ...] = (
    "/api/settings",
    "/api/tokens",
    "/api/backup",
    "/api/notifications",
    "/api/thirdparty",
    "/api/retention",
    "/api/crypto",
    "/api/mcp/preflight",
    "/api/mcp/server",
)


def tokens_path(log_file: str | Path) -> Path:
    """Return the API token store path next to the event log."""
    return Path(log_file).expanduser().parent / "api_tokens.json"


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _parse_expiry(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise TypeError("expires_at must be a string or null")
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValueError("expires_at must be an ISO timestamp or null") from exc
    return parsed.astimezone(UTC).isoformat() if parsed.tzinfo else parsed.replace(tzinfo=UTC).isoformat()


def _valid_record(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    token_id = raw.get("id")
    name = raw.get("name")
    role = raw.get("role")
    token_hash = raw.get("token_hash")
    if not isinstance(token_id, str) or not _ID_RE.fullmatch(token_id):
        return None
    if not isinstance(name, str) or not name.strip() or len(name) > _LEGACY_NAME_LIMIT:
        return None
    if role not in TOKEN_ROLES or not isinstance(token_hash, str) or not re.fullmatch(r"[a-f0-9]{64}", token_hash):
        return None
    prefix = raw.get("prefix")
    purpose = raw.get("purpose", _DEFAULT_PURPOSE)
    invalid_prefix = not isinstance(prefix, str) or not prefix
    invalid_purpose = not isinstance(purpose, str) or purpose not in TOKEN_PURPOSES
    if invalid_prefix or invalid_purpose:
        return None
    prefix = cast(str, prefix)
    purpose = cast(str, purpose)
    enabled = raw.get("enabled", True)
    if not isinstance(enabled, bool):
        return None
    try:
        expires_at = _parse_expiry(raw.get("expires_at"))
    except (TypeError, ValueError):
        return None
    return {
        "id": token_id,
        "name": name.strip(),
        "role": role,
        "prefix": prefix[:24],
        "token_hash": token_hash,
        "created_at": str(raw.get("created_at") or ""),
        "expires_at": expires_at,
        "enabled": enabled,
        "purpose": purpose,
        "last_used_at": raw.get("last_used_at") if isinstance(raw.get("last_used_at"), str) else None,
    }


def parse_token_record(raw: Any) -> dict[str, Any] | None:
    """Validate and normalise one persisted API token record."""
    return _valid_record(raw)


def load_tokens(path: str | Path) -> list[dict[str, Any]]:
    """Load valid API token records, ignoring corrupt or revoked entries."""
    destination = Path(path).expanduser()
    try:
        raw = json.loads(destination.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        logger.warning("Cannot read API tokens %s: %s", destination, exc)
        return []
    items = raw.get("tokens") if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        return []
    tokens: list[dict[str, Any]] = []
    for item in items:
        record = _valid_record(item)
        if record is not None:
            tokens.append(record)
    return tokens


def save_tokens(tokens: list[dict[str, Any]], path: str | Path) -> Path:
    """Persist API token records with owner-only permissions."""
    return atomic_write_json(Path(path).expanduser(), {"version": 1, "tokens": tokens}, mode=_OWNER_ONLY_MODE)


def _name_value(payload: dict[str, Any], current: str | None = None) -> str:
    if "name" not in payload and current is not None:
        return current
    value = payload.get("name")
    if not isinstance(value, str):
        raise TypeError("name must be a string")
    name = value.strip()
    if not name or len(name) > _NAME_LIMIT or any(ord(ch) < _FIRST_PRINTABLE_CODE for ch in name):
        raise ValueError(f"name must be 1-{_NAME_LIMIT} printable characters")
    return name


def _role_value(payload: dict[str, Any], current: str | None = None) -> str:
    if "role" not in payload and current is not None:
        return current
    value = payload.get("role")
    if value not in TOKEN_ROLES:
        roles_text = ", ".join(TOKEN_ROLES)
        raise ValueError(f"role must be one of: {roles_text}")
    return str(value)


def _purpose_value(payload: dict[str, Any], current: str = _DEFAULT_PURPOSE) -> str:
    if "purpose" not in payload:
        return current
    value = payload.get("purpose")
    if value not in TOKEN_PURPOSES:
        purposes_text = ", ".join(TOKEN_PURPOSES)
        raise ValueError(f"purpose must be one of: {purposes_text}")
    return str(value)


def purpose_allows(purpose: str, scope: str) -> bool:
    """Return whether a token purpose is valid for a service scope.

    Args:
        purpose: Token purpose (``web``, ``mcp`` or ``both``).
        scope: Requested scope (``web`` or ``mcp``).

    Returns:
        ``True`` when ``purpose`` is ``both`` or matches ``scope``.
    """
    return purpose in {"both", scope}


def _expiry_value(payload: dict[str, Any]) -> str | None:
    if "expires_days" not in payload or payload["expires_days"] is None:
        return None
    value = payload["expires_days"]
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("expires_days must be an integer")
    if not 1 <= value <= _MAX_EXPIRY_DAYS:
        raise ValueError(f"expires_days must be between 1 and {_MAX_EXPIRY_DAYS}")
    return (datetime.now(UTC) + timedelta(days=value)).replace(microsecond=0).isoformat()


def create_token(payload: Any, existing: list[dict[str, Any]]) -> tuple[dict[str, Any], str]:
    """Create a new API token and return its record and one-time plaintext."""
    if not isinstance(payload, dict):
        raise TypeError("'token' must be an object")
    unknown = set(payload) - {"name", "role", "expires_days", "purpose"}
    if unknown:
        raise ValueError(f"Unknown token field: {min(unknown)}")
    if len(existing) >= _MAX_TOKENS:
        raise ValueError(f"API token limit of {_MAX_TOKENS} reached")
    name = _name_value(payload)
    role = _role_value(payload)
    purpose = _purpose_value(payload)
    plaintext = _TOKEN_PREFIX + secrets.token_urlsafe(_TOKEN_ENTROPY_BYTES)
    record = {
        "id": secrets.token_hex(6),
        "name": name,
        "role": role,
        "prefix": plaintext[:_PREFIX_LENGTH],
        "token_hash": _hash_token(plaintext),
        "created_at": utc_now(),
        "expires_at": _expiry_value(payload),
        "enabled": True,
        "purpose": purpose,
        "last_used_at": None,
    }
    return record, plaintext


def update_token(token: dict[str, Any], payload: Any) -> dict[str, Any]:
    """Update a token's role, name or enabled flag."""
    if not isinstance(payload, dict):
        raise TypeError("'token' must be an object")
    unknown = set(payload) - {"name", "role", "enabled", "purpose"}
    if unknown:
        raise ValueError(f"Unknown token field: {min(unknown)}")
    enabled = token.get("enabled", True)
    if "enabled" in payload:
        payload_enabled = payload.get("enabled")
        if not isinstance(payload_enabled, bool):
            raise TypeError("enabled must be a boolean")
        enabled = payload_enabled
    return {
        **token,
        "name": _name_value(payload, token["name"]),
        "role": _role_value(payload, token["role"]),
        "enabled": enabled,
        "purpose": _purpose_value(payload, str(token.get("purpose", _DEFAULT_PURPOSE))),
    }


def public_token(record: dict[str, Any]) -> dict[str, Any]:
    """Return token metadata without its secret hash."""
    return {key: value for key, value in record.items() if key != "token_hash"}


def authenticate_token(
    path: str | Path,
    raw_token: str,
    *,
    now: datetime | None = None,
    purpose: str | None = None,
) -> dict[str, Any] | None:
    """Validate a bearer token, updating its last-used timestamp.

    Args:
        path: Token store path.
        raw_token: Plaintext bearer token.
        now: Optional clock override for tests.
        purpose: Optional service scope (``web``/``mcp``); tokens must allow it.

    Returns:
        Matching token record, or ``None`` when invalid, expired, disabled or
        outside the requested purpose.
    """
    if not isinstance(raw_token, str) or not raw_token.startswith((_TOKEN_PREFIX, _LEGACY_TOKEN_PREFIX)):
        return None
    tokens = load_tokens(path)
    candidate_hash = _hash_token(raw_token)
    current = now or datetime.now(UTC)
    current = current.replace(tzinfo=UTC) if current.tzinfo is None else current.astimezone(UTC)
    matched: dict[str, Any] | None = None
    for record in tokens:
        if not record["enabled"] or not hmac.compare_digest(record["token_hash"], candidate_hash):
            continue
        if purpose is not None and not purpose_allows(record["purpose"], purpose):
            continue
        expiry = record.get("expires_at")
        if expiry is not None and datetime.fromisoformat(expiry) <= current:
            continue
        matched = record
        break
    if matched is None:
        return None
    matched["last_used_at"] = current.replace(microsecond=0).isoformat()
    save_tokens(tokens, path)
    return matched


def delete_token(tokens: list[dict[str, Any]], token_id: str) -> bool:
    """Remove a token by id, returning whether anything was removed."""
    remaining = [item for item in tokens if item.get("id") != token_id]
    if len(remaining) == len(tokens):
        return False
    tokens.clear()
    tokens.extend(remaining)
    return True


def role_allows(role: str, method: str, path: str) -> bool:
    """Return whether a token role may perform a request."""
    if role == "admin":
        return True
    if role not in {"operator", "viewer"}:
        return False
    if path == "/api/backup/export" or path.startswith("/api/backup/export/"):
        return False
    if method in {"GET", "HEAD"}:
        return True
    if role != "operator":
        return False
    return not any(path == prefix or path.startswith(f"{prefix}/") for prefix in _ADMIN_PATH_PREFIXES)
