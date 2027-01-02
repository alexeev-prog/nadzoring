"""Purpose-aware MCP token checks, role mapping and per-request role context."""

from __future__ import annotations

from contextvars import ContextVar, Token
from datetime import datetime
from pathlib import Path
from typing import Any

from nadzoring.web.tokens import TOKEN_ROLES, authenticate_token, purpose_allows

MUTATING_ROLES: frozenset[str] = frozenset(("operator", "admin"))
_ROLE_CONTEXT: ContextVar[str | None] = ContextVar("nadzoring_mcp_role", default=None)


def authenticate_mcp_token(
    path: str | Path,
    raw_token: str,
    *,
    now: datetime | None = None,
) -> dict[str, Any] | None:
    """Authenticate a bearer token that is allowed for the MCP scope."""
    return authenticate_token(path, raw_token, now=now, purpose="mcp")


def token_allows_mcp(record: dict[str, Any]) -> bool:
    """Return whether a persisted token record includes the MCP purpose."""
    return purpose_allows(str(record.get("purpose", "web")), "mcp")


def role_allows_mutating(role: str) -> bool:
    """Return whether a token role may call mutating tools."""
    return role in MUTATING_ROLES


def role_allows_read_only(role: str) -> bool:
    """Return whether a token role may call read-only tools."""
    return role in TOKEN_ROLES


def role_allows_tool(role: str, *, mutating: bool) -> bool:
    """Return whether a role may use a tool of the given kind."""
    return role_allows_mutating(role) if mutating else role_allows_read_only(role)


def current_role() -> str | None:
    """Return the role bound to the current MCP request, if any."""
    return _ROLE_CONTEXT.get()


def bind_role(role: str | None) -> Token[str | None]:
    """Bind a request role in the current async context."""
    return _ROLE_CONTEXT.set(role)


def reset_role(token: Token[str | None]) -> None:
    """Restore the previous request role binding."""
    _ROLE_CONTEXT.reset(token)
