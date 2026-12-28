"""Notification integrations for the local dashboard (Telegram bot API)."""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib import error as urllib_error
from urllib import request as urllib_request
from urllib.parse import quote

from nadzoring.web.storage import atomic_write_json

NOTIFICATION_EVENTS: tuple[str, ...] = (
    "pipeline_failure",
    "monitoring_failure",
    "command_failure",
    "alert",
)
_CHAT_ID_RE = re.compile(r"^-?\d{1,24}$")
_TOKEN_LIMIT: int = 256
_MESSAGE_LIMIT: int = 4096
_DEFAULT_TIMEOUT: float = 10.0
_CONTROL_CHAR_LIMIT: int = 32
_CONFIG_FILE_MODE: int = 0o600
_HTTP_OK_MIN: int = 200
_HTTP_OK_MAX: int = 300
_BODY_PREVIEW_LIMIT: int = 300
TelegramPost = Callable[[str, dict[str, str], float], tuple[bool, str]]


@dataclass
class NotificationConfig:
    """Persisted notification delivery configuration.

    Attributes:
        telegram_enabled: Whether Telegram delivery is enabled.
        telegram_bot_token: Secret Telegram bot token.
        telegram_chat_id: Destination chat identifier.
        events: Event names that should trigger a notification.
    """

    telegram_enabled: bool = False
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    events: list[str] = field(default_factory=lambda: ["pipeline_failure", "monitoring_failure", "alert"])

    def public_dict(self) -> dict[str, Any]:
        """Return configuration safe for API responses (token masked)."""
        return {
            "telegram_enabled": self.telegram_enabled,
            "telegram_bot_token_configured": bool(self.telegram_bot_token),
            "telegram_chat_id": self.telegram_chat_id,
            "events": list(self.events),
        }

    def stored_dict(self) -> dict[str, Any]:
        """Return the complete dictionary persisted on disk."""
        return {
            "version": 1,
            "telegram_enabled": self.telegram_enabled,
            "telegram_bot_token": self.telegram_bot_token,
            "telegram_chat_id": self.telegram_chat_id,
            "events": list(self.events),
        }


def notifications_path(log_file: str | Path) -> Path:
    """Return the notification config path next to the event log."""
    return Path(log_file).expanduser().parent / "notifications.json"


def _bool_value(payload: dict[str, Any], key: str, *, current: bool) -> bool:
    if key not in payload:
        return current
    value = payload[key]
    if not isinstance(value, bool):
        raise TypeError(f"{key} must be a boolean")
    return value


def _events_value(payload: dict[str, Any], current: list[str]) -> list[str]:
    if "events" not in payload:
        return list(current)
    value = payload["events"]
    if not isinstance(value, list):
        raise TypeError("events must be a list")
    selected: list[str] = []
    allowed_events = ", ".join(NOTIFICATION_EVENTS)
    for item in value:
        if not isinstance(item, str) or item not in NOTIFICATION_EVENTS:
            raise ValueError(f"events must contain: {allowed_events}")
        if item not in selected:
            selected.append(item)
    return selected


def _token_value(payload: dict[str, Any], current: str) -> str:
    """Validate a Telegram bot token update."""
    if payload.get("clear_telegram_token") is True:
        return ""
    if "telegram_bot_token" not in payload:
        return current
    raw_token = payload["telegram_bot_token"]
    if not isinstance(raw_token, str):
        raise TypeError("telegram_bot_token must be a string")
    candidate = raw_token.strip()
    if len(candidate) > _TOKEN_LIMIT or any(ord(ch) < _CONTROL_CHAR_LIMIT for ch in candidate):
        raise ValueError("telegram_bot_token is invalid")
    return candidate or current


def _chat_value(payload: dict[str, Any], current: str) -> str:
    """Validate a Telegram chat identifier update."""
    if "telegram_chat_id" not in payload:
        return current
    value = payload["telegram_chat_id"]
    if not isinstance(value, str):
        raise TypeError("telegram_chat_id must be a string")
    candidate = value.strip()
    if candidate and not _CHAT_ID_RE.fullmatch(candidate):
        raise ValueError("telegram_chat_id must be numeric (optionally negative)")
    return candidate


def update_notification_config(current: NotificationConfig, payload: Any) -> NotificationConfig:
    """Validate and merge a partial notification configuration payload."""
    if not isinstance(payload, dict):
        raise TypeError("'notifications' must be an object")
    allowed = {
        "telegram_enabled",
        "telegram_bot_token",
        "telegram_chat_id",
        "events",
        "clear_telegram_token",
    }
    unknown = set(payload) - allowed
    if unknown:
        raise ValueError(f"Unknown notification setting: {min(unknown)}")
    enabled = _bool_value(payload, "telegram_enabled", current=current.telegram_enabled)
    token = _token_value(payload, current.telegram_bot_token)
    chat_id = _chat_value(payload, current.telegram_chat_id)
    events = _events_value(payload, current.events)
    if enabled and (not token or not chat_id):
        raise ValueError("Telegram notifications require a bot token and chat id")
    return NotificationConfig(
        telegram_enabled=enabled,
        telegram_bot_token=token,
        telegram_chat_id=chat_id,
        events=events,
    )


def load_notification_config(path: str | Path) -> NotificationConfig:
    """Load persisted notification settings, defaulting on corrupt files."""
    destination = Path(path).expanduser()
    try:
        raw = json.loads(destination.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return NotificationConfig()
    except (OSError, ValueError):
        return NotificationConfig()
    if not isinstance(raw, dict):
        return NotificationConfig()
    payload = {key: value for key, value in raw.items() if key != "version"}
    try:
        return update_notification_config(NotificationConfig(), payload)
    except (TypeError, ValueError):
        return NotificationConfig()


def save_notification_config(config: NotificationConfig, path: str | Path) -> Path:
    """Persist notification configuration with owner-only permissions."""
    return atomic_write_json(Path(path).expanduser(), config.stored_dict(), mode=_CONFIG_FILE_MODE)


def _post_telegram(url: str, payload: dict[str, str], timeout: float) -> tuple[bool, str]:
    """POST a JSON payload to the Telegram Bot API using urllib."""
    request = urllib_request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib_request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", errors="replace")
            status = getattr(response, "status", _HTTP_OK_MIN)
            return bool(_HTTP_OK_MIN <= status < _HTTP_OK_MAX), body[:_BODY_PREVIEW_LIMIT]
    except (OSError, ValueError, urllib_error.URLError) as exc:
        return False, str(exc)


async def send_telegram_message(
    bot_token: str,
    chat_id: str,
    text: str,
    *,
    timeout: float = _DEFAULT_TIMEOUT,
    post: TelegramPost = _post_telegram,
) -> tuple[bool, str]:
    """Send one Telegram message, returning success and a short response."""
    if not bot_token or not chat_id:
        return False, "Telegram is not configured"
    url = f"https://api.telegram.org/bot{quote(bot_token, safe=':')}/sendMessage"
    payload = {"chat_id": chat_id, "text": text[:_MESSAGE_LIMIT], "disable_web_page_preview": "true"}
    if post is _post_telegram:
        return await asyncio.to_thread(_post_telegram, url, payload, timeout)
    return post(url, payload, timeout)


async def notify_event(
    config: NotificationConfig,
    event: str,
    text: str,
    *,
    post: TelegramPost = _post_telegram,
) -> tuple[bool, str]:
    """Deliver a notification when enabled and subscribed to the event."""
    if not config.telegram_enabled:
        return False, "Telegram notifications are disabled"
    if event not in config.events:
        return False, f"Event is not subscribed: {event}"
    return await send_telegram_message(
        config.telegram_bot_token,
        config.telegram_chat_id,
        text,
        post=post,
    )
