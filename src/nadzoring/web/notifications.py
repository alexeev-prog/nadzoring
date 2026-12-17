"""Telegram notification delivery for dashboard events and alerts."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any
from urllib.request import Request, urlopen

TELEGRAM_API_BASE: str = "https://api.telegram.org"
TELEGRAM_TEXT_LIMIT: int = 4096
Transport = Callable[[str, dict[str, Any], float], dict[str, Any]]


def _telegram_transport(url: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
    """POST a JSON payload to the Telegram Bot API."""
    request = Request(
        url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlopen(request, timeout=timeout) as response:
        body = response.read().decode("utf-8", "replace")
    if not body.strip():
        return {}
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError as exc:
        raise RuntimeError("Telegram API returned invalid JSON") from exc
    if not isinstance(parsed, dict) or not parsed.get("ok"):
        description = parsed.get("description") if isinstance(parsed, dict) else "invalid response"
        raise RuntimeError(f"Telegram API error: {description}")
    return parsed


def send_telegram_message(
    bot_token: str,
    chat_id: str,
    text: str,
    *,
    timeout: float = 5.0,
    transport: Transport | None = None,
) -> dict[str, Any]:
    """Send a plain-text Telegram message through the Bot API.

    Args:
        bot_token: Bot API token.
        chat_id: Target chat identifier or public channel handle.
        text: Message body; truncated to Telegram's 4096-character limit.
        timeout: HTTP timeout in seconds.
        transport: Optional test transport callable ``(url, payload, timeout)``.

    Returns:
        Parsed Telegram API response when available.

    Raises:
        TypeError: When text arguments have invalid types.
        ValueError: When the token, chat or message is empty or timeout invalid.
        RuntimeError: When the Telegram API reports an error.
    """
    if not isinstance(bot_token, str) or not isinstance(chat_id, str) or not isinstance(text, str):
        raise TypeError("Telegram token, chat id and message must be strings")
    token = bot_token.strip()
    chat = chat_id.strip()
    message = text.strip()
    if not token or not chat:
        raise ValueError("Telegram bot token and chat id are required")
    if not message:
        raise ValueError("Telegram message must not be empty")
    if timeout <= 0:
        raise ValueError("Telegram timeout must be positive")
    if len(message) > TELEGRAM_TEXT_LIMIT:
        message = message[: TELEGRAM_TEXT_LIMIT - 3] + "..."
    url = f"{TELEGRAM_API_BASE}/bot{token}/sendMessage"
    payload: dict[str, Any] = {
        "chat_id": chat,
        "text": message,
        "disable_web_page_preview": True,
    }
    sender = transport or _telegram_transport
    result = sender(url, payload, float(timeout))
    return result if isinstance(result, dict) else {}
