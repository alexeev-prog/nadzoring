"""Internationalised domain name (IDN) conversion helpers."""

from __future__ import annotations

from typing import Any


def _to_ascii(value: str) -> tuple[str | None, str | None]:
    """Encode a Unicode name to Punycode, returning an error token on failure."""
    try:
        return value.encode("idna").decode("ascii"), None
    except UnicodeError as exc:
        return None, str(exc)


def _to_unicode(value: str) -> tuple[str | None, str | None]:
    """Decode a Punycode name to Unicode, returning an error token on failure."""
    try:
        return value.encode("ascii").decode("idna"), None
    except (UnicodeError, UnicodeDecodeError) as exc:
        return None, str(exc)


def convert_idn(value: str) -> dict[str, Any]:
    """Convert a domain name between Unicode and Punycode forms.

    Args:
        value: Domain name in either Unicode or ASCII/Punycode form.

    Returns:
        Report with ``input``, ``unicode``, ``ascii``, ``changed`` and
        ``error``.  ``changed`` is ``True`` when both forms differ.
    """
    normalized = value.strip().rstrip(".")
    if not normalized:
        return {
            "input": value,
            "unicode": None,
            "ascii": None,
            "changed": False,
            "error": "Domain name is empty",
        }

    ascii_value, ascii_error = _to_ascii(normalized)
    if ascii_value is not None:
        unicode_value, unicode_error = _to_unicode(ascii_value)
    else:
        unicode_value, unicode_error = None, ascii_error

    error = ascii_error or unicode_error
    return {
        "input": normalized,
        "unicode": unicode_value if unicode_value is not None else normalized,
        "ascii": ascii_value,
        "changed": bool(ascii_value is not None and unicode_value is not None and ascii_value != unicode_value),
        "error": error,
    }
