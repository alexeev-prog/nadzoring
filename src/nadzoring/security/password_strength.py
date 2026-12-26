"""Offline password and hash strength assessment.

Nothing in this module performs I/O.  Passwords are never logged, stored or
sent over the network.  Hash inputs are recognised and reported as hashes:
the strength of the original password cannot be recovered from a digest.
"""

from __future__ import annotations

import math
import re
import string
from re import Pattern
from typing import Any

from nadzoring._native import dispatch

_COMMON_PASSWORDS: frozenset[str] = frozenset({
    "123456",
    "123456789",
    "111111",
    "password",
    "qwerty",
    "abc123",
    "password1",
    "12345678",
    "admin",
    "letmein",
    "welcome",
    "monkey",
    "dragon",
    "master",
    "iloveyou",
    "sunshine",
    "princess",
    "football",
    "charlie",
    "aa123456",
    "qwerty123",
    "1q2w3e4r",
    "zaq12wsx",
    "passw0rd",
    "p@ssw0rd",
})

_HASH_PATTERNS: tuple[tuple[str, Pattern[str]], ...] = (
    ("bcrypt", re.compile(r"^\$2[aby]?\$[0-9]{2}\$[./A-Za-z0-9]{53}$")),
    ("sha512-crypt", re.compile(r"^\$6\$[./A-Za-z0-9]{0,16}\$[./A-Za-z0-9]{86,}$")),
    ("sha256-crypt", re.compile(r"^\$5\$[./A-Za-z0-9]{0,16}\$[./A-Za-z0-9]{43,}$")),
    ("md5-crypt", re.compile(r"^\$1\$[./A-Za-z0-9]{0,8}\$[./A-Za-z0-9]{22}$")),
    ("md5", re.compile(r"^[a-fA-F0-9]{32}$")),
    ("sha1", re.compile(r"^[a-fA-F0-9]{40}$")),
    ("sha256", re.compile(r"^[a-fA-F0-9]{64}$")),
    ("sha512", re.compile(r"^[a-fA-F0-9]{128}$")),
)

_SEQUENCES: tuple[str, ...] = (
    string.ascii_lowercase,
    string.digits,
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)

_GUESSES_PER_SECOND: float = 1e10


def _identify_hash_python(value: str) -> str | None:
    """Pure-Python hash format recognition used when native is unavailable."""
    for name, pattern in _HASH_PATTERNS:
        if pattern.match(value):
            return name
    return None


def identify_hash(value: str) -> str | None:
    """Return the hash format name when *value* looks like a digest.

    Args:
        value: Candidate password or hash.

    Returns:
        Hash name such as ``bcrypt`` or ``sha256``, or ``None``.
    """
    return dispatch("identify_hash", _identify_hash_python, value)


def _charset_size(password: str) -> int:
    """Estimate the character pool used by a password."""
    size = 0
    if re.search(r"[a-z]", password):
        size += 26
    if re.search(r"[A-Z]", password):
        size += 26
    if re.search(r"\d", password):
        size += 10
    if re.search(r"[^A-Za-z0-9]", password):
        size += 33
    return max(size, 1)


def _sequence_penalty(password: str) -> int:
    """Return the penalty for obvious keyboard or alphabet sequences."""
    lowered = password.lower()
    penalty = 0
    for sequence in _SEQUENCES:
        for length in (5, 4, 3):
            for index in range(len(sequence) - length + 1):
                if sequence[index : index + length] in lowered:
                    penalty += 10
                    break
            else:
                continue
            break
    return penalty


def _estimate_seconds(pool: int, length: int) -> float:
    """Estimate brute-force time without building huge integer powers."""
    if length == 0:
        return 0.0
    log_seconds = length * math.log10(pool) - math.log10(_GUESSES_PER_SECOND) - math.log10(2)
    if log_seconds >= 308:
        return 1e308
    return float(10.0**log_seconds)


def _password_metrics_python(password: str) -> tuple[int, int, bool, bool, bool, int]:
    """Compute the raw password metrics with the pure-Python fallback."""
    length = len(password)
    pool = _charset_size(password)
    common = password.lower() in _COMMON_PASSWORDS
    too_few_unique = len(set(password)) <= max(2, length // 3)
    repeated_run = bool(re.search(r"(.)\1{2,}", password))
    sequence_penalty = _sequence_penalty(password)
    return length, pool, common, too_few_unique, repeated_run, sequence_penalty


def _password_strength(password: str) -> dict[str, Any]:
    """Assess a plaintext password and return its metrics."""
    length, pool, common, too_few_unique, repeated_run, sequence_penalty = dispatch(
        "password_metrics",
        _password_metrics_python,
        password,
    )
    entropy = round(length * math.log2(pool), 2) if length else 0.0
    score = min(100, round(entropy / 80 * 100))

    issues: list[str] = []
    if common:
        score = min(score, 5)
        issues.append("Password is in a common-password list")
    if length < 12:
        issues.append("Shorter than 12 characters")
        score = min(score, 60)
    if too_few_unique:
        issues.append("Too few unique characters")
        score = max(0, score - 20)
    if repeated_run:
        issues.append("Contains a repeated character run")
        score = max(0, score - 10)
    if sequence_penalty:
        issues.append("Contains a predictable sequence")
        score = max(0, score - sequence_penalty)
    if pool < 26:
        issues.append("Uses a single character class")
        score = max(0, score - 15)

    if score >= 80:
        label = "very strong"
    elif score >= 60:
        label = "strong"
    elif score >= 35:
        label = "medium"
    else:
        label = "weak"

    seconds = _estimate_seconds(pool, length)
    return {
        "input_type": "password",
        "score": score,
        "label": label,
        "length": length,
        "charset_size": pool,
        "entropy_bits": entropy,
        "estimated_seconds": round(seconds, 4),
        "issues": issues,
    }


def analyze_secret(value: str) -> dict[str, Any]:
    """Assess a password or identify a hash without any network access.

    Args:
        value: Plaintext password or hash digest.

    Returns:
        Report with ``input_type`` (``password`` or ``hash``), score, label
        and metrics.  Hash inputs carry a limitation note because the source
        password cannot be recovered.
    """
    if not isinstance(value, str):
        raise TypeError("value must be a string")
    if not value:
        return {
            "input_type": "empty",
            "score": 0,
            "label": "empty",
            "length": 0,
            "charset_size": 0,
            "entropy_bits": 0.0,
            "estimated_seconds": 0.0,
            "issues": ["Input is empty"],
        }

    hash_name = identify_hash(value)
    if hash_name is not None:
        return {
            "input_type": "hash",
            "hash_type": hash_name,
            "score": 0,
            "label": "unknown",
            "length": len(value),
            "charset_size": 0,
            "entropy_bits": 0.0,
            "estimated_seconds": 0.0,
            "issues": [
                "Hash input detected: the strength of the original password cannot be estimated from a digest",
            ],
        }
    return _password_strength(value)


def password_rows(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten a secret assessment into table rows.

    Args:
        report: Value returned by :func:`analyze_secret`.

    Returns:
        One row per metric.
    """
    rows: list[dict[str, Any]] = [
        {"metric": "input_type", "value": report.get("input_type", "")},
        {"metric": "label", "value": report.get("label", "")},
        {"metric": "score", "value": report.get("score", 0)},
        {"metric": "length", "value": report.get("length", 0)},
        {"metric": "entropy_bits", "value": report.get("entropy_bits", 0.0)},
        {"metric": "estimated_seconds", "value": report.get("estimated_seconds", 0.0)},
    ]
    if report.get("hash_type"):
        rows.append({"metric": "hash_type", "value": report["hash_type"]})
    rows.extend({"metric": "issue", "value": issue} for issue in report.get("issues", []))
    return rows
