"""Offline password and hash strength assessment.

Nothing in this module performs I/O.  Passwords are never logged, stored or
sent over the network.  Hash inputs are recognised and reported as hashes:
the strength of the original password cannot be recovered from a digest.
"""

from __future__ import annotations

import math
import re
import string
from typing import Any, NamedTuple

from nadzoring._native import dispatch

_COMMON_PASSWORDS: frozenset[str] = frozenset((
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
))

_HASH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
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
_MAX_ESTIMATED_SECONDS: float = 1e308
_ENTROPY_SCALE: int = 80
_RECOMMENDED_LENGTH: int = 12
_UNIQUE_PENALTY: int = 20
_SINGLE_CLASS_POOL: int = 26
_SINGLE_CLASS_PENALTY: int = 15
_VERY_STRONG_SCORE: int = 80
_MEDIUM_SCORE: int = 35


class _PasswordMetrics(NamedTuple):
    """Raw password metrics returned by the fallback implementation."""

    length: int
    pool: int
    common: bool
    too_few_unique: bool
    repeated_run: bool
    sequence_penalty: int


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
    lower_pool = 26
    upper_pool = 26
    digit_pool = 10
    other_pool = 33
    size = 0
    if re.search(r"[a-z]", password):
        size += lower_pool
    if re.search(r"[A-Z]", password):
        size += upper_pool
    if re.search(r"\d", password):
        size += digit_pool
    if re.search(r"[^A-Za-z0-9]", password):
        size += other_pool
    return max(size, 1)


def _sequence_penalty(password: str) -> int:
    """Return the penalty for obvious keyboard or alphabet sequences."""
    lowered = password.lower()
    penalty = 0
    for sequence in _SEQUENCES:
        for length in (5, 4, 3):
            has_match = any(
                sequence[index : index + length] in lowered
                for index in range(len(sequence) - length + 1)
            )
            if has_match:
                penalty += 10
                break
    return penalty


def _estimate_seconds(pool: int, length: int) -> float:
    """Estimate brute-force time without building huge integer powers."""
    max_log_seconds = 308
    log_base = 10.0
    if length == 0:
        return 0
    log_seconds = length * math.log10(pool) - math.log10(_GUESSES_PER_SECOND) - math.log10(2)
    if log_seconds >= max_log_seconds:
        return _MAX_ESTIMATED_SECONDS
    return float(log_base**log_seconds)


def _password_metrics_python(password: str) -> tuple[int, int, bool, bool, bool, int]:
    """Compute the raw password metrics with the pure-Python fallback."""
    length = len(password)
    pool = _charset_size(password)
    common = password.lower() in _COMMON_PASSWORDS
    too_few_unique = len(set(password)) <= max(2, length // 3)
    repeated_run = bool(re.search(r"(.)\1{2,}", password))
    sequence_penalty = _sequence_penalty(password)
    return _PasswordMetrics(length, pool, common, too_few_unique, repeated_run, sequence_penalty)


def _password_strength(password: str) -> dict[str, Any]:
    """Assess a plaintext password and return its metrics."""
    length, pool, common, too_few_unique, repeated_run, sequence_penalty = dispatch(
        "password_metrics",
        _password_metrics_python,
        password,
    )
    entropy = round(length * math.log2(pool), 2) if length else 0
    score = min(100, round(entropy / _ENTROPY_SCALE * 100))

    issues: list[str] = []
    if common:
        score = min(score, 5)
        issues.append("Password is in a common-password list")
    if length < _RECOMMENDED_LENGTH:
        issues.append("Shorter than 12 characters")
        score = min(score, 60)
    if too_few_unique:
        issues.append("Too few unique characters")
        score = max(0, score - _UNIQUE_PENALTY)
    if repeated_run:
        issues.append("Contains a repeated character run")
        score = max(0, score - 10)
    if sequence_penalty:
        issues.append("Contains a predictable sequence")
        score = max(0, score - sequence_penalty)
    if pool < _SINGLE_CLASS_POOL:
        issues.append("Uses a single character class")
        score = max(0, score - _SINGLE_CLASS_PENALTY)

    if score >= _VERY_STRONG_SCORE:
        label = "very strong"
    elif score >= 60:
        label = "strong"
    elif score >= _MEDIUM_SCORE:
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
            "entropy_bits": 0,
            "estimated_seconds": 0,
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
            "entropy_bits": 0,
            "estimated_seconds": 0,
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
        {"metric": "entropy_bits", "value": report.get("entropy_bits", 0)},
        {"metric": "estimated_seconds", "value": report.get("estimated_seconds", 0)},
    ]
    if report.get("hash_type"):
        rows.append({"metric": "hash_type", "value": report["hash_type"]})
    rows.extend({"metric": "issue", "value": issue} for issue in report.get("issues", []))
    return rows
