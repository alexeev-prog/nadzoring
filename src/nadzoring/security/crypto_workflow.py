"""Interactive cryptographic workflow scenarios with random participant names."""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Callable
from time import perf_counter
from typing import Any

from nadzoring.config import SUPPORTED_HASHES
from nadzoring.history import utc_now
from nadzoring.security.crypto_tools import (
    asymmetric_decrypt,
    asymmetric_encrypt,
    generate_keypair,
    sign_data,
    verify_signature,
)

PARTICIPANT_NAMES: tuple[str, ...] = (
    "Алиса",
    "Боб",
    "Кэрол",
    "Дэйв",
    "Ева",
    "Фрэнк",
    "Грейс",
    "Хайди",
    "Иван",
    "Джуди",
    "Мэллори",
    "Никлас",
    "Оливия",
    "Пегги",
    "Трент",
    "Виктор",
)
_MAX_NAME_LENGTH: int = 32
_MAX_MESSAGE_LENGTH: int = 500


def random_participants(count: int = 2) -> list[str]:
    """Return distinct random participant names from the built-in pool."""
    if isinstance(count, bool) or not isinstance(count, int) or not 2 <= count <= len(PARTICIPANT_NAMES):
        raise ValueError(f"count must be between 2 and {len(PARTICIPANT_NAMES)}")
    return secrets.SystemRandom().sample(list(PARTICIPANT_NAMES), count)


def _participant_names(participants: list[str] | None) -> list[str]:
    """Validate custom participant names or generate two random ones."""
    if participants is None:
        return random_participants(2)
    if not isinstance(participants, list):
        raise TypeError("participants must be a list of names")
    if len(participants) != 2:
        raise ValueError("Exactly two participant names are required")
    names: list[str] = []
    for raw in participants:
        if not isinstance(raw, str):
            raise TypeError("Participant names must be strings")
        name = raw.strip()
        if not name:
            raise ValueError("Participant names must not be empty")
        if len(name) > _MAX_NAME_LENGTH or any(ord(char) < 32 for char in name):
            raise ValueError(f"Participant names must be 1-{_MAX_NAME_LENGTH} printable characters")
        names.append(name)
    if names[0].casefold() == names[1].casefold():
        raise ValueError("Participant names must be distinct")
    return names


def _message_value(message: str) -> str:
    """Validate the scenario message."""
    if not isinstance(message, str):
        raise TypeError("message must be a string")
    cleaned = message.strip()
    if not cleaned:
        raise ValueError("message must not be empty")
    if len(cleaned) > _MAX_MESSAGE_LENGTH:
        raise ValueError(f"message must be at most {_MAX_MESSAGE_LENGTH} characters")
    return cleaned


def _preview(token: str, limit: int = 72) -> str:
    """Return a shortened token preview for display."""
    return token if len(token) <= limit else f"{token[:limit]}…"


def run_crypto_workflow(
    participants: list[str] | None = None,
    *,
    message: str = "Nadzoring secure handshake",
    hash_algorithm: str = "sha256",
) -> dict[str, Any]:
    """Run an Alice-to-Bob hybrid encryption, signing and verification scenario.

    Args:
        participants: Optional two participant names; random names are chosen
            when omitted.
        message: Message exchanged between the participants.
        hash_algorithm: Hash algorithm for RSA-OAEP.

    Returns:
        Workflow nodes, edges, chart points and a secret-free data preview.

    Raises:
        TypeError: When participant or message types are invalid.
        ValueError: When names, message or hash algorithm are invalid.
    """
    if hash_algorithm not in SUPPORTED_HASHES:
        raise ValueError(f"Unsupported hash algorithm: {hash_algorithm}")
    names = _participant_names(participants)
    text = _message_value(message)
    alice_name, bob_name = names
    nodes: list[dict[str, Any]] = []
    chart: list[dict[str, Any]] = []

    def record(
        node_id: str,
        actor: str,
        kind: str,
        label: str,
        detail_fn: Callable[[], tuple[str, dict[str, Any]]],
        *,
        label_key: str,
        label_params: dict[str, Any] | None = None,
        detail_key: str,
    ) -> None:
        started = perf_counter()
        detail, detail_params = detail_fn()
        duration = round((perf_counter() - started) * 1000, 3)
        params = label_params or {}
        nodes.append({
            "id": node_id,
            "actor": actor,
            "kind": kind,
            "label": label,
            "label_key": label_key,
            "label_params": params,
            "status": "ok",
            "duration_ms": duration,
            "detail": detail,
            "detail_key": detail_key,
            "detail_params": detail_params,
        })
        chart.append({
            "id": node_id,
            "actor": actor,
            "kind": kind,
            "label": label,
            "label_key": label_key,
            "label_params": params,
            "duration_ms": duration,
        })

    alice_keys: dict[str, Any] = {}

    def alice_keygen() -> tuple[str, dict[str, Any]]:
        pair = generate_keypair("ed25519")
        alice_keys.update(pair)
        return "Ed25519 signing key", {"algorithm": "Ed25519"}

    record(
        "keygen-alice",
        "alice",
        "keygen",
        f"{alice_name}: ключи подписи",
        alice_keygen,
        label_key="crypto.node.keygen_signing",
        label_params={"name": alice_name},
        detail_key="crypto.detail.signing_key",
    )
    bob_keys: dict[str, Any] = {}

    def bob_keygen() -> tuple[str, dict[str, Any]]:
        pair = generate_keypair("rsa", key_size=2048)
        bob_keys.update(pair)
        return "RSA-2048 OAEP encryption key", {"algorithm": "RSA-2048 OAEP"}

    record(
        "keygen-bob",
        "bob",
        "keygen",
        f"{bob_name}: ключи шифрования",
        bob_keygen,
        label_key="crypto.node.keygen_encryption",
        label_params={"name": bob_name},
        detail_key="crypto.detail.encryption_key",
    )
    encrypted: dict[str, str] = {}

    def encrypt_message() -> tuple[str, dict[str, Any]]:
        token = asymmetric_encrypt(text.encode("utf-8"), bob_keys["public_key_pem"], hash_algorithm=hash_algorithm)
        encrypted["token"] = token
        return f"{_preview(token, 40)} · {len(token)} симв.", {
            "preview": _preview(token, 40),
            "length": len(token),
        }

    record(
        "encrypt",
        "alice",
        "encrypt",
        "Шифрование сообщения",
        encrypt_message,
        label_key="crypto.node.encrypt",
        detail_key="crypto.detail.ciphertext",
    )

    def decrypt_message() -> tuple[str, dict[str, Any]]:
        data = asymmetric_decrypt(encrypted["token"], bob_keys["private_key_pem"])
        return f"Расшифровано {len(data)} байт", {"bytes": len(data)}

    record(
        "decrypt",
        "bob",
        "decrypt",
        "Расшифровка сообщения",
        decrypt_message,
        label_key="crypto.node.decrypt",
        detail_key="crypto.detail.decrypted",
    )
    signed: dict[str, str] = {}

    def sign_message() -> tuple[str, dict[str, Any]]:
        signature = sign_data(text.encode("utf-8"), alice_keys["private_key_pem"])
        signed["signature"] = signature
        return f"Ed25519 · {len(signature)} симв.", {"algorithm": "Ed25519", "length": len(signature)}

    record(
        "sign",
        "alice",
        "sign",
        "Цифровая подпись",
        sign_message,
        label_key="crypto.node.sign",
        detail_key="crypto.detail.signature",
    )

    verified = False

    def verify_message() -> tuple[str, dict[str, Any]]:
        nonlocal verified
        verified = verify_signature(
            text.encode("utf-8"),
            signed["signature"],
            alice_keys["public_key_pem"],
        )
        return ("Подпись подтверждена" if verified else "Подпись не подтверждена"), {"verified": verified}

    record(
        "verify",
        "bob",
        "verify",
        "Проверка подписи",
        verify_message,
        label_key="crypto.node.verify",
        detail_key="crypto.detail.verification",
    )

    alice_fingerprint = hashlib.sha256(alice_keys["public_key_pem"].encode("utf-8")).hexdigest()[:16]
    bob_fingerprint = hashlib.sha256(bob_keys["public_key_pem"].encode("utf-8")).hexdigest()[:16]
    edges = [
        {
            "from": "keygen-alice",
            "to": "sign",
            "label": "private key",
            "label_key": "crypto.edge.signing_secret",
        },
        {
            "from": "keygen-alice",
            "to": "verify",
            "label": "public key",
            "label_key": "crypto.edge.signing_public_key",
        },
        {
            "from": "keygen-bob",
            "to": "encrypt",
            "label": "public key",
            "label_key": "crypto.edge.encryption_public_key",
        },
        {
            "from": "encrypt",
            "to": "decrypt",
            "label": "nzasym:v1 token",
            "label_key": "crypto.edge.token",
        },
        {
            "from": "sign",
            "to": "verify",
            "label": "signature",
            "label_key": "crypto.edge.signature",
        },
        {
            "from": "decrypt",
            "to": "verify",
            "label": "message",
            "label_key": "crypto.edge.message",
        },
    ]
    return {
        "ok": True,
        "title": f"{alice_name} → {bob_name}",
        "generated_at": utc_now(),
        "participants": [
            {
                "id": "alice",
                "name": alice_name,
                "role": "Отправитель",
                "role_key": "crypto.role.sender",
                "algorithm": "Ed25519",
                "fingerprint": alice_fingerprint,
                "public_key_preview": _preview(alice_keys["public_key_pem"], 96),
            },
            {
                "id": "bob",
                "name": bob_name,
                "role": "Получатель",
                "role_key": "crypto.role.recipient",
                "algorithm": "RSA-2048 + AES-256-GCM",
                "fingerprint": bob_fingerprint,
                "public_key_preview": _preview(bob_keys["public_key_pem"], 96),
            },
        ],
        "nodes": nodes,
        "edges": edges,
        "chart": chart,
        "preview": {
            "message": text,
            "hash_algorithm": hash_algorithm,
            "ciphertext_preview": _preview(encrypted["token"], 96),
            "ciphertext_length": len(encrypted["token"]),
            "decrypted": text,
            "signature_preview": _preview(signed["signature"], 56),
            "signature_algorithm": "Ed25519",
            "verified": verified,
        },
        "total_duration_ms": round(sum(float(item["duration_ms"]) for item in chart), 3),
    }
