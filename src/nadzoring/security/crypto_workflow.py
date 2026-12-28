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
_MIN_PRINTABLE_CODE: int = 32
_RSA_KEY_SIZE: int = 2048
_ENCRYPTED_PREVIEW_LENGTH: int = 40
_PUBLIC_KEY_PREVIEW_LENGTH: int = 96
_SIGNATURE_PREVIEW_LENGTH: int = 56
_FINGERPRINT_LENGTH: int = 16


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
        if len(name) > _MAX_NAME_LENGTH or any(ord(char) < _MIN_PRINTABLE_CODE for char in name):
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
    short = token[:limit]
    return token if len(token) <= limit else f"{short}…"


class _CryptoWorkflow:
    """Stateful executor for one cryptographic workflow scenario."""

    def __init__(self, alice_name: str, bob_name: str, text: str, hash_algorithm: str) -> None:
        self._alice_name = alice_name
        self._bob_name = bob_name
        self._text = text
        self._hash_algorithm = hash_algorithm
        self._nodes: list[dict[str, Any]] = []
        self._chart: list[dict[str, Any]] = []
        self._alice_keys: dict[str, Any] = {}
        self._bob_keys: dict[str, Any] = {}
        self._encrypted: dict[str, str] = {}
        self._signed: dict[str, str] = {}
        self._verified = False

    def record(
        self,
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
        """Run one workflow step and record its node and chart point."""
        started = perf_counter()
        detail, detail_params = detail_fn()
        duration = round((perf_counter() - started) * 1000, 3)
        params = label_params or {}
        self._nodes.append({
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
        self._chart.append({
            "id": node_id,
            "actor": actor,
            "kind": kind,
            "label": label,
            "label_key": label_key,
            "label_params": params,
            "duration_ms": duration,
        })

    def keygen_alice(self) -> tuple[str, dict[str, Any]]:
        """Generate Alice's Ed25519 signing key pair."""
        pair = generate_keypair("ed25519")
        self._alice_keys.update(pair)
        return "Ed25519 signing key", {"algorithm": "Ed25519"}

    def keygen_bob(self) -> tuple[str, dict[str, Any]]:
        """Generate Bob's RSA encryption key pair."""
        pair = generate_keypair("rsa", key_size=_RSA_KEY_SIZE)
        self._bob_keys.update(pair)
        return "RSA-2048 OAEP encryption key", {"algorithm": "RSA-2048 OAEP"}

    def encrypt_message(self) -> tuple[str, dict[str, Any]]:
        """Encrypt the scenario message for Bob."""
        token = asymmetric_encrypt(
            self._text.encode("utf-8"),
            self._bob_keys["public_key_pem"],
            hash_algorithm=self._hash_algorithm,
        )
        self._encrypted["token"] = token
        preview = _preview(token, _ENCRYPTED_PREVIEW_LENGTH)
        length = len(token)
        label = f"{preview} · {length} симв."
        return label, {
            "preview": preview,
            "length": length,
        }

    def decrypt_message(self) -> tuple[str, dict[str, Any]]:
        """Decrypt the ciphertext with Bob's private key."""
        data = asymmetric_decrypt(self._encrypted["token"], self._bob_keys["private_key_pem"])
        byte_count = len(data)
        return f"Расшифровано {byte_count} байт", {"bytes": byte_count}

    def sign_message(self) -> tuple[str, dict[str, Any]]:
        """Sign the scenario message with Alice's private key."""
        signature = sign_data(self._text.encode("utf-8"), self._alice_keys["private_key_pem"])
        self._signed["signature"] = signature
        length = len(signature)
        label = f"Ed25519 · {length} симв."
        return label, {"algorithm": "Ed25519", "length": length}

    def verify_message(self) -> tuple[str, dict[str, Any]]:
        """Verify the signature with Alice's public key."""
        self._verified = verify_signature(
            self._text.encode("utf-8"),
            self._signed["signature"],
            self._alice_keys["public_key_pem"],
        )
        label = "Подпись подтверждена" if self._verified else "Подпись не подтверждена"
        return label, {"verified": self._verified}

    def register_steps(self) -> None:
        """Execute and record all workflow steps in order."""
        self.record(
            "keygen-alice",
            "alice",
            "keygen",
            f"{self._alice_name}: ключи подписи",
            self.keygen_alice,
            label_key="crypto.node.keygen_signing",
            label_params={"name": self._alice_name},
            detail_key="crypto.detail.signing_key",
        )
        self.record(
            "keygen-bob",
            "bob",
            "keygen",
            f"{self._bob_name}: ключи шифрования",
            self.keygen_bob,
            label_key="crypto.node.keygen_encryption",
            label_params={"name": self._bob_name},
            detail_key="crypto.detail.encryption_key",
        )
        self.record(
            "encrypt",
            "alice",
            "encrypt",
            "Шифрование сообщения",
            self.encrypt_message,
            label_key="crypto.node.encrypt",
            detail_key="crypto.detail.ciphertext",
        )
        self.record(
            "decrypt",
            "bob",
            "decrypt",
            "Расшифровка сообщения",
            self.decrypt_message,
            label_key="crypto.node.decrypt",
            detail_key="crypto.detail.decrypted",
        )
        self.record(
            "sign",
            "alice",
            "sign",
            "Цифровая подпись",
            self.sign_message,
            label_key="crypto.node.sign",
            detail_key="crypto.detail.signature",
        )
        self.record(
            "verify",
            "bob",
            "verify",
            "Проверка подписи",
            self.verify_message,
            label_key="crypto.node.verify",
            detail_key="crypto.detail.verification",
        )

    def result(self) -> dict[str, Any]:
        """Return the complete workflow result document."""
        alice_fingerprint = hashlib.sha256(
            self._alice_keys["public_key_pem"].encode("utf-8")
        ).hexdigest()[:_FINGERPRINT_LENGTH]
        bob_fingerprint = hashlib.sha256(
            self._bob_keys["public_key_pem"].encode("utf-8")
        ).hexdigest()[:_FINGERPRINT_LENGTH]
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
            "title": f"{self._alice_name} → {self._bob_name}",
            "generated_at": utc_now(),
            "participants": [
                {
                    "id": "alice",
                    "name": self._alice_name,
                    "role": "Отправитель",
                    "role_key": "crypto.role.sender",
                    "algorithm": "Ed25519",
                    "fingerprint": alice_fingerprint,
                    "public_key_preview": _preview(
                        self._alice_keys["public_key_pem"],
                        _PUBLIC_KEY_PREVIEW_LENGTH,
                    ),
                },
                {
                    "id": "bob",
                    "name": self._bob_name,
                    "role": "Получатель",
                    "role_key": "crypto.role.recipient",
                    "algorithm": "RSA-2048 + AES-256-GCM",
                    "fingerprint": bob_fingerprint,
                    "public_key_preview": _preview(
                        self._bob_keys["public_key_pem"],
                        _PUBLIC_KEY_PREVIEW_LENGTH,
                    ),
                },
            ],
            "nodes": self._nodes,
            "edges": edges,
            "chart": self._chart,
            "preview": {
                "message": self._text,
                "hash_algorithm": self._hash_algorithm,
                "ciphertext_preview": _preview(
                    self._encrypted["token"],
                    _PUBLIC_KEY_PREVIEW_LENGTH,
                ),
                "ciphertext_length": len(self._encrypted["token"]),
                "decrypted": self._text,
                "signature_preview": _preview(
                    self._signed["signature"],
                    _SIGNATURE_PREVIEW_LENGTH,
                ),
                "signature_algorithm": "Ed25519",
                "verified": self._verified,
            },
            "total_duration_ms": round(sum(float(item["duration_ms"]) for item in self._chart), 3),
        }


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
    workflow = _CryptoWorkflow(alice_name, bob_name, text, hash_algorithm)
    workflow.register_steps()
    return workflow.result()
