"""Offline symmetric/asymmetric encryption, certificates, keys and SSH helpers."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import secrets
from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.x509.oid import NameOID

from nadzoring.config import SUPPORTED_HASHES, SUPPORTED_KEY_ALGORITHMS, SUPPORTED_SYMMETRIC_CIPHERS
from nadzoring.security.crypto import (
    CryptoPolicy,
    _assess_loaded_certificate,
    _cert_time,
    _certificate_dns_names,
    _key_details,
)

_SYMMETRIC_PREFIX = "nzsym:v1:"
_ASYMMETRIC_PREFIX = "nzasym:v1:"
_AAD = b"nadzoring-crypto-v1"
_CURVES = MappingProxyType({
    "secp256r1": ec.SECP256R1(),
    "secp384r1": ec.SECP384R1(),
    "secp521r1": ec.SECP521R1(),
})
_HASHES = MappingProxyType({"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512})
_SYMMETRIC_SALT_LENGTH: int = 16
_SYMMETRIC_NONCE_LENGTH: int = 12
_SCRYPT_N: int = 16384
_KEY_LENGTH: int = 32
_MIN_RSA_KEY_SIZE: int = 2048
_MAX_RSA_KEY_SIZE: int = 8192
_RSA_PUBLIC_EXPONENT: int = 65537
_MAX_COMMON_NAME_LENGTH: int = 253
_MAX_CERT_DAYS: int = 3650
_ENCODING_DER: Any = serialization.Encoding.DER
_ENCODING_PEM: Any = serialization.Encoding.PEM


def _hash_object(name: str) -> hashes.HashAlgorithm:
    if name not in SUPPORTED_HASHES:
        raise ValueError(f"Unsupported hash algorithm: {name}")
    return _HASHES[name]()


def secure_random(length: int = 32, *, encoding: str = "hex") -> str:
    """Return cryptographically secure random bytes encoded as hex or base64."""
    if isinstance(length, bool) or not isinstance(length, int) or not 1 <= length <= 1024:
        raise ValueError("length must be between 1 and 1024 bytes")
    raw = secrets.token_bytes(length)
    if encoding == "hex":
        return raw.hex()
    if encoding == "base64":
        return _b64(raw)
    raise ValueError(f"Unsupported encoding: {encoding}")


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(value: Any, field: str) -> bytes:
    if not isinstance(value, str):
        raise TypeError(f"Invalid {field} encoding")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise ValueError(f"Invalid {field} encoding") from exc


def describe_plaintext(data: bytes) -> dict[str, Any]:
    """Represent decrypted bytes as UTF-8 text or base64 when binary."""
    try:
        return {"bytes": len(data), "encoding": "utf-8", "plaintext": data.decode("utf-8")}
    except UnicodeDecodeError:
        return {"bytes": len(data), "encoding": "base64", "plaintext": _b64(data)}


def _encode(prefix: str, payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return prefix + _b64(raw)


def _decode(token: str, prefix: str) -> dict[str, Any]:
    if not isinstance(token, str) or not token.startswith(prefix):
        raise ValueError("Invalid encrypted token")
    try:
        payload = json.loads(_unb64(token[len(prefix):], "token").decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("Invalid encrypted token") from exc
    if not isinstance(payload, dict):
        raise TypeError("Invalid encrypted token")
    return payload


def _symmetric_key(passphrase: str, salt: bytes) -> bytes:
    if not passphrase:
        raise ValueError("Passphrase must not be empty")
    return hashlib.scrypt(passphrase.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=8, p=1, dklen=_KEY_LENGTH)


def _symmetric_cipher(algorithm: str, key: bytes) -> Any:
    if algorithm == "aes-256-gcm":
        return AESGCM(key)
    if algorithm == "chacha20-poly1305":
        return ChaCha20Poly1305(key)
    raise ValueError(f"Unsupported symmetric cipher: {algorithm}")


def symmetric_encrypt(data: bytes, passphrase: str, *, algorithm: str = "aes-256-gcm") -> str:
    """Encrypt bytes with an authenticated symmetric cipher and scrypt KDF."""
    if algorithm not in SUPPORTED_SYMMETRIC_CIPHERS:
        raise ValueError(f"Unsupported symmetric cipher: {algorithm}")
    salt = os.urandom(_SYMMETRIC_SALT_LENGTH)
    nonce = os.urandom(_SYMMETRIC_NONCE_LENGTH)
    key = _symmetric_key(passphrase, salt)
    ciphertext = _symmetric_cipher(algorithm, key).encrypt(nonce, data, _AAD)
    return _encode(_SYMMETRIC_PREFIX, {
        "algorithm": algorithm,
        "salt": _b64(salt),
        "nonce": _b64(nonce),
        "ciphertext": _b64(ciphertext),
    })


def symmetric_decrypt(token: str, passphrase: str) -> bytes:
    """Decrypt a token produced by :func:`symmetric_encrypt`."""
    payload = _decode(token, _SYMMETRIC_PREFIX)
    algorithm = payload.get("algorithm")
    if algorithm not in SUPPORTED_SYMMETRIC_CIPHERS:
        raise ValueError("Unsupported symmetric cipher in token")
    salt = _unb64(payload.get("salt"), "salt")
    nonce = _unb64(payload.get("nonce"), "nonce")
    ciphertext = _unb64(payload.get("ciphertext"), "ciphertext")
    if len(salt) != _SYMMETRIC_SALT_LENGTH or len(nonce) != _SYMMETRIC_NONCE_LENGTH:
        raise ValueError("Invalid encrypted token parameters")
    key = _symmetric_key(passphrase, salt)
    try:
        return bytes(_symmetric_cipher(algorithm, key).decrypt(nonce, ciphertext, _AAD))
    except InvalidTag as exc:
        raise ValueError("Decryption failed: invalid passphrase or corrupted data") from exc


def _generate_private_key(algorithm: str, *, key_size: int = 2048, curve: str = "secp256r1") -> Any:
    selected = algorithm.strip().lower()
    if selected == "rsa":
        if (
            isinstance(key_size, bool)
            or not isinstance(key_size, int)
            or not _MIN_RSA_KEY_SIZE <= key_size <= _MAX_RSA_KEY_SIZE
        ):
            raise ValueError("RSA key_size must be between 2048 and 8192 bits")
        return rsa.generate_private_key(public_exponent=_RSA_PUBLIC_EXPONENT, key_size=key_size)
    if selected == "ec":
        if curve not in _CURVES:
            raise ValueError(f"Unsupported EC curve: {curve}")
        return ec.generate_private_key(_CURVES[curve])
    if selected == "ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    if selected == "ed448":
        return ed448.Ed448PrivateKey.generate()
    raise ValueError(f"Unsupported key algorithm: {algorithm}")


def _private_pem(private_key: Any) -> str:
    return str(
        private_key.private_bytes(
            _ENCODING_PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("ascii")
    )


def _public_pem(public_key: Any) -> str:
    return str(
        public_key.public_bytes(
            _ENCODING_PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")
    )


def generate_keypair(
    algorithm: str = "rsa",
    *,
    key_size: int = 2048,
    curve: str = "secp256r1",
) -> dict[str, Any]:
    """Generate an asymmetric key pair and return PEM strings and metadata."""
    if algorithm not in SUPPORTED_KEY_ALGORITHMS:
        raise ValueError(f"Unsupported key algorithm: {algorithm}")
    private_key = _generate_private_key(algorithm, key_size=key_size, curve=curve)
    public_key = private_key.public_key()
    key_algorithm, bits = _key_details(public_key)
    return {
        "algorithm": algorithm,
        "key_algorithm": key_algorithm,
        "bits": bits,
        "private_key_pem": _private_pem(private_key),
        "public_key_pem": _public_pem(public_key),
    }


def create_self_signed_certificate(
    common_name: str,
    *,
    san: tuple[str, ...] = (),
    days: int = 365,
    algorithm: str = "rsa",
    key_size: int = 2048,
    curve: str = "secp256r1",
    hash_algorithm: str = "sha256",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Create a self-signed X.509 certificate with a fresh key pair."""
    name = common_name.strip()
    if not name or len(name) > _MAX_COMMON_NAME_LENGTH:
        raise ValueError("common_name must be 1-253 characters")
    if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= _MAX_CERT_DAYS:
        raise ValueError("days must be between 1 and 3650")
    if hash_algorithm not in SUPPORTED_HASHES:
        raise ValueError(f"Unsupported hash algorithm: {hash_algorithm}")
    if algorithm not in SUPPORTED_KEY_ALGORITHMS:
        raise ValueError(f"Unsupported key algorithm: {algorithm}")
    names = tuple(san) or (name,)
    if any(not isinstance(item, str) or not item.strip() for item in names):
        raise ValueError("SAN entries must be non-empty strings")
    private_key = _generate_private_key(algorithm, key_size=key_size, curve=curve)
    public_key = private_key.public_key()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    current = now or datetime.now(UTC)
    builder = x509.CertificateBuilder()
    builder = builder.subject_name(subject)
    builder = builder.issuer_name(subject)
    builder = builder.public_key(public_key)
    builder = builder.serial_number(x509.random_serial_number())
    builder = builder.not_valid_before(current - timedelta(minutes=1))
    builder = builder.not_valid_after(current + timedelta(days=days))
    builder = builder.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    builder = builder.add_extension(
        x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=True,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False,
        ),
        critical=True,
    )
    builder = builder.add_extension(
        x509.SubjectAlternativeName([x509.DNSName(item.strip()) for item in names]),
        critical=False,
    )
    signing_hash = None if algorithm in {"ed25519", "ed448"} else _hash_object(hash_algorithm)
    certificate = builder.sign(private_key, signing_hash)
    der = certificate.public_bytes(_ENCODING_DER)
    key_algorithm, bits = _key_details(public_key)
    return {
        "algorithm": algorithm,
        "key_algorithm": key_algorithm,
        "bits": bits,
        "common_name": name,
        "san": list(names),
        "serial": format(certificate.serial_number, "x"),
        "not_before": _cert_time(certificate, "not_valid_before_utc", "not_valid_before").isoformat(),
        "not_after": _cert_time(certificate, "not_valid_after_utc", "not_valid_after").isoformat(),
        "fingerprint_sha256": hashlib.sha256(der).hexdigest(),
        "certificate_pem": certificate.public_bytes(_ENCODING_PEM).decode("ascii"),
        "private_key_pem": _private_pem(private_key),
        "public_key_pem": _public_pem(public_key),
    }


def inspect_certificate(
    data: bytes | str,
    *,
    hostname: str | None = None,
    policy: CryptoPolicy | None = None,
) -> dict[str, Any]:
    """Inspect a PEM or DER certificate and assess it against a policy."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    try:
        certificate = (
            x509.load_pem_x509_certificate(raw)
            if b"-----BEGIN CERTIFICATE-----" in raw
            else x509.load_der_x509_certificate(raw)
        )
    except ValueError as exc:
        raise ValueError("Invalid certificate data") from exc
    der = certificate.public_bytes(_ENCODING_DER)
    result = _assess_loaded_certificate(certificate, hostname=hostname, policy=policy)
    result["fingerprint_sha256"] = hashlib.sha256(der).hexdigest()
    result["san"] = _certificate_dns_names(certificate)
    return result


def generate_ssh_keypair(*, algorithm: str = "ed25519", key_size: int = 2048, comment: str = "") -> dict[str, Any]:
    """Generate an OpenSSH-formatted key pair and SHA-256 fingerprint."""
    selected = algorithm.strip().lower()
    if selected not in {"ed25519", "rsa"}:
        raise ValueError("SSH algorithm must be ed25519 or rsa")
    private_key = _generate_private_key(selected, key_size=key_size)
    public_key = private_key.public_key()
    private_text = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption(),
    ).decode("ascii")
    public_text = public_key.public_bytes(
        serialization.Encoding.OpenSSH,
        serialization.PublicFormat.OpenSSH,
    ).decode("ascii")
    line = f"{public_text} {comment.strip()}".strip()
    key_algorithm, bits = _key_details(public_key)
    return {
        "algorithm": selected,
        "key_algorithm": key_algorithm,
        "bits": bits,
        "private_key": private_text,
        "public_key": line,
        "fingerprint": ssh_public_key_fingerprint(line),
    }


def ssh_public_key_fingerprint(public_key_line: str) -> str:
    """Compute the OpenSSH SHA256 fingerprint of a public key line."""
    parts = public_key_line.strip().split()
    if len(parts) < 2 or not parts[0].startswith(("ssh-", "ecdsa-", "sk-")):
        raise ValueError("Invalid OpenSSH public key")
    try:
        blob = base64.b64decode(parts[1].encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise ValueError("Invalid OpenSSH public key") from exc
    digest = hashlib.sha256(blob).digest()
    encoded = base64.b64encode(digest).decode("ascii").rstrip("=")
    return f"SHA256:{encoded}"


def asymmetric_encrypt(data: bytes, public_key_pem: str, *, hash_algorithm: str = "sha256") -> str:
    """Encrypt bytes with hybrid RSA-OAEP + AES-256-GCM."""
    hash_object = _hash_object(hash_algorithm)
    try:
        public_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
    except ValueError as exc:
        raise ValueError("Invalid public key PEM") from exc
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise TypeError("Asymmetric encryption requires an RSA public key")
    data_key = os.urandom(_KEY_LENGTH)
    nonce = os.urandom(_SYMMETRIC_NONCE_LENGTH)
    wrapped = public_key.encrypt(
        data_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hash_object), algorithm=hash_object, label=None),
    )
    ciphertext = AESGCM(data_key).encrypt(nonce, data, _AAD)
    return _encode(_ASYMMETRIC_PREFIX, {
        "hash_algorithm": hash_algorithm,
        "wrapped_key": _b64(wrapped),
        "nonce": _b64(nonce),
        "ciphertext": _b64(ciphertext),
    })


def asymmetric_decrypt(token: str, private_key_pem: str) -> bytes:
    """Decrypt a token produced by :func:`asymmetric_encrypt`."""
    payload = _decode(token, _ASYMMETRIC_PREFIX)
    hash_name = payload.get("hash_algorithm")
    if hash_name not in SUPPORTED_HASHES:
        raise ValueError("Unsupported hash algorithm in token")
    try:
        private_key = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    except (TypeError, ValueError) as exc:
        raise ValueError("Invalid private key PEM") from exc
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise TypeError("Asymmetric decryption requires an RSA private key")
    hash_object = _hash_object(str(hash_name))
    wrapped = _unb64(payload.get("wrapped_key"), "wrapped_key")
    nonce = _unb64(payload.get("nonce"), "nonce")
    ciphertext = _unb64(payload.get("ciphertext"), "ciphertext")
    if len(nonce) != _SYMMETRIC_NONCE_LENGTH:
        raise ValueError("Invalid encrypted token parameters")
    try:
        data_key = private_key.decrypt(
            wrapped,
            padding.OAEP(mgf=padding.MGF1(algorithm=hash_object), algorithm=hash_object, label=None),
        )
        return bytes(AESGCM(data_key).decrypt(nonce, ciphertext, _AAD))
    except (ValueError, InvalidTag) as exc:
        raise ValueError("Decryption failed: invalid private key or corrupted data") from exc


def sign_data(data: bytes, private_key_pem: str, *, hash_algorithm: str = "sha256") -> str:
    """Sign bytes with RSA-PSS, ECDSA or EdDSA and return base64 signature."""
    try:
        private_key = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    except (TypeError, ValueError) as exc:
        raise ValueError("Invalid private key PEM") from exc
    if isinstance(private_key, rsa.RSAPrivateKey):
        hash_object = _hash_object(hash_algorithm)
        signature = private_key.sign(
            data,
            padding.PSS(mgf=padding.MGF1(hash_object), salt_length=hash_object.digest_size),
            hash_object,
        )
    elif isinstance(private_key, ec.EllipticCurvePrivateKey):
        signature = private_key.sign(data, ec.ECDSA(_hash_object(hash_algorithm)))
    elif isinstance(private_key, ed25519.Ed25519PrivateKey | ed448.Ed448PrivateKey):
        signature = private_key.sign(data)
    else:
        raise TypeError("Unsupported signing key algorithm")
    return _b64(signature)


def verify_signature(
    data: bytes,
    signature_b64: str,
    public_key_pem: str,
    *,
    hash_algorithm: str = "sha256",
) -> bool:
    """Verify a base64 signature produced by :func:`sign_data`."""
    try:
        public_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
    except ValueError as exc:
        raise ValueError("Invalid public key PEM") from exc
    signature = _unb64(signature_b64, "signature")
    try:
        _verify_with_key(public_key, signature, data, hash_algorithm)
    except InvalidSignature:
        return False
    return True


def _verify_with_key(public_key: Any, signature: bytes, data: bytes, hash_algorithm: str) -> None:
    if isinstance(public_key, rsa.RSAPublicKey):
        hash_object = _hash_object(hash_algorithm)
        public_key.verify(
            signature,
            data,
            padding.PSS(mgf=padding.MGF1(hash_object), salt_length=hash_object.digest_size),
            hash_object,
        )
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        public_key.verify(signature, data, ec.ECDSA(_hash_object(hash_algorithm)))
    elif isinstance(public_key, ed25519.Ed25519PublicKey | ed448.Ed448PublicKey):
        public_key.verify(signature, data)
    else:
        raise TypeError("Unsupported verification key algorithm")
