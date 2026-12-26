"""Cryptography, certificate, SSH, TLS and HTTPS command group."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import click

from nadzoring.config import (
    SUPPORTED_EC_CURVES,
    SUPPORTED_HASHES,
    SUPPORTED_KEY_ALGORITHMS,
    SUPPORTED_SSH_ALGORITHMS,
    SUPPORTED_SYMMETRIC_CIPHERS,
    active_config,
)
from nadzoring.security.crypto import CryptoPolicy, audit_tls
from nadzoring.security.crypto_tools import (
    asymmetric_decrypt,
    asymmetric_encrypt,
    create_self_signed_certificate,
    describe_plaintext,
    generate_keypair,
    generate_ssh_keypair,
    inspect_certificate,
    secure_random,
    sign_data,
    ssh_public_key_fingerprint,
    symmetric_decrypt,
    symmetric_encrypt,
    verify_signature,
)
from nadzoring.security.hsts import check_hsts
from nadzoring.security.http_headers import check_http_security_headers
from nadzoring.security.ssh_tools import probe_ssh_banner
from nadzoring.utils.decorators import common_cli_options
from nadzoring.utils.storage import atomic_write_text
from nadzoring.utils.timeout import TimeoutConfig


@click.group(name="crypto")
def crypto_group() -> None:
    """Cryptography, certificates, keys, SSH, SSL/TLS and HTTPS commands."""


def _read_input(text: str | None, file_path: str | None) -> bytes:
    """Read input bytes from --text, --file or standard input."""
    if text is not None and file_path is not None:
        raise click.UsageError("Provide either --text or --file, not both")
    if file_path is not None:
        target = Path(file_path).expanduser()
        try:
            return target.read_bytes()
        except OSError as exc:
            raise click.ClickException(f"Cannot read {target}: {exc}") from exc
    if text is not None:
        return text.encode("utf-8")
    stdin_text = sys.stdin.read()
    if not stdin_text:
        raise click.UsageError("Provide --text, --file or pipe data via stdin")
    return stdin_text.encode("utf-8")


def _read_text_file(path: str) -> str:
    """Read a UTF-8 text file or raise a Click exception."""
    target = Path(path).expanduser()
    try:
        return target.read_text(encoding="utf-8")
    except OSError as exc:
        raise click.ClickException(f"Cannot read {target}: {exc}") from exc


def _write_file(path: str | None, text: str, *, private: bool = False) -> str | None:
    """Write text to an optional path, securing private keys with 0600."""
    if not path:
        return None
    target = Path(path).expanduser()
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        if private:
            atomic_write_text(target, text, mode=0o600)
        else:
            target.write_text(text, encoding="utf-8")
    except OSError as exc:
        raise click.ClickException(f"Cannot write {target}: {exc}") from exc
    return str(target)


def _plaintext_row(data: bytes) -> dict[str, Any]:
    """Represent decrypted bytes as UTF-8 text or base64 for binary data."""
    return describe_plaintext(data)


@crypto_group.command(name="encrypt")
@common_cli_options()
@click.option("--text", default=None, help="Text to encrypt.")
@click.option(
    "--file",
    "file_path",
    type=click.Path(dir_okay=False),
    default=None,
    help="Encrypt a file instead of text.",
)
@click.option("--passphrase", required=True, help="Encryption passphrase.")
@click.option(
    "--algorithm",
    type=click.Choice(SUPPORTED_SYMMETRIC_CIPHERS),
    default="aes-256-gcm",
    show_default=True,
    help="Authenticated symmetric cipher.",
)
def encrypt_command(
    text: str | None,
    file_path: str | None,
    passphrase: str,
    algorithm: str,
) -> list[dict[str, Any]]:
    """Encrypt text, a file or stdin with an authenticated symmetric cipher."""
    data = _read_input(text, file_path)
    try:
        token = symmetric_encrypt(data, passphrase, algorithm=algorithm)
    except (TypeError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    return [{"algorithm": algorithm, "bytes": len(data), "token": token}]


@crypto_group.command(name="decrypt")
@common_cli_options()
@click.option("--passphrase", required=True, help="Decryption passphrase.")
@click.argument("token")
def decrypt_command(token: str, passphrase: str) -> list[dict[str, Any]]:
    """Decrypt a symmetric token back to text or base64."""
    try:
        data = symmetric_decrypt(token, passphrase)
    except (TypeError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    return [_plaintext_row(data)]


@crypto_group.command(name="asym-encrypt")
@common_cli_options()
@click.option("--text", default=None, help="Text to encrypt.")
@click.option(
    "--file",
    "file_path",
    type=click.Path(dir_okay=False),
    default=None,
    help="Encrypt a file instead of text.",
)
@click.option(
    "--public-key",
    "public_key_path",
    type=click.Path(exists=True, dir_okay=False),
    required=True,
    help="RSA public key PEM file.",
)
@click.option(
    "--hash",
    "hash_algorithm",
    type=click.Choice(SUPPORTED_HASHES),
    default="sha256",
    show_default=True,
    help="OAEP hash algorithm.",
)
def asym_encrypt_command(
    text: str | None,
    file_path: str | None,
    public_key_path: str,
    hash_algorithm: str,
) -> list[dict[str, Any]]:
    """Encrypt data with hybrid RSA-OAEP and AES-256-GCM."""
    data = _read_input(text, file_path)
    public_key = _read_text_file(public_key_path)
    try:
        token = asymmetric_encrypt(data, public_key, hash_algorithm=hash_algorithm)
    except (TypeError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    return [{"algorithm": "RSA-OAEP+AES-256-GCM", "bytes": len(data), "token": token}]


@crypto_group.command(name="asym-decrypt")
@common_cli_options()
@click.option(
    "--private-key",
    "private_key_path",
    type=click.Path(exists=True, dir_okay=False),
    required=True,
    help="RSA private key PEM file.",
)
@click.argument("token")
def asym_decrypt_command(token: str, private_key_path: str) -> list[dict[str, Any]]:
    """Decrypt a hybrid asymmetric token with an RSA private key."""
    private_key = _read_text_file(private_key_path)
    try:
        data = asymmetric_decrypt(token, private_key)
    except (TypeError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    return [_plaintext_row(data)]


@crypto_group.command(name="keygen")
@common_cli_options()
@click.option(
    "--algorithm",
    type=click.Choice(SUPPORTED_KEY_ALGORITHMS),
    default="rsa",
    show_default=True,
    help="Key algorithm.",
)
@click.option("--key-size", type=click.IntRange(2048, 8192), default=2048, show_default=True, help="RSA key size.")
@click.option(
    "--curve",
    type=click.Choice(SUPPORTED_EC_CURVES),
    default="secp256r1",
    show_default=True,
    help="EC curve.",
)
@click.option("--private-key-out", type=click.Path(dir_okay=False), default=None, help="Private key PEM output path.")
@click.option("--public-key-out", type=click.Path(dir_okay=False), default=None, help="Public key PEM output path.")
def keygen_command(
    algorithm: str,
    key_size: int,
    curve: str,
    private_key_out: str | None,
    public_key_out: str | None,
) -> list[dict[str, Any]]:
    """Generate an RSA, EC, Ed25519 or Ed448 key pair."""
    try:
        result = generate_keypair(algorithm, key_size=key_size, curve=curve)
    except (TypeError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    private_path = _write_file(private_key_out, str(result["private_key_pem"]), private=True)
    public_path = _write_file(public_key_out, str(result["public_key_pem"]))
    if private_path is not None:
        result["private_key_path"] = private_path
        result.pop("private_key_pem", None)
    if public_path is not None:
        result["public_key_path"] = public_path
    return [result]


@crypto_group.command(name="cert-create")
@common_cli_options()
@click.option("--san", multiple=True, help="DNS subject alternative name (repeatable).")
@click.option("--days", type=click.IntRange(1, 3650), default=365, show_default=True, help="Validity in days.")
@click.option(
    "--algorithm",
    type=click.Choice(SUPPORTED_KEY_ALGORITHMS),
    default="rsa",
    show_default=True,
    help="Key algorithm.",
)
@click.option("--key-size", type=click.IntRange(2048, 8192), default=2048, show_default=True, help="RSA key size.")
@click.option(
    "--curve",
    type=click.Choice(SUPPORTED_EC_CURVES),
    default="secp256r1",
    show_default=True,
    help="EC curve.",
)
@click.option(
    "--hash",
    "hash_algorithm",
    type=click.Choice(SUPPORTED_HASHES),
    default="sha256",
    show_default=True,
    help="Signature hash algorithm.",
)
@click.option("--cert-out", type=click.Path(dir_okay=False), default=None, help="Certificate PEM output path.")
@click.option("--key-out", type=click.Path(dir_okay=False), default=None, help="Private key PEM output path.")
@click.argument("common_name")
def cert_create_command(
    common_name: str,
    san: tuple[str, ...],
    days: int,
    algorithm: str,
    key_size: int,
    curve: str,
    hash_algorithm: str,
    cert_out: str | None,
    key_out: str | None,
) -> list[dict[str, Any]]:
    """Create a self-signed X.509 certificate with a fresh key pair."""
    try:
        result = create_self_signed_certificate(
            common_name,
            san=tuple(san),
            days=days,
            algorithm=algorithm,
            key_size=key_size,
            curve=curve,
            hash_algorithm=hash_algorithm,
        )
    except (TypeError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    cert_path = _write_file(cert_out, str(result["certificate_pem"]))
    key_path = _write_file(key_out, str(result["private_key_pem"]), private=True)
    if cert_path is not None:
        result["certificate_path"] = cert_path
    if key_path is not None:
        result["private_key_path"] = key_path
        result.pop("private_key_pem", None)
    return [result]


@crypto_group.command(name="cert-inspect")
@common_cli_options()
@click.option(
    "--file",
    "file_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Certificate file (PEM or DER).",
)
@click.option("--hostname", default=None, help="Hostname to match against SAN/CN.")
@click.argument("certificate", required=False)
def cert_inspect_command(
    certificate: str | None,
    file_path: str | None,
    hostname: str | None,
) -> list[dict[str, Any]]:
    """Inspect a PEM or DER certificate against the cryptographic policy."""
    if file_path is not None:
        try:
            data: bytes | str = Path(file_path).expanduser().read_bytes()
        except OSError as exc:
            raise click.ClickException(f"Cannot read {file_path}: {exc}") from exc
    elif certificate is not None:
        data = certificate
    else:
        raise click.UsageError("Provide a certificate argument or --file")
    policy = CryptoPolicy.from_config(active_config())
    try:
        result = inspect_certificate(data, hostname=hostname, policy=policy)
    except (TypeError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    return [result]


@crypto_group.command(name="sign")
@common_cli_options()
@click.option("--text", default=None, help="Text to sign.")
@click.option("--file", "file_path", type=click.Path(dir_okay=False), default=None, help="Sign a file.")
@click.option(
    "--key",
    "key_path",
    type=click.Path(exists=True, dir_okay=False),
    required=True,
    help="Private key PEM file.",
)
@click.option(
    "--hash",
    "hash_algorithm",
    type=click.Choice(SUPPORTED_HASHES),
    default="sha256",
    show_default=True,
    help="Signature hash algorithm.",
)
def sign_command(
    text: str | None,
    file_path: str | None,
    key_path: str,
    hash_algorithm: str,
) -> list[dict[str, Any]]:
    """Sign data with RSA-PSS, ECDSA or EdDSA."""
    data = _read_input(text, file_path)
    private_key = _read_text_file(key_path)
    try:
        signature = sign_data(data, private_key, hash_algorithm=hash_algorithm)
    except (TypeError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    return [{"hash_algorithm": hash_algorithm, "bytes": len(data), "signature": signature}]


@crypto_group.command(name="verify")
@common_cli_options()
@click.option("--text", default=None, help="Text whose signature is verified.")
@click.option("--file", "file_path", type=click.Path(dir_okay=False), default=None, help="Verify a file signature.")
@click.option("--signature", required=True, help="Base64 signature.")
@click.option(
    "--key",
    "key_path",
    type=click.Path(exists=True, dir_okay=False),
    required=True,
    help="Public key PEM file.",
)
@click.option(
    "--hash",
    "hash_algorithm",
    type=click.Choice(SUPPORTED_HASHES),
    default="sha256",
    show_default=True,
    help="Signature hash algorithm.",
)
def verify_command(
    text: str | None,
    file_path: str | None,
    signature: str,
    key_path: str,
    hash_algorithm: str,
) -> list[dict[str, Any]]:
    """Verify a base64 signature against data and a public key."""
    data = _read_input(text, file_path)
    public_key = _read_text_file(key_path)
    try:
        valid = verify_signature(data, signature, public_key, hash_algorithm=hash_algorithm)
    except (TypeError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    return [{"valid": valid, "hash_algorithm": hash_algorithm, "bytes": len(data)}]


@crypto_group.command(name="ssh-keygen")
@common_cli_options()
@click.option(
    "--algorithm",
    type=click.Choice(SUPPORTED_SSH_ALGORITHMS),
    default="ed25519",
    show_default=True,
    help="SSH key algorithm.",
)
@click.option("--key-size", type=click.IntRange(2048, 8192), default=2048, show_default=True, help="RSA key size.")
@click.option("--comment", default="", help="Comment appended to the public key line.")
@click.option("--private-key-out", type=click.Path(dir_okay=False), default=None, help="Private key output path.")
@click.option("--public-key-out", type=click.Path(dir_okay=False), default=None, help="Public key output path.")
def ssh_keygen_command(
    algorithm: str,
    key_size: int,
    comment: str,
    private_key_out: str | None,
    public_key_out: str | None,
) -> list[dict[str, Any]]:
    """Generate an OpenSSH-formatted key pair and SHA-256 fingerprint."""
    try:
        result = generate_ssh_keypair(algorithm=algorithm, key_size=key_size, comment=comment)
    except (TypeError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    private_path = _write_file(private_key_out, str(result["private_key"]), private=True)
    public_path = _write_file(public_key_out, str(result["public_key"]))
    if private_path is not None:
        result["private_key_path"] = private_path
        result.pop("private_key", None)
    if public_path is not None:
        result["public_key_path"] = public_path
    return [result]


@crypto_group.command(name="ssh-fingerprint")
@common_cli_options()
@click.option(
    "--file",
    "file_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="File containing an OpenSSH public key line.",
)
@click.argument("public_key", required=False)
def ssh_fingerprint_command(
    public_key: str | None,
    file_path: str | None,
) -> list[dict[str, Any]]:
    """Compute the OpenSSH SHA256 fingerprint of a public key line."""
    if file_path is not None:
        value = _read_text_file(file_path)
    elif public_key is not None:
        value = public_key
    else:
        raise click.UsageError("Provide a public key argument or --file")
    try:
        fingerprint = ssh_public_key_fingerprint(value)
    except (TypeError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    return [{"fingerprint": fingerprint}]


@crypto_group.command(name="random")
@common_cli_options()
@click.option("--bytes", "num_bytes", type=click.IntRange(1, 1024), default=32, show_default=True, help="Random bytes.")
@click.option(
    "--encoding",
    type=click.Choice(["hex", "base64"]),
    default="hex",
    show_default=True,
    help="Output encoding.",
)
def random_command(num_bytes: int, encoding: str) -> list[dict[str, Any]]:
    """Generate cryptographically secure random bytes."""
    return [{"bytes": num_bytes, "encoding": encoding, "value": secure_random(num_bytes, encoding=encoding)}]


@crypto_group.command(name="tls-audit")
@common_cli_options(include_timeout=True)
@click.option("--port", type=int, default=443, show_default=True, help="TLS port.")
@click.argument("host")
def tls_audit_command(host: str, port: int, timeout_config: TimeoutConfig) -> list[dict[str, Any]]:
    """Audit a TLS endpoint against the configured cryptographic policy."""
    policy = CryptoPolicy.from_config(active_config())
    return [audit_tls(host, port, timeout_config=timeout_config, policy=policy)]


@crypto_group.command(name="https-audit")
@common_cli_options(include_timeout=True)
@click.option("--no-verify", is_flag=True, help="Disable TLS certificate verification for HTTP checks.")
@click.argument("url")
def https_audit_command(
    url: str,
    timeout_config: TimeoutConfig,
    *,
    no_verify: bool,
) -> list[dict[str, Any]]:
    """Audit HTTPS TLS, security headers and HSTS for a URL."""
    try:
        parsed = urlsplit(url if "://" in url else f"https://{url}")
        port = parsed.port or 443
    except ValueError as exc:
        raise click.ClickException("Invalid URL") from exc
    host = parsed.hostname or url
    policy = CryptoPolicy.from_config(active_config())
    tls = audit_tls(host, port, timeout_config=timeout_config, policy=policy)
    headers = check_http_security_headers(url, timeout_config=timeout_config, verify_ssl=not no_verify)
    hsts = check_hsts(url, timeout_config=timeout_config, verify_ssl=not no_verify)
    return [{
        "url": url,
        "host": host,
        "port": port,
        "score": headers.get("score"),
        "tls": tls,
        "headers": headers,
        "hsts": hsts,
    }]


@crypto_group.command(name="ssh-banner")
@common_cli_options(include_timeout=True)
@click.option("--port", type=int, default=22, show_default=True, help="SSH port.")
@click.argument("host")
def ssh_banner_command(host: str, port: int, timeout_config: TimeoutConfig) -> list[dict[str, Any]]:
    """Connect to an SSH endpoint and parse its banner and software version."""
    return [probe_ssh_banner(host, port, timeout_config=timeout_config)]
