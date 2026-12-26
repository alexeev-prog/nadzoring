"""Tests for offline crypto tools, SSH inspection, crypto commands and dashboard crypto APIs."""

from __future__ import annotations

import asyncio
import base64
import json
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer
from click.testing import CliRunner
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec
from cryptography.x509.oid import NameOID

from nadzoring.commands import crypto_commands
from nadzoring.security import crypto_tools, ssh_tools
from nadzoring.security.crypto_tools import (
    _ASYMMETRIC_PREFIX,
    _SYMMETRIC_PREFIX,
    _encode,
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
from nadzoring.web import preferences, server


def test_symmetric_encryption_roundtrip_and_errors():
    """Symmetric ciphers round-trip, encode binary data and reject invalid tokens."""
    for algorithm in ("aes-256-gcm", "chacha20-poly1305"):
        token = symmetric_encrypt(b"hello", "pass", algorithm=algorithm)
        assert token.startswith(_SYMMETRIC_PREFIX)
        assert symmetric_decrypt(token, "pass") == b"hello"
    assert describe_plaintext(b"ok") == {"bytes": 2, "encoding": "utf-8", "plaintext": "ok"}
    binary = describe_plaintext(b"\xff\xfe")
    assert binary["encoding"] == "base64"
    assert base64.b64decode(binary["plaintext"]) == b"\xff\xfe"

    with pytest.raises(ValueError, match="Unsupported symmetric cipher"):
        symmetric_encrypt(b"x", "p", algorithm="rot13")
    with pytest.raises(ValueError, match="Passphrase"):
        symmetric_encrypt(b"x", "")
    with pytest.raises(ValueError, match="passphrase or corrupted"):
        symmetric_decrypt(token, "wrong")
    with pytest.raises(ValueError, match="Invalid encrypted token"):
        symmetric_decrypt("bad", "p")
    with pytest.raises(ValueError, match="Invalid encrypted token"):
        symmetric_decrypt(123, "p")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="Invalid encrypted token"):
        symmetric_decrypt(_SYMMETRIC_PREFIX + "!!!", "p")
    non_dict = _SYMMETRIC_PREFIX + base64.b64encode(b"[]").decode("ascii")
    with pytest.raises(TypeError, match="Invalid encrypted token"):
        symmetric_decrypt(non_dict, "p")
    with pytest.raises(ValueError, match="Unsupported symmetric cipher in token"):
        symmetric_decrypt(_encode(_SYMMETRIC_PREFIX, {"algorithm": "rot13"}), "p")
    short_salt = _encode(_SYMMETRIC_PREFIX, {
        "algorithm": "aes-256-gcm",
        "salt": base64.b64encode(b"short").decode("ascii"),
        "nonce": base64.b64encode(b"0" * 12).decode("ascii"),
        "ciphertext": "",
    })
    with pytest.raises(ValueError, match="Invalid encrypted token parameters"):
        symmetric_decrypt(short_salt, "p")
    short_nonce = _encode(_SYMMETRIC_PREFIX, {
        "algorithm": "aes-256-gcm",
        "salt": base64.b64encode(b"0" * 16).decode("ascii"),
        "nonce": base64.b64encode(b"0").decode("ascii"),
        "ciphertext": "",
    })
    with pytest.raises(ValueError, match="Invalid encrypted token parameters"):
        symmetric_decrypt(short_nonce, "p")
    bad_field_type = _encode(_SYMMETRIC_PREFIX, {
        "algorithm": "aes-256-gcm",
        "salt": 5,
        "nonce": "x",
        "ciphertext": "x",
    })
    with pytest.raises(TypeError, match="Invalid salt encoding"):
        symmetric_decrypt(bad_field_type, "p")
    bad_field_b64 = _encode(_SYMMETRIC_PREFIX, {
        "algorithm": "aes-256-gcm",
        "salt": "!!!",
        "nonce": "x",
        "ciphertext": "x",
    })
    with pytest.raises(ValueError, match="Invalid salt encoding"):
        symmetric_decrypt(bad_field_b64, "p")
    with pytest.raises(ValueError, match="Unsupported symmetric cipher"):
        crypto_tools._symmetric_cipher("rot13", b"0" * 32)

    assert len(secure_random(4)) == 8
    assert len(base64.b64decode(secure_random(4, encoding="base64"))) == 4
    with pytest.raises(ValueError, match="between 1 and 1024"):
        secure_random(0)
    with pytest.raises(ValueError, match="between 1 and 1024"):
        secure_random(True)
    with pytest.raises(ValueError, match="Unsupported encoding"):
        secure_random(4, encoding="base32")


def test_symmetric_cipher_dispatch_uses_selected_primitive(monkeypatch):
    """Each symmetric algorithm uses its own primitive, never a silent substitute."""
    class Poison:
        def __init__(self, *_args, **_kwargs):
            raise AssertionError("unexpected cipher implementation")

    with monkeypatch.context() as patch:
        patch.setattr(crypto_tools, "AESGCM", Poison)
        token = symmetric_encrypt(b"hello", "pass", algorithm="chacha20-poly1305")
        assert symmetric_decrypt(token, "pass") == b"hello"
    with monkeypatch.context() as patch:
        patch.setattr(crypto_tools, "ChaCha20Poly1305", Poison)
        token = symmetric_encrypt(b"hello", "pass", algorithm="aes-256-gcm")
        assert symmetric_decrypt(token, "pass") == b"hello"


def test_keypair_generation_and_validation():
    """Key pair generation covers all algorithms and validation branches."""
    rsa_pair = generate_keypair("rsa", key_size=2048)
    assert rsa_pair["key_algorithm"] == "RSA"
    assert rsa_pair["bits"] == 2048
    assert "BEGIN PRIVATE KEY" in rsa_pair["private_key_pem"]
    assert "BEGIN PUBLIC KEY" in rsa_pair["public_key_pem"]
    ec_pair = generate_keypair("ec", curve="secp384r1")
    assert ec_pair["key_algorithm"] == "EC"
    assert ec_pair["bits"] == 384
    assert generate_keypair("ec", curve="secp256r1")["bits"] == 256
    assert generate_keypair("ec", curve="secp521r1")["bits"] == 521
    assert generate_keypair("ed25519")["key_algorithm"] == "Ed25519"
    assert generate_keypair("ed448")["key_algorithm"] == "Ed448"

    with pytest.raises(ValueError, match="Unsupported key algorithm"):
        generate_keypair("dsa")
    with pytest.raises(ValueError, match="RSA key_size"):
        generate_keypair("rsa", key_size=1024)
    with pytest.raises(ValueError, match="RSA key_size"):
        generate_keypair("rsa", key_size=True)
    with pytest.raises(ValueError, match="Unsupported EC curve"):
        generate_keypair("ec", curve="secp192r1")
    with pytest.raises(ValueError, match="Unsupported key algorithm"):
        crypto_tools._generate_private_key("dsa")
    with pytest.raises(ValueError, match="Unsupported hash"):
        asymmetric_encrypt(b"x", "not-even-read", hash_algorithm="md5")


def test_self_signed_certificate_and_inspection():
    """Self-signed certificates are created for RSA, EC and EdDSA and inspected."""
    now = datetime.now(UTC)
    cert = create_self_signed_certificate(
        "example.com",
        san=("example.com", "www.example.com"),
        days=30,
        algorithm="rsa",
        now=now,
    )
    assert cert["san"] == ["example.com", "www.example.com"]
    assert cert["not_before"].startswith((now - timedelta(minutes=1)).date().isoformat())
    assert cert["not_after"].startswith((now + timedelta(days=30)).date().isoformat())
    info = inspect_certificate(cert["certificate_pem"], hostname="www.example.com")
    assert info["valid"] is True
    assert info["san"] == ["example.com", "www.example.com"]
    assert info["fingerprint_sha256"] == cert["fingerprint_sha256"]
    parsed = x509.load_pem_x509_certificate(cert["certificate_pem"].encode("utf-8"))
    der = parsed.public_bytes(serialization.Encoding.DER)
    assert inspect_certificate(der)["valid"] is True

    ec_cert = create_self_signed_certificate("ec.example", algorithm="ec", curve="secp256r1", hash_algorithm="sha384")
    assert ec_cert["key_algorithm"] == "EC"
    ed_cert = create_self_signed_certificate("ed.example", algorithm="ed25519")
    assert ed_cert["key_algorithm"] == "Ed25519"

    with pytest.raises(ValueError, match="common_name"):
        create_self_signed_certificate(" ")
    with pytest.raises(ValueError, match="common_name"):
        create_self_signed_certificate("a" * 254)
    with pytest.raises(ValueError, match="days"):
        create_self_signed_certificate("x", days=0)
    with pytest.raises(ValueError, match="days"):
        create_self_signed_certificate("x", days=True)
    with pytest.raises(ValueError, match="Unsupported hash"):
        create_self_signed_certificate("x", hash_algorithm="md5")
    with pytest.raises(ValueError, match="Unsupported key algorithm"):
        create_self_signed_certificate("x", algorithm="dsa")
    with pytest.raises(ValueError, match="SAN"):
        create_self_signed_certificate("x", san=("",))
    with pytest.raises(ValueError, match="SAN"):
        create_self_signed_certificate("x", san=(5,))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="Invalid certificate data"):
        inspect_certificate(b"not a certificate")

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "nosa.example")])
    cert_obj = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(days=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=10))
        .sign(key, hashes.SHA256())
    )
    pem = cert_obj.public_bytes(serialization.Encoding.PEM).decode("ascii")
    assert inspect_certificate(pem)["san"] == []


def test_ssh_key_helpers():
    """OpenSSH key generation and fingerprints cover valid and invalid inputs."""
    ed_key = generate_ssh_keypair(comment="me@host")
    assert ed_key["public_key"].endswith("me@host")
    assert ed_key["fingerprint"].startswith("SHA256:")
    assert ssh_public_key_fingerprint(ed_key["public_key"]) == ed_key["fingerprint"]
    rsa_key = generate_ssh_keypair(algorithm="rsa", key_size=2048)
    assert rsa_key["key_algorithm"] == "RSA"
    with pytest.raises(ValueError, match="SSH algorithm"):
        generate_ssh_keypair(algorithm="dsa")
    with pytest.raises(ValueError, match="RSA key_size"):
        generate_ssh_keypair(algorithm="rsa", key_size=1024)
    for bad in ("bad", "ssh-ed25519", "ssh-ed25519 !!!"):
        with pytest.raises(ValueError, match="Invalid OpenSSH public key"):
            ssh_public_key_fingerprint(bad)


def test_asymmetric_encryption_and_signatures():
    """Hybrid encryption, signing and verification cover all key types and errors."""
    rsa_pair = generate_keypair("rsa")
    token = asymmetric_encrypt(b"secret", rsa_pair["public_key_pem"])
    assert token.startswith(_ASYMMETRIC_PREFIX)
    assert asymmetric_decrypt(token, rsa_pair["private_key_pem"]) == b"secret"
    token_sha512 = asymmetric_encrypt(b"secret", rsa_pair["public_key_pem"], hash_algorithm="sha512")
    assert asymmetric_decrypt(token_sha512, rsa_pair["private_key_pem"]) == b"secret"
    with pytest.raises(ValueError, match="Invalid public key PEM"):
        asymmetric_encrypt(b"x", "not pem")
    ec_pair = generate_keypair("ec")
    with pytest.raises(TypeError, match="requires an RSA public key"):
        asymmetric_encrypt(b"x", ec_pair["public_key_pem"])
    with pytest.raises(ValueError, match="Unsupported hash algorithm in token"):
        asymmetric_decrypt(_encode(_ASYMMETRIC_PREFIX, {"hash_algorithm": "md5"}), rsa_pair["private_key_pem"])
    with pytest.raises(ValueError, match="Invalid private key PEM"):
        asymmetric_decrypt(token, "not pem")
    with pytest.raises(TypeError, match="requires an RSA private key"):
        asymmetric_decrypt(token, ec_pair["private_key_pem"])
    bad_nonce = _encode(_ASYMMETRIC_PREFIX, {
        "hash_algorithm": "sha256",
        "wrapped_key": base64.b64encode(b"x").decode("ascii"),
        "nonce": base64.b64encode(b"short").decode("ascii"),
        "ciphertext": "",
    })
    with pytest.raises(ValueError, match="Invalid encrypted token parameters"):
        asymmetric_decrypt(bad_nonce, rsa_pair["private_key_pem"])
    other_pair = generate_keypair("rsa")
    with pytest.raises(ValueError, match="Decryption failed"):
        asymmetric_decrypt(token, other_pair["private_key_pem"])

    for algorithm in ("rsa", "ec", "ed25519", "ed448"):
        pair = generate_keypair(algorithm)
        signature = sign_data(b"message", pair["private_key_pem"])
        assert verify_signature(b"message", signature, pair["public_key_pem"]) is True
        assert verify_signature(b"other", signature, pair["public_key_pem"]) is False
    with pytest.raises(ValueError, match="Invalid private key PEM"):
        sign_data(b"x", "bad")
    with pytest.raises(ValueError, match="Invalid public key PEM"):
        verify_signature(b"x", "", "bad")
    with pytest.raises(ValueError, match="Invalid signature encoding"):
        verify_signature(b"x", "!!!", rsa_pair["public_key_pem"])
    with pytest.raises(TypeError, match="Invalid signature encoding"):
        verify_signature(b"x", 5, rsa_pair["public_key_pem"])  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="Unsupported hash"):
        sign_data(b"x", rsa_pair["private_key_pem"], hash_algorithm="md5")
    with pytest.raises(ValueError, match="Unsupported hash"):
        verify_signature(b"x", "c2ln", rsa_pair["public_key_pem"], hash_algorithm="md5")

    dsa_key = dsa.generate_private_key(key_size=2048)
    dsa_private = dsa_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    dsa_public = dsa_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    with pytest.raises(TypeError, match="Unsupported signing key algorithm"):
        sign_data(b"x", dsa_private)
    with pytest.raises(TypeError, match="Unsupported verification key algorithm"):
        verify_signature(b"x", base64.b64encode(b"sig").decode("ascii"), dsa_public)


def test_ssh_banner_probe(monkeypatch):
    """SSH banner probing handles SSH, other protocols, empty banners and errors."""

    class FakeSocket:
        """Minimal socket double returning a fixed payload."""

        def __init__(self, payload: bytes) -> None:
            self.payload = payload
            self.timeout: float | None = None

        def __enter__(self) -> FakeSocket:
            return self

        def __exit__(self, *_args: Any) -> bool:
            return False

        def settimeout(self, value: float) -> None:
            self.timeout = value

        def recv(self, _size: int) -> bytes:
            return self.payload

    payloads = [b"SSH-2.0-OpenSSH_9.6\r\n", b"SSH-2.0\r\n", b"HTTP/1.1 200 OK\r\n", b""]
    for payload in payloads:
        monkeypatch.setattr(ssh_tools.socket, "create_connection", lambda *_a, _p=payload, **_k: FakeSocket(_p))
        result = ssh_tools.probe_ssh_banner("example.com", 22)
        if payload == b"SSH-2.0-OpenSSH_9.6\r\n":
            assert result["ssh"] is True
            assert result["protocol"] == "SSH-2.0"
            assert result["software"] == "OpenSSH_9.6"
            assert result["ok"] is True
        elif payload == b"SSH-2.0\r\n":
            assert result["ssh"] is True
            assert result["software"] is None
        elif payload == b"HTTP/1.1 200 OK\r\n":
            assert result["ssh"] is False
            assert result["protocol"] is None
            assert result["ok"] is True
        else:
            assert result["ok"] is False
            assert result["error"] == "Empty banner"

    def fail_connection(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError("refused")

    monkeypatch.setattr(ssh_tools.socket, "create_connection", fail_connection)
    failed = ssh_tools.probe_ssh_banner("example.com", 22)
    assert failed["ok"] is False
    assert failed["error"] == "refused"


def test_crypto_cli_commands(tmp_path: Path, monkeypatch):
    """Crypto command group helpers execute offline and network stubs."""
    runner = CliRunner()
    rsa_pair = generate_keypair("rsa")
    pub_path = tmp_path / "public.pem"
    priv_path = tmp_path / "private.pem"
    pub_path.write_text(rsa_pair["public_key_pem"], encoding="utf-8")
    priv_path.write_text(rsa_pair["private_key_pem"], encoding="utf-8")

    assert runner.invoke(crypto_commands.encrypt_command, ["--text", "hello", "--passphrase", "pw"]).exit_code == 0
    binary_file = tmp_path / "input.bin"
    binary_file.write_bytes(b"\x00\x01binary")
    encrypted_file = runner.invoke(
        crypto_commands.encrypt_command,
        ["--file", str(binary_file), "--passphrase", "pw", "--algorithm", "chacha20-poly1305"],
    )
    assert encrypted_file.exit_code == 0
    assert runner.invoke(crypto_commands.encrypt_command, ["--passphrase", "pw"], input="stdin text").exit_code == 0
    assert runner.invoke(
        crypto_commands.encrypt_command,
        ["--text", "a", "--file", str(binary_file), "--passphrase", "pw"],
    ).exit_code != 0
    assert runner.invoke(crypto_commands.encrypt_command, ["--passphrase", "pw"], input="").exit_code != 0
    assert runner.invoke(
        crypto_commands.encrypt_command,
        ["--file", str(tmp_path / "missing.bin"), "--passphrase", "pw"],
    ).exit_code != 0
    assert runner.invoke(crypto_commands.encrypt_command, ["--text", "x", "--passphrase", ""]).exit_code != 0

    token = symmetric_encrypt(b"hello", "pw")
    binary_token = symmetric_encrypt(b"\xff\xfe", "pw")
    assert runner.invoke(crypto_commands.decrypt_command, [token, "--passphrase", "pw"]).exit_code == 0
    assert runner.invoke(crypto_commands.decrypt_command, [binary_token, "--passphrase", "pw"]).exit_code == 0
    assert runner.invoke(crypto_commands.decrypt_command, ["bad", "--passphrase", "pw"]).exit_code != 0

    assert runner.invoke(
        crypto_commands.asym_encrypt_command,
        ["--text", "secret", "--public-key", str(pub_path)],
    ).exit_code == 0
    asym_token = asymmetric_encrypt(b"secret", rsa_pair["public_key_pem"])
    assert runner.invoke(
        crypto_commands.asym_decrypt_command,
        [asym_token, "--private-key", str(priv_path)],
    ).exit_code == 0
    bad_pem = tmp_path / "bad.pem"
    bad_pem.write_text("not a key", encoding="utf-8")
    assert runner.invoke(
        crypto_commands.asym_encrypt_command,
        ["--text", "secret", "--public-key", str(bad_pem)],
    ).exit_code != 0
    assert runner.invoke(
        crypto_commands.asym_decrypt_command,
        [asym_token, "--private-key", str(bad_pem)],
    ).exit_code != 0

    key_out = tmp_path / "out" / "private.pem"
    pub_out = tmp_path / "out" / "public.pem"
    keygen = runner.invoke(
        crypto_commands.keygen_command,
        ["--algorithm", "rsa", "--key-size", "2048", "--private-key-out", str(key_out), "--public-key-out", str(pub_out)],
    )
    assert keygen.exit_code == 0
    assert "BEGIN PRIVATE KEY" in key_out.read_text(encoding="utf-8")
    assert stat.S_IMODE(key_out.stat().st_mode) == 0o600
    assert pub_out.exists()
    assert runner.invoke(crypto_commands.keygen_command, ["--algorithm", "ed25519"]).exit_code == 0
    assert runner.invoke(crypto_commands.keygen_command, ["--algorithm", "ec", "--curve", "secp384r1"]).exit_code == 0

    cert_out = tmp_path / "cert.pem"
    cert_key_out = tmp_path / "cert.key"
    cert_create = runner.invoke(
        crypto_commands.cert_create_command,
        [
            "example.com",
            "--san",
            "www.example.com",
            "--san",
            "api.example.com",
            "--days",
            "30",
            "--algorithm",
            "ec",
            "--curve",
            "secp256r1",
            "--hash",
            "sha384",
            "--cert-out",
            str(cert_out),
            "--key-out",
            str(cert_key_out),
        ],
    )
    assert cert_create.exit_code == 0
    assert "BEGIN CERTIFICATE" in cert_out.read_text(encoding="utf-8")
    assert stat.S_IMODE(cert_key_out.stat().st_mode) == 0o600
    assert runner.invoke(crypto_commands.cert_create_command, ["example.com"]).exit_code == 0
    assert runner.invoke(crypto_commands.cert_create_command, ["   "]).exit_code != 0
    pem = cert_out.read_text(encoding="utf-8")
    assert runner.invoke(
        crypto_commands.cert_inspect_command,
        ["--hostname", "example.com", "--", pem],
    ).exit_code == 0
    der = x509.load_pem_x509_certificate(pem.encode("utf-8")).public_bytes(serialization.Encoding.DER)
    der_path = tmp_path / "cert.der"
    der_path.write_bytes(der)
    assert runner.invoke(crypto_commands.cert_inspect_command, ["--file", str(der_path)]).exit_code == 0
    assert runner.invoke(crypto_commands.cert_inspect_command, []).exit_code != 0
    assert runner.invoke(crypto_commands.cert_inspect_command, ["bad cert"]).exit_code != 0

    message_file = tmp_path / "message.txt"
    message_file.write_text("msg", encoding="utf-8")
    signature = sign_data(b"msg", rsa_pair["private_key_pem"])
    assert runner.invoke(
        crypto_commands.sign_command,
        ["--text", "msg", "--key", str(priv_path)],
    ).exit_code == 0
    assert runner.invoke(
        crypto_commands.sign_command,
        ["--file", str(message_file), "--key", str(priv_path)],
    ).exit_code == 0
    assert runner.invoke(
        crypto_commands.verify_command,
        ["--text", "msg", "--signature", signature, "--key", str(pub_path)],
    ).exit_code == 0
    assert runner.invoke(
        crypto_commands.verify_command,
        ["--file", str(message_file), "--signature", signature, "--key", str(pub_path)],
    ).exit_code == 0
    assert runner.invoke(
        crypto_commands.verify_command,
        ["--text", "other", "--signature", signature, "--key", str(pub_path)],
    ).exit_code == 0
    assert runner.invoke(
        crypto_commands.verify_command,
        ["--text", "msg", "--signature", "!!!", "--key", str(pub_path)],
    ).exit_code != 0
    assert runner.invoke(
        crypto_commands.sign_command,
        ["--text", "msg", "--key", str(bad_pem)],
    ).exit_code != 0

    ssh_private = tmp_path / "id_ed25519"
    ssh_public = tmp_path / "id_ed25519.pub"
    ssh_keygen = runner.invoke(
        crypto_commands.ssh_keygen_command,
        ["--comment", "user@host", "--private-key-out", str(ssh_private), "--public-key-out", str(ssh_public)],
    )
    assert ssh_keygen.exit_code == 0
    assert stat.S_IMODE(ssh_private.stat().st_mode) == 0o600
    assert runner.invoke(crypto_commands.ssh_keygen_command, []).exit_code == 0
    assert runner.invoke(
        crypto_commands.ssh_keygen_command,
        ["--algorithm", "rsa", "--key-size", "2048"],
    ).exit_code == 0
    ssh_pub_text = ssh_public.read_text(encoding="utf-8").strip()
    assert runner.invoke(crypto_commands.ssh_fingerprint_command, [ssh_pub_text]).exit_code == 0
    assert runner.invoke(
        crypto_commands.ssh_fingerprint_command,
        ["--file", str(ssh_public)],
    ).exit_code == 0
    assert runner.invoke(crypto_commands.ssh_fingerprint_command, []).exit_code != 0
    assert runner.invoke(crypto_commands.ssh_fingerprint_command, ["bad key"]).exit_code != 0

    assert runner.invoke(crypto_commands.random_command, []).exit_code == 0
    assert runner.invoke(
        crypto_commands.random_command,
        ["--bytes", "16", "--encoding", "base64"],
    ).exit_code == 0

    calls: list[tuple[str, Any]] = []

    def fake_audit(host: str, port: int, **_kwargs: Any) -> dict[str, Any]:
        calls.append(("tls", (host, port)))
        return {"ok": True}

    def fake_headers(url: str, **kwargs: Any) -> dict[str, Any]:
        calls.append(("headers", (url, kwargs.get("verify_ssl"))))
        return {"score": 90}

    def fake_hsts(url: str, **kwargs: Any) -> dict[str, Any]:
        calls.append(("hsts", (url, kwargs.get("verify_ssl"))))
        return {"hsts": True}

    monkeypatch.setattr(crypto_commands, "audit_tls", fake_audit)
    monkeypatch.setattr(crypto_commands, "check_http_security_headers", fake_headers)
    monkeypatch.setattr(crypto_commands, "check_hsts", fake_hsts)
    assert runner.invoke(crypto_commands.tls_audit_command, ["example.com", "--port", "8443"]).exit_code == 0
    assert runner.invoke(
        crypto_commands.https_audit_command,
        ["https://example.com:8443/path"],
    ).exit_code == 0
    assert runner.invoke(crypto_commands.https_audit_command, ["example.com"]).exit_code == 0
    assert runner.invoke(crypto_commands.https_audit_command, ["example.com", "--no-verify"]).exit_code == 0
    assert runner.invoke(crypto_commands.https_audit_command, ["https:///path"]).exit_code == 0
    assert ("tls", ("example.com", 8443)) in calls
    assert ("headers", ("example.com", False)) in calls

    def fake_banner(host: str, port: int, **_kwargs: Any) -> dict[str, Any]:
        return {"ok": True, "target": host, "port": port}

    monkeypatch.setattr(crypto_commands, "probe_ssh_banner", fake_banner)
    assert runner.invoke(
        crypto_commands.ssh_banner_command,
        ["example.com", "--port", "2222"],
    ).exit_code == 0


def test_cli_key_exports_redact_private_material_from_output(tmp_path: Path):
    """Writing a private key to a file keeps PEM material out of CLI stdout."""
    runner = CliRunner()
    key_path = tmp_path / "key.pem"
    pub_path = tmp_path / "pub.pem"
    keygen = runner.invoke(
        crypto_commands.keygen_command,
        [
            "--algorithm",
            "ed25519",
            "--private-key-out",
            str(key_path),
            "--public-key-out",
            str(pub_path),
        ],
    )
    assert keygen.exit_code == 0
    assert "BEGIN PRIVATE KEY" in key_path.read_text(encoding="utf-8")
    assert "BEGIN PRIVATE KEY" not in keygen.output
    assert "private_key_pem" not in keygen.output

    cert_path = tmp_path / "cert.pem"
    cert_key_path = tmp_path / "cert.key"
    cert_create = runner.invoke(
        crypto_commands.cert_create_command,
        [
            "example.com",
            "--algorithm",
            "ec",
            "--curve",
            "secp256r1",
            "--cert-out",
            str(cert_path),
            "--key-out",
            str(cert_key_path),
        ],
    )
    assert cert_create.exit_code == 0
    assert "BEGIN PRIVATE KEY" in cert_key_path.read_text(encoding="utf-8")
    assert "BEGIN PRIVATE KEY" not in cert_create.output

    ssh_key = tmp_path / "id_ed25519"
    ssh_pub = tmp_path / "id_ed25519.pub"
    ssh_keygen = runner.invoke(
        crypto_commands.ssh_keygen_command,
        ["--private-key-out", str(ssh_key), "--public-key-out", str(ssh_pub)],
    )
    assert ssh_keygen.exit_code == 0
    assert "PRIVATE KEY" in ssh_key.read_text(encoding="utf-8")
    assert "PRIVATE KEY" not in ssh_keygen.output


def test_crypto_command_io_error_paths(tmp_path: Path, monkeypatch):
    """File and crypto failures are converted into Click errors."""
    runner = CliRunner()
    existing = tmp_path / "existing.txt"
    existing.write_text("x", encoding="utf-8")

    def fail_oserror(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError("disk failure")

    with monkeypatch.context() as patch:
        patch.setattr(Path, "read_text", fail_oserror)
        assert runner.invoke(
            crypto_commands.ssh_fingerprint_command,
            ["--file", str(existing)],
        ).exit_code != 0
    with monkeypatch.context() as patch:
        patch.setattr(Path, "read_bytes", fail_oserror)
        assert runner.invoke(
            crypto_commands.cert_inspect_command,
            ["--file", str(existing)],
        ).exit_code != 0
    with monkeypatch.context() as patch:
        patch.setattr(crypto_commands, "atomic_write_text", fail_oserror)
        assert runner.invoke(
            crypto_commands.keygen_command,
            ["--algorithm", "ed25519", "--private-key-out", str(tmp_path / "out.pem")],
        ).exit_code != 0

    def fail_crypto(*_args: Any, **_kwargs: Any) -> Any:
        raise ValueError("broken")

    with monkeypatch.context() as patch:
        patch.setattr(crypto_commands, "generate_keypair", fail_crypto)
        assert runner.invoke(crypto_commands.keygen_command, []).exit_code != 0
    with monkeypatch.context() as patch:
        patch.setattr(crypto_commands, "generate_ssh_keypair", fail_crypto)
        assert runner.invoke(crypto_commands.ssh_keygen_command, []).exit_code != 0


def test_preferences_crypto_settings():
    """Dashboard crypto settings validate choices, ranges and hash lists."""
    defaults = preferences.default_preferences()
    updated = preferences.update_preferences(
        defaults,
        {
            "crypto_mode": True,
            "crypto_symmetric_cipher": "chacha20-poly1305",
            "crypto_key_algorithm": "ec",
            "crypto_rsa_bits": 4096,
            "crypto_ec_curve": "secp521r1",
            "crypto_hash_algorithm": "sha512",
            "crypto_cert_days": 30,
            "crypto_tls_min_version": "1.3",
            "crypto_require_pfs": False,
            "crypto_min_key_bits": 4096,
            "crypto_allowed_hashes": ["sha512", "sha512", "sha384"],
            "crypto_ssh_algorithm": "rsa",
        },
    )
    data = updated.to_dict()
    assert data["crypto_mode"] is True
    assert data["crypto_symmetric_cipher"] == "chacha20-poly1305"
    assert data["crypto_key_algorithm"] == "ec"
    assert data["crypto_rsa_bits"] == 4096
    assert data["crypto_ec_curve"] == "secp521r1"
    assert data["crypto_hash_algorithm"] == "sha512"
    assert data["crypto_cert_days"] == 30
    assert data["crypto_tls_min_version"] == "1.3"
    assert data["crypto_require_pfs"] is False
    assert data["crypto_min_key_bits"] == 4096
    assert data["crypto_allowed_hashes"] == ["sha512", "sha384"]
    assert updated.crypto_allowed_hashes == ("sha512", "sha384")
    assert data["crypto_ssh_algorithm"] == "rsa"

    for bits in preferences.RSA_BITS_CHOICES:
        assert preferences.update_preferences(defaults, {"crypto_rsa_bits": bits}).crypto_rsa_bits == bits
    assert preferences.update_preferences(defaults, {"crypto_cert_days": 1}).crypto_cert_days == 1
    assert preferences.update_preferences(defaults, {"crypto_cert_days": 3650}).crypto_cert_days == 3650
    assert preferences.update_preferences(defaults, {"crypto_min_key_bits": 1024}).crypto_min_key_bits == 1024
    assert preferences.update_preferences(defaults, {"crypto_min_key_bits": 16384}).crypto_min_key_bits == 16384
    assert preferences.update_preferences(defaults, {"crypto_allowed_hashes": ["sha256"]}).crypto_allowed_hashes == ("sha256",)

    invalid_cases: list[tuple[dict[str, Any], type[Exception], str]] = [
        ({"crypto_symmetric_cipher": "rot13"}, ValueError, "crypto_symmetric_cipher"),
        ({"crypto_key_algorithm": "dsa"}, ValueError, "crypto_key_algorithm"),
        ({"crypto_rsa_bits": 2049}, ValueError, "crypto_rsa_bits"),
        ({"crypto_rsa_bits": True}, ValueError, "crypto_rsa_bits"),
        ({"crypto_ec_curve": "secp192r1"}, ValueError, "crypto_ec_curve"),
        ({"crypto_hash_algorithm": "md5"}, ValueError, "crypto_hash_algorithm"),
        ({"crypto_cert_days": 0}, ValueError, "crypto_cert_days"),
        ({"crypto_cert_days": "30"}, TypeError, "crypto_cert_days"),
        ({"crypto_tls_min_version": "1.0"}, ValueError, "crypto_tls_min_version"),
        ({"crypto_require_pfs": "yes"}, TypeError, "crypto_require_pfs"),
        ({"crypto_min_key_bits": 512}, ValueError, "crypto_min_key_bits"),
        ({"crypto_min_key_bits": "big"}, TypeError, "crypto_min_key_bits"),
        ({"crypto_allowed_hashes": "sha256"}, TypeError, "crypto_allowed_hashes"),
        ({"crypto_allowed_hashes": ["md5"]}, ValueError, "crypto_allowed_hashes"),
        ({"crypto_allowed_hashes": [5]}, ValueError, "crypto_allowed_hashes"),
        ({"crypto_allowed_hashes": []}, ValueError, "crypto_allowed_hashes"),
        ({"crypto_ssh_algorithm": "dsa"}, ValueError, "crypto_ssh_algorithm"),
    ]
    for payload, error_type, message in invalid_cases:
        with pytest.raises(error_type, match=message):
            preferences.update_preferences(defaults, payload)


def _settings(tmp_path: Path) -> server.WebSettings:
    """Create isolated dashboard settings."""
    static = tmp_path / "static"
    static.mkdir(exist_ok=True)
    (static / "index.html").write_text("<h1>dash</h1>", encoding="utf-8")
    (static / "styles.css").write_text("body{}", encoding="utf-8")
    return server.WebSettings(
        static_dir=static,
        pipelines_file=tmp_path / "pipelines.json",
        history_file=tmp_path / "history.jsonl",
        reports_dir=tmp_path / "reports",
        log_file=tmp_path / "events.jsonl",
        auth_file=tmp_path / "auth.json",
        run_timeout=5.0,
        config_file=tmp_path / "nadzoring.toml",
    )


async def _scenario(settings: server.WebSettings, callback: Any) -> Any:
    """Run an async scenario against a live test dashboard."""
    dash = server.Dashboard(settings)
    app = dash.build()
    client = TestClient(TestServer(app), cookie_jar=aiohttp.CookieJar(unsafe=True))
    await client.start_server()
    try:
        return await callback(dash, client)
    finally:
        await client.close()


def test_dashboard_crypto_api(tmp_path: Path):
    """Dashboard crypto endpoints use preferences and never log secrets."""

    async def run() -> None:
        settings = _settings(tmp_path)

        async def scenario(dash: server.Dashboard, client: TestClient[Any, Any]) -> None:
            status = await client.get("/api/crypto/status")
            assert status.status == 200
            status_body = await status.json()
            assert status_body["algorithms"]["rsa_bits"] == [2048, 3072, 4096, 8192]
            assert status_body["policy"]["min_tls_version"] == "1.2"
            assert status_body["policy"]["allowed_hashes"] == ["sha256", "sha384", "sha512"]

            updated = await client.put(
                "/api/settings",
                json={
                    "crypto_mode": True,
                    "crypto_symmetric_cipher": "chacha20-poly1305",
                    "crypto_key_algorithm": "ec",
                    "crypto_rsa_bits": 4096,
                    "crypto_ec_curve": "secp384r1",
                    "crypto_hash_algorithm": "sha512",
                    "crypto_cert_days": 30,
                    "crypto_tls_min_version": "1.3",
                    "crypto_require_pfs": False,
                    "crypto_min_key_bits": 4096,
                    "crypto_allowed_hashes": ["sha512"],
                    "crypto_ssh_algorithm": "rsa",
                },
            )
            assert updated.status == 200
            prefs = (await updated.json())["preferences"]
            assert prefs["crypto_symmetric_cipher"] == "chacha20-poly1305"
            assert prefs["crypto_allowed_hashes"] == ["sha512"]
            policy = (await (await client.get("/api/crypto/status")).json())["policy"]
            assert policy == {
                "enabled": True,
                "min_tls_version": "1.3",
                "require_forward_secrecy": False,
                "min_key_bits": 4096,
                "allowed_hashes": ["sha512"],
                "cipher_profile": "compatible",
            }

            default_random = await client.post("/api/crypto/random", json={})
            assert default_random.status == 200
            random_body = await default_random.json()
            assert random_body["bytes"] == 32
            assert len(random_body["value"]) == 64
            b64_random = await client.post("/api/crypto/random", json={"bytes": 8, "encoding": "base64"})
            assert b64_random.status == 200
            assert (await client.post("/api/crypto/random", json={"bytes": 0})).status == 400
            assert (await client.post("/api/crypto/random", json={"bytes": "x"})).status == 400
            assert (await client.post("/api/crypto/random", json={"encoding": "hex2"})).status == 400

            encrypted = await client.post("/api/crypto/encrypt", json={"text": "hello", "passphrase": "pw"})
            assert encrypted.status == 200
            encrypted_body = await encrypted.json()
            assert encrypted_body["algorithm"] == "chacha20-poly1305"
            decrypted = await client.post(
                "/api/crypto/decrypt",
                json={"token": encrypted_body["token"], "passphrase": "pw"},
            )
            assert decrypted.status == 200
            assert (await decrypted.json())["plaintext"] == "hello"
            aes = await client.post(
                "/api/crypto/encrypt",
                json={"text": "hello", "passphrase": "pw", "algorithm": "aes-256-gcm"},
            )
            assert (await aes.json())["algorithm"] == "aes-256-gcm"
            assert (await client.post("/api/crypto/encrypt", json={"text": 1, "passphrase": "pw"})).status == 400
            assert (await client.post("/api/crypto/encrypt", json={"text": "", "passphrase": "pw"})).status == 400
            assert (await client.post("/api/crypto/encrypt", json={"text": "hi", "passphrase": ""})).status == 400
            assert (
                await client.post(
                    "/api/crypto/encrypt",
                    json={"text": "hi", "passphrase": "pw", "algorithm": "rot13"},
                )
            ).status == 400
            assert (
                await client.post(
                    "/api/crypto/decrypt",
                    json={"token": encrypted_body["token"], "passphrase": "bad"},
                )
            ).status == 400
            assert (await client.post("/api/crypto/decrypt", json={"token": 5, "passphrase": "pw"})).status == 400

            keypair_response = await client.post("/api/crypto/keypair", json={})
            assert keypair_response.status == 200
            ec_pair = (await keypair_response.json())["keypair"]
            assert ec_pair["key_algorithm"] == "EC"
            assert ec_pair["bits"] == 384
            rsa_response = await client.post(
                "/api/crypto/keypair",
                json={"algorithm": "rsa", "key_size": 2048, "curve": "secp256r1"},
            )
            assert rsa_response.status == 200
            rsa_pair = (await rsa_response.json())["keypair"]
            assert rsa_pair["key_algorithm"] == "RSA"
            assert rsa_pair["bits"] == 2048
            assert (await client.post("/api/crypto/keypair", json={"algorithm": "dsa"})).status == 400
            assert (await client.post("/api/crypto/keypair", json={"algorithm": 5})).status == 400
            assert (await client.post("/api/crypto/keypair", json={"key_size": "big"})).status == 400
            assert (await client.post("/api/crypto/keypair", json={"key_size": 1024})).status == 400
            assert (await client.post("/api/crypto/keypair", json={"curve": "bad"})).status == 400

            asym = await client.post(
                "/api/crypto/encrypt-asymmetric",
                json={"text": "secret", "public_key": rsa_pair["public_key_pem"]},
            )
            assert asym.status == 200
            asym_token = (await asym.json())["token"]
            decoded_asym = await client.post(
                "/api/crypto/decrypt-asymmetric",
                json={"token": asym_token, "private_key": rsa_pair["private_key_pem"]},
            )
            assert decoded_asym.status == 200
            assert (await decoded_asym.json())["plaintext"] == "secret"
            asym_sha = await client.post(
                "/api/crypto/encrypt-asymmetric",
                json={
                    "text": "secret",
                    "public_key": rsa_pair["public_key_pem"],
                    "hash_algorithm": "sha384",
                },
            )
            assert asym_sha.status == 200
            assert (
                await client.post(
                    "/api/crypto/encrypt-asymmetric",
                    json={"text": "x", "public_key": "bad"},
                )
            ).status == 400
            assert (
                await client.post(
                    "/api/crypto/encrypt-asymmetric",
                    json={"text": "x", "public_key": "bad", "hash_algorithm": 5},
                )
            ).status == 400
            assert (
                await client.post(
                    "/api/crypto/decrypt-asymmetric",
                    json={"token": asym_token, "private_key": "bad"},
                )
            ).status == 400

            cert_response = await client.post("/api/crypto/certificate", json={"common_name": "example.com"})
            assert cert_response.status == 200
            certificate = (await cert_response.json())["certificate"]
            assert certificate["algorithm"] == "ec"
            assert certificate["san"] == ["example.com"]
            assert certificate["key_algorithm"] == "EC"
            rsa_cert_response = await client.post(
                "/api/crypto/certificate",
                json={
                    "common_name": "example.com",
                    "san": ["a.example.com", "b.example.com"],
                    "days": 30,
                    "algorithm": "rsa",
                    "key_size": 2048,
                    "curve": "secp256r1",
                    "hash_algorithm": "sha512",
                },
            )
            assert rsa_cert_response.status == 200
            rsa_certificate = (await rsa_cert_response.json())["certificate"]
            inspected = await client.post(
                "/api/crypto/certificate/inspect",
                json={"certificate": certificate["certificate_pem"], "hostname": "example.com"},
            )
            assert inspected.status == 200
            assert (await inspected.json())["certificate"]["valid"] is True
            weak_inspected = await client.post(
                "/api/crypto/certificate/inspect",
                json={"certificate": rsa_certificate["certificate_pem"]},
            )
            assert weak_inspected.status == 200
            assert (await weak_inspected.json())["certificate"]["valid"] is False
            assert (await client.post("/api/crypto/certificate", json={"common_name": ""})).status == 400
            assert (await client.post("/api/crypto/certificate", json={"common_name": 5})).status == 400
            assert (await client.post("/api/crypto/certificate", json={"common_name": "x", "san": "bad"})).status == 400
            assert (await client.post("/api/crypto/certificate", json={"common_name": "x", "san": [5]})).status == 400
            assert (await client.post("/api/crypto/certificate", json={"common_name": "x", "days": 0})).status == 400
            assert (await client.post("/api/crypto/certificate", json={"common_name": "x", "days": "30"})).status == 400
            assert (
                await client.post("/api/crypto/certificate", json={"common_name": "x", "algorithm": "dsa"})
            ).status == 400
            assert (await client.post("/api/crypto/certificate", json={"common_name": "x", "key_size": 1024})).status == 400
            assert (await client.post("/api/crypto/certificate", json={"common_name": "x", "curve": "bad"})).status == 400
            assert (
                await client.post("/api/crypto/certificate", json={"common_name": "x", "hash_algorithm": "md5"})
            ).status == 400
            assert (await client.post("/api/crypto/certificate/inspect", json={"certificate": "bad"})).status == 400
            assert (
                await client.post(
                    "/api/crypto/certificate/inspect",
                    json={"certificate": certificate["certificate_pem"], "hostname": 5},
                )
            ).status == 400

            signed = await client.post(
                "/api/crypto/sign",
                json={"text": "message", "private_key": rsa_pair["private_key_pem"]},
            )
            assert signed.status == 200
            signature = (await signed.json())["signature"]
            verified = await client.post(
                "/api/crypto/verify",
                json={
                    "text": "message",
                    "signature": signature,
                    "public_key": rsa_pair["public_key_pem"],
                },
            )
            assert verified.status == 200
            assert (await verified.json())["valid"] is True
            wrong_hash = await client.post(
                "/api/crypto/verify",
                json={
                    "text": "message",
                    "signature": signature,
                    "public_key": rsa_pair["public_key_pem"],
                    "hash_algorithm": "sha256",
                },
            )
            assert wrong_hash.status == 200
            assert (await wrong_hash.json())["valid"] is False
            assert (
                await client.post("/api/crypto/sign", json={"text": "x", "private_key": "bad"})
            ).status == 400
            assert (
                await client.post(
                    "/api/crypto/verify",
                    json={"text": "x", "signature": "!!!", "public_key": rsa_pair["public_key_pem"]},
                )
            ).status == 400
            assert (
                await client.post("/api/crypto/verify", json={"text": 5, "signature": "x", "public_key": "y"})
            ).status == 400

            ssh_response = await client.post("/api/crypto/ssh-keypair", json={})
            assert ssh_response.status == 200
            ssh_pair = (await ssh_response.json())["keypair"]
            assert ssh_pair["algorithm"] == "rsa"
            ssh_ed = await client.post(
                "/api/crypto/ssh-keypair",
                json={"algorithm": "ed25519", "key_size": 2048, "comment": "a@b"},
            )
            assert ssh_ed.status == 200
            ssh_ed_pair = (await ssh_ed.json())["keypair"]
            assert ssh_ed_pair["public_key"].endswith("a@b")
            assert (await client.post("/api/crypto/ssh-keypair", json={"algorithm": "dsa"})).status == 400
            assert (await client.post("/api/crypto/ssh-keypair", json={"comment": 5})).status == 400
            fingerprint = await client.post(
                "/api/crypto/ssh-fingerprint",
                json={"public_key": ssh_ed_pair["public_key"]},
            )
            assert fingerprint.status == 200
            assert (await fingerprint.json())["fingerprint"] == ssh_ed_pair["fingerprint"]
            assert (await client.post("/api/crypto/ssh-fingerprint", json={"public_key": "bad"})).status == 400

            serialized_events = json.dumps(dash.events.read(limit=1000))
            assert "passphrase" not in serialized_events
            assert "BEGIN PRIVATE KEY" not in serialized_events
            assert "BEGIN CERTIFICATE" not in serialized_events

        await _scenario(settings, scenario)

    asyncio.run(run())
