"""Tests for security extensions, networking tools, crypto policy and new CLI commands."""

from __future__ import annotations

import ssl
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID

from nadzoring import config as config_module
from nadzoring.commands import (
    http_commands,
    infosec_commands,
    network_commands,
    networking_commands,
    pentest_commands,
    pipeline_commands,
    security_commands,
)
from nadzoring.network_base.address_tools import analyse_mac, subnet_info
from nadzoring.pipeline import store, versions
from nadzoring.security import crypto
from nadzoring.security.crypto import CryptoPolicy, assess_certificate, audit_tls, build_ssl_context
from nadzoring.security.hash_tools import hash_file, hash_text
from nadzoring.web import alerts, backup, widgets
from nadzoring.web.catalog import catalog_index


def _cert(
    key: Any,
    *,
    san: tuple[str, ...] = ("example.com",),
    cn: str = "example.com",
    hash_algorithm: Any = None,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
) -> x509.Certificate:
    now = datetime.now(UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or now - timedelta(days=1))
        .not_valid_after(not_after or now + timedelta(days=30))
    )
    if san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in san]),
            critical=False,
        )
    return builder.sign(key, hash_algorithm or hashes.SHA256())


def _der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def test_crypto_policy_context_and_keys(monkeypatch):
    """Crypto policy converts config, builds hardened contexts and classifies keys."""
    cfg = config_module.NadzoringConfig(
        security_crypto_mode=True,
        security_min_tls_version="1.3",
        security_require_forward_secrecy=False,
        security_min_key_bits=4096,
        security_allowed_hashes=("sha512",),
    )
    policy = CryptoPolicy.from_config(cfg)
    assert policy.to_dict()["cipher_profile"] == "compatible"
    assert policy.to_dict()["min_tls_version"] == "1.3"
    assert policy.to_dict()["allowed_hashes"] == ["sha512"]
    assert CryptoPolicy().to_dict()["cipher_profile"] == "modern-pfs"
    default_context = build_ssl_context()
    assert default_context.minimum_version is not None
    strict_context = build_ssl_context(CryptoPolicy(enabled=True, min_tls_version="1.3"))
    assert strict_context.minimum_version is not None
    assert strict_context.verify_mode.name == "CERT_REQUIRED"
    assert strict_context.verify_flags & ssl.VERIFY_X509_STRICT

    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    dsa_key = dsa.generate_private_key(key_size=1024)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    assert crypto._key_details(rsa_key.public_key()) == ("RSA", 1024)
    assert crypto._key_details(dsa_key.public_key()) == ("DSA", 1024)
    assert crypto._key_details(ec_key.public_key()) == ("EC", 256)
    assert crypto._key_details(ed25519.Ed25519PrivateKey.generate().public_key()) == ("Ed25519", 256)
    assert crypto._key_details(ed448.Ed448PrivateKey.generate().public_key()) == ("Ed448", 448)
    with pytest.raises(TypeError):
        crypto._key_details(object())
    assert crypto._key_compliant("RSA", 2048, 2048) is True
    assert crypto._key_compliant("EC", 384, 4096) is True
    assert crypto._key_compliant("EC", 192, 2048) is False
    assert crypto._key_compliant("Ed25519", 256, 4096) is True


def test_certificate_assessment_and_hostname():
    """Certificate checks cover key strength, hashes, expiry and hostname matching."""
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    cert = _cert(rsa_key, san=("example.com", "*.wild.example"), hash_algorithm=hashes.SHA256())
    der = _der(cert)
    result = assess_certificate(der, hostname="example.com", policy=CryptoPolicy(min_key_bits=2048, allowed_hashes=("sha512",)))
    assert result["valid"] is False
    assert result["hostname_matches"] is True
    assert result["signature_algorithm"] == "sha256"
    assert {item["name"]: item["ok"] for item in result["checks"]}["key-strength"] is False
    wildcard = assess_certificate(der, hostname="api.wild.example")
    assert wildcard["hostname_matches"] is True
    mismatch = assess_certificate(der, hostname="other.test")
    assert mismatch["hostname_matches"] is False
    cn_only = _cert(rsa_key, san=(), cn="legacy.example")
    assert assess_certificate(_der(cn_only), hostname="legacy.example")["hostname_matches"] is True
    assert crypto._hostname_matches("nothing.example", cn_only) is False
    expired = _cert(rsa_key, not_before=datetime.now(UTC) - timedelta(days=10), not_after=datetime.now(UTC) - timedelta(days=1))
    expired_result = assess_certificate(_der(expired))
    assert expired_result["valid"] is False
    assert expired_result["hostname_matches"] is None
    ec_key = ec.generate_private_key(ec.SECP256R1())
    ec_result = assess_certificate(_der(_cert(ec_key)))
    assert ec_result["valid"] is True
    ed_key = ed25519.Ed25519PrivateKey.generate()
    ed_cert = x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ed.example")])).issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ed.example")])).public_key(ed_key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(datetime.now(UTC) - timedelta(days=1)).not_valid_after(datetime.now(UTC) + timedelta(days=1)).sign(ed_key, None)
    ed_result = assess_certificate(_der(ed_cert))
    assert ed_result["signature_algorithm"] == "eddsa"
    assert ed_result["valid"] is True


def test_certificate_time_helpers():
    """Legacy certificate time fallback handles naive timestamps and missing values."""
    class Fake:
        not_valid_before = datetime(2025, 1, 2, 3, 4, 5)
        not_valid_before_utc = None
        not_valid_after = "invalid"
        not_valid_after_utc = None

    fake = Fake()
    assert crypto._cert_time(fake, "not_valid_before_utc", "not_valid_before").tzinfo is UTC
    assert crypto._cert_time(fake, "not_valid_after_utc", "not_valid_after").tzinfo is UTC
    assert crypto._version_tuple("1.2") == (1, 2)
    assert crypto._version_tuple("bad") == (0, 0)


def test_audit_tls_success_failure_and_missing_cert(monkeypatch):
    """TLS audit covers strict policy, error handling and missing certificate data."""
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    cert = _cert(rsa_key)
    der = _der(cert)
    state = {"version": "TLSv1.3", "cipher": ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256), "der": der}

    class FakeTLS:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def version(self):
            return state["version"]

        def cipher(self):
            return state["cipher"]

        def getpeercert(self, *, binary_form=False):
            assert binary_form is True
            return state["der"]

    class FakeRaw:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def settimeout(self, _timeout):
            pass

    class FakeContext:
        def wrap_socket(self, _raw, *, server_hostname):
            assert server_hostname == "example.com"
            return FakeTLS()

    monkeypatch.setattr(crypto.socket, "create_connection", lambda *_a, **_k: FakeRaw())
    monkeypatch.setattr(crypto, "build_ssl_context", lambda _policy: FakeContext())
    result = audit_tls("example.com", 443, policy=CryptoPolicy(min_key_bits=512))
    assert result["ok"] is True
    assert result["checks"]
    assert result["tls_version"] == "1.3"

    state.update({"version": "TLSv1.2", "cipher": ("RC4-MD5", "TLSv1.2", 128)})
    weak = audit_tls("example.com", policy=CryptoPolicy(min_tls_version="1.3"))
    assert weak["ok"] is False
    assert weak["forward_secrecy"] is False
    relaxed = audit_tls("example.com", policy=CryptoPolicy(require_forward_secrecy=False))
    assert relaxed["forward_secrecy"] is True

    state["cipher"] = None
    state["version"] = None
    state["der"] = b""
    missing = audit_tls("example.com", policy=CryptoPolicy(require_forward_secrecy=False))
    assert missing["certificate"]["error"] == "missing certificate"
    assert missing["ok"] is False

    def fail(*_args, **_kwargs):
        raise OSError("down")

    monkeypatch.setattr(crypto.socket, "create_connection", fail)
    failed = audit_tls("example.com")
    assert failed["error"] == "down"


def test_audit_tls_assesses_certificate_without_transport_verification(monkeypatch):
    """Audit disables transport verification and reports manual certificate checks."""
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    der = _der(_cert(rsa_key, san=("example.com",)))

    class TrackingContext:
        check_hostname = True
        verify_mode = ssl.CERT_REQUIRED

    context = TrackingContext()
    monkeypatch.setattr(crypto, "build_ssl_context", lambda _policy: context)
    monkeypatch.setattr(
        crypto,
        "_fetch_tls_peer",
        lambda *_args, **_kwargs: (
            "TLSv1.3",
            ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
            der,
        ),
    )
    result = audit_tls("example.com", policy=CryptoPolicy(require_forward_secrecy=False))
    assert context.check_hostname is False
    assert context.verify_mode == ssl.CERT_NONE
    assert result["certificate"]["valid"] is False
    assert result["certificate"]["checks"]
    checks = {item["name"]: item["ok"] for item in result["checks"]}
    assert checks["certificate"] is False
    assert result["ok"] is False


def test_hash_and_address_tools(tmp_path):
    """Hash helpers and subnet/MAC analysis validate and classify inputs."""
    assert hash_text("hello")["digest"] == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    path = tmp_path / "data.bin"
    path.write_bytes(b"hello")
    info = hash_file(path, algorithm="sha512")
    assert info["bytes"] == 5
    assert info["path"] == str(path)
    with pytest.raises(ValueError):
        hash_text("x", algorithm="md5")
    with pytest.raises(ValueError):
        hash_file(tmp_path / "missing.bin")

    v4 = subnet_info("192.168.1.10/24")
    assert v4["network_address"] == "192.168.1.0"
    assert v4["broadcast"] == "192.168.1.255"
    assert v4["usable_hosts"] == 254
    assert subnet_info("10.0.0.0/31")["usable_hosts"] == 1
    assert subnet_info("10.0.0.1/32")["first_host"] == "10.0.0.1"
    v6 = subnet_info("2001:db8::/64")
    assert v6["version"] == 6 and v6["broadcast"] == ""
    with pytest.raises(ValueError):
        subnet_info("not-a-cidr")

    first = analyse_mac("00:11:22:33:44:55")
    assert first["address"] == "00:11:22:33:44:55"
    assert first["is_unicast"] is True and first["is_globally_unique"] is True
    local_candidate = analyse_mac("AA:BB:CC:DD:EE:FF")
    assert local_candidate["is_locally_administered"] is True and local_candidate["is_globally_unique"] is False
    multicast = analyse_mac("01-00-5e-00-00-01")
    assert multicast["is_multicast"] is True and multicast["is_unicast"] is False
    assert analyse_mac("02:00:00:00:00:01")["is_locally_administered"] is True
    assert analyse_mac("aabb.ccdd.eeff")["address"] == "aa:bb:cc:dd:ee:ff"
    assert analyse_mac("aabbccddeeff")["address"] == "aa:bb:cc:dd:ee:ff"
    with pytest.raises(ValueError):
        analyse_mac("bad-mac")


def test_config_security_section(tmp_path):
    """Security config parsing validates bounds, TLS version and allowed hashes."""
    cfg = config_module.config_from_mapping({
        "security": {
            "crypto_mode": True,
            "min_tls_version": "1.3",
            "require_forward_secrecy": False,
            "min_key_bits": 4096,
            "allowed_hashes": ["sha512", "sha512", "invalid"],
        }
    })
    assert cfg.security_crypto_mode is True
    assert cfg.security_min_tls_version == "1.3"
    assert cfg.security_require_forward_secrecy is False
    assert cfg.security_min_key_bits == 4096
    assert cfg.security_allowed_hashes == ("sha512",)
    fallback = config_module.config_from_mapping({
        "security": {
            "min_tls_version": "1.0",
            "min_key_bits": 10,
            "allowed_hashes": ["bad"],
        }
    })
    assert fallback.security_min_tls_version == "1.2"
    assert fallback.security_min_key_bits == 2048
    assert fallback.security_allowed_hashes == config_module.SUPPORTED_HASHES
    assert config_module._hash_algorithms({"allowed_hashes": "bad"}) == config_module.SUPPORTED_HASHES
    data = config_module.config_as_dict(cfg)
    assert data["security_crypto_mode"] is True
    assert "min_tls_version" not in data
    assert "security_min_tls_version" in data
    target = tmp_path / "nadzoring.toml"
    config_module.write_default_config(target)
    assert "[security]" in target.read_text(encoding="utf-8")


def test_cli_security_extension_commands(tmp_path, monkeypatch):
    """New infosec/pentest/networking and expanded group commands work."""
    runner = CliRunner()
    assert runner.invoke(infosec_commands.policy_command).exit_code == 0
    assert runner.invoke(infosec_commands.hash_command, ["hello"]).exit_code == 0
    data = tmp_path / "file.txt"
    data.write_text("hello", encoding="utf-8")
    assert runner.invoke(infosec_commands.hash_command, ["--file", str(data), "--algorithm", "sha512"]).exit_code == 0
    assert runner.invoke(infosec_commands.hash_command, []).exit_code != 0
    assert runner.invoke(infosec_commands.hash_command, ["--file", str(tmp_path / "missing")]).exit_code != 0
    monkeypatch.setattr(infosec_commands, "audit_tls", lambda *a, **k: {"ok": True, "target": "x"})
    assert runner.invoke(infosec_commands.crypto_audit_command, ["example.com", "--port", "8443"]).exit_code == 0

    monkeypatch.setattr(pentest_commands, "audit_tls", lambda *a, **k: {"ok": True})
    assert runner.invoke(pentest_commands.pentest_tls_command, ["example.com"]).exit_code == 0
    monkeypatch.setattr(pentest_commands, "check_http_security_headers", lambda *a, **k: {
        "url": "https://x", "status_code": 200, "score": 80, "missing": [], "deprecated": [], "error": None,
    })
    assert runner.invoke(pentest_commands.pentest_headers_command, ["https://x"]).exit_code == 0
    monkeypatch.setattr(pentest_commands, "scan_subdomains", lambda *a, **k: [{"subdomain": "a.x", "ip": "1.1.1.1", "source": "ct"}])
    assert runner.invoke(pentest_commands.pentest_recon_command, ["x"]).exit_code == 0
    monkeypatch.setattr(pentest_commands, "check_open_ports", lambda *a, **k: [{"port": 443}])
    assert runner.invoke(pentest_commands.pentest_exposure_command, ["x"]).exit_code == 0

    assert runner.invoke(networking_commands.subnet_command, ["10.0.0.0/24"]).exit_code == 0
    assert runner.invoke(networking_commands.subnet_command, ["bad"]).exit_code != 0
    assert runner.invoke(networking_commands.mac_command, ["aa:bb:cc:dd:ee:ff"]).exit_code == 0
    assert runner.invoke(networking_commands.mac_command, ["bad"]).exit_code != 0
    monkeypatch.setattr(networking_commands, "get_ip_from_host", lambda host: "1.2.3.4")
    assert runner.invoke(networking_commands.resolve_command, ["example.com"]).exit_code == 0
    monkeypatch.setattr(networking_commands, "get_service_on_port", lambda port: "https")
    assert runner.invoke(networking_commands.service_command, ["443"]).exit_code == 0

    assert runner.invoke(network_commands.subnet_command, ["10.0.0.0/30"]).exit_code == 0
    assert runner.invoke(network_commands.subnet_command, ["bad"]).exit_code != 0
    assert runner.invoke(network_commands.mac_command, ["aa:bb:cc:dd:ee:ff"]).exit_code == 0
    assert runner.invoke(network_commands.mac_command, ["bad"]).exit_code != 0
    assert runner.invoke(security_commands.security_hash_command, ["hello"]).exit_code == 0
    assert runner.invoke(security_commands.security_hash_command, ["--file", str(data)]).exit_code == 0
    assert runner.invoke(security_commands.security_hash_command, []).exit_code != 0
    assert runner.invoke(security_commands.security_hash_command, ["--file", str(tmp_path / "missing")]).exit_code != 0
    monkeypatch.setattr(http_commands, "audit_tls", lambda *a, **k: {"ok": True})
    assert runner.invoke(http_commands.http_tls_command, ["example.com"]).exit_code == 0


def test_pipeline_cli_templates_versions_diff_restore(tmp_path, monkeypatch):
    """Pipeline CLI exposes templates, version listing, diff and restore."""
    runner = CliRunner()
    assert runner.invoke(pipeline_commands.templates_command).exit_code == 0
    target = tmp_path / "custom.yaml"
    assert runner.invoke(pipeline_commands.init_pipeline, [str(target), "--template", "dns-audit", "--name", "Custom"]).exit_code == 0
    assert "Custom" in target.read_text(encoding="utf-8")
    store_path = tmp_path / "pipelines.json"
    index = catalog_index()
    first = store.create_pipeline({"name": "CLI", "steps": [{"command": "dns idn"}]}, index=index, path=store_path)
    versions.record_version(first, store_path)
    second = store.update_pipeline(first["id"], {"name": "CLI 2", "steps": [{"command": "dns idn"}]}, index=index, path=store_path)
    assert second is not None
    versions.record_version(second, store_path)
    assert runner.invoke(pipeline_commands.versions_command, [first["id"], "--store", str(store_path)]).exit_code == 0
    assert runner.invoke(pipeline_commands.diff_versions_command, ["missing", "1", "1", "--store", str(store_path)]).exit_code != 0
    assert runner.invoke(pipeline_commands.diff_versions_command, [first["id"], "1", "2", "--store", str(store_path)]).exit_code == 0
    assert runner.invoke(pipeline_commands.restore_version_command, ["missing", "1", "--store", str(store_path)]).exit_code != 0
    assert runner.invoke(pipeline_commands.restore_version_command, [first["id"], "99", "--store", str(store_path)]).exit_code != 0
    assert runner.invoke(pipeline_commands.restore_version_command, [first["id"], "1", "--store", str(store_path)]).exit_code == 0
    store.delete_pipeline(first["id"], path=store_path)
    assert runner.invoke(pipeline_commands.restore_version_command, [first["id"], "1", "--store", str(store_path)]).exit_code != 0


def test_alerts_severity_operators_and_widgets_chart_types():
    """Alert severity/operators and widget chart types validate and behave."""
    rule = alerts.create_alert({"name": "r", "kind": "latency_threshold", "target": "http", "threshold": 100, "operator": "<", "severity": "critical"}, [])
    assert rule["severity"] == "critical" and rule["operator"] == "<"
    now = datetime(2026, 1, 1, tzinfo=UTC)
    records = [{"kind": "http", "target": "x", "latency_ms": 50}]
    triggered = alerts.evaluate_history_alerts([rule], records, now=now)
    assert triggered and triggered[0]["severity"] == "critical"
    for operator, latency in [(">", 150), ("<=", 100), (">=", 100)]:
        candidate = {**rule, "operator": operator, "last_triggered_at": None}
        row = [{"kind": "http", "target": "x", "latency_ms": latency}]
        assert alerts.evaluate_history_alerts([candidate], row, now=now)
    with pytest.raises(ValueError):
        alerts.create_alert({"name": "bad", "kind": "pipeline_failure", "severity": "urgent"}, [])
    with pytest.raises(ValueError):
        alerts.create_alert({"name": "bad", "kind": "pipeline_failure", "operator": "==="}, [])

    entries = list(catalog_index().values())
    widget = widgets.create_widget({"command": "monitor http", "values": {"url": "https://example.com"}, "chart_type": "area"}, entries)
    assert widget.chart_type == "area"
    assert widget.to_dict()["chart_type"] == "area"
    updated = widgets.update_widget(widget, {"chart_type": "bar"}, entries)
    assert updated.chart_type == "bar"
    with pytest.raises(ValueError):
        widgets.create_widget({"command": "monitor http", "values": {"url": "https://example.com"}, "chart_type": "pie"}, entries)
    with pytest.raises(TypeError):
        widgets.create_widget({"command": "monitor http", "values": {"url": "https://example.com"}, "chart_type": 1}, entries)
    bundle = backup.collect_backup(
        type("S", (), {"pipelines_file": Path("/tmp/x/pipelines.json"), "log_file": Path("/tmp/x/events.jsonl"), "history_file": Path("/tmp/x/history.jsonl"), "reports_dir": Path("/tmp/x/reports")})(),
        preferences=__import__("nadzoring.web.preferences", fromlist=["default_preferences"]).default_preferences(),
        widgets=[updated],
        alerts=[rule],
        notifications=__import__("nadzoring.web.notifications", fromlist=["NotificationConfig"]).NotificationConfig(),
        thirdparty={"tools": [], "default_timeout": 30.0},
    )
    assert bundle["widgets"][0]["chart_type"] == "bar"
    assert bundle["alerts"][0]["severity"] == "critical"
