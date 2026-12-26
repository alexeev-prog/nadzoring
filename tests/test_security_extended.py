"""CAA, HSTS, CT log, DANE, open-port and password tests."""

from contextlib import contextmanager
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import Mock

import dns.exception
import dns.resolver
import pytest
import requests
from click.testing import CliRunner

from nadzoring.commands import security_commands
from nadzoring.network_base.port_scanner import PortResult, ScanResult
from nadzoring.security import caa, ct_log, dane, hsts, open_ports, password_strength
from nadzoring.utils.timeout import TimeoutConfig


class _Resolver:
    def __init__(self, answer=None, error=None):
        self.answer = answer or []
        self.error = error

    def resolve(self, _domain, _record_type):
        if self.error is not None:
            raise self.error
        return self.answer


def test_caa_success_and_rows(monkeypatch):
    """CAA records are parsed and grouped by tag."""
    answer = [
        SimpleNamespace(flags=0, tag=b"issue", value=b"letsencrypt.org"),
        SimpleNamespace(flags=0, tag="issuewild", value="example-ca.org"),
        SimpleNamespace(flags=128, tag="iodef", value="mailto:sec@example.com"),
        SimpleNamespace(flags=0, tag="unknown", value="x"),
    ]
    monkeypatch.setattr(caa, "create_resolver", lambda *_a, **_k: _Resolver(answer=answer))
    report = caa.check_caa("example.com")
    assert report["status"] == "ok"
    assert report["issuers"] == ["letsencrypt.org"]
    assert report["issuewild"] == ["example-ca.org"]
    assert len(caa.caa_rows(report)) == 4
    assert caa.check_caa("  ")["error"] == "Domain name is empty"
    assert caa.caa_rows({"domain": "x", "status": "missing", "error": "none"})[0]["status"] == "missing"


@pytest.mark.parametrize(
    "error",
    [dns.resolver.NoAnswer(), dns.resolver.NXDOMAIN(), dns.exception.Timeout(), dns.exception.DNSException()],
)
def test_caa_errors(monkeypatch, error):
    """Resolver failures map to structured errors."""
    monkeypatch.setattr(caa, "create_resolver", lambda *_a, **_k: _Resolver(error=error))
    report = caa.check_caa("example.com")
    assert report["error"]
    assert report["status"] in {"missing", "error"}


class _Response:
    def __init__(self, status=200, headers=None, url="https://example.com/"):
        self.status_code = status
        self.headers = headers or {}
        self.url = url

    def raise_for_status(self):
        """Pretend success."""


def test_hsts_parse_and_check(monkeypatch):
    """HSTS headers are parsed and classified."""
    assert hsts._normalize_url("example.com") == "https://example.com"
    assert hsts._normalize_url("http://example.com") == "http://example.com"
    parsed = hsts._parse_hsts('max-age="31536000"; includeSubDomains; preload')
    assert parsed["max_age"] == 31536000
    assert parsed["include_subdomains"] is True
    assert parsed["preload"] is True
    assert hsts._parse_hsts("max-age=abc")["max_age"] is None

    response = _Response(headers={"Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload"})
    monkeypatch.setattr(hsts.requests, "get", Mock(return_value=response))
    report = hsts.check_hsts("example.com")
    assert report["status"] == "ok"
    assert report["preload_ready"] is True
    assert len(hsts.hsts_rows(report)) == 8

    weak = hsts.check_hsts("example.com", timeout_config=TimeoutConfig())
    assert weak["status"] == "ok"


def test_hsts_missing_and_failures(monkeypatch):
    """Missing headers, weak ages and requests errors are reported."""
    monkeypatch.setattr(hsts.requests, "get", Mock(return_value=_Response()))
    missing = hsts.check_hsts("example.com")
    assert missing["status"] == "missing"
    assert hsts.hsts_rows(missing)[0]["value"] == "missing"

    weak_response = _Response(headers={"Strict-Transport-Security": "max-age=0"})
    monkeypatch.setattr(hsts.requests, "get", Mock(return_value=weak_response))
    assert hsts.check_hsts("example.com")["status"] == "weak"

    monkeypatch.setattr(
        hsts.requests,
        "get",
        Mock(side_effect=requests.RequestException("boom")),
    )
    failed = hsts.check_hsts("example.com")
    assert failed["error"] == "Request failed"
    assert hsts.hsts_rows(failed)[-1]["attribute"] == "error"

    @contextmanager
    def raising(_config):
        raise hsts.OperationTimeoutError()
        yield

    monkeypatch.setattr(hsts, "timeout_context", raising)
    assert hsts.check_hsts("example.com")["error"] == "Operation exceeded lifetime timeout"


def test_hsts_redirect_helper(monkeypatch):
    """The HTTP-to-HTTPS redirect probe handles all outcomes."""
    assert hsts._http_redirects_to_https("mailto:user@example.com", TimeoutConfig()) is None
    redirect = _Response(status=301, headers={"Location": "https://example.com/"})
    monkeypatch.setattr(hsts.requests, "get", Mock(return_value=redirect))
    assert hsts._http_redirects_to_https("https://example.com:8443", TimeoutConfig()) is True
    plain = _Response(status=200, headers={"Location": "/x"})
    monkeypatch.setattr(hsts.requests, "get", Mock(return_value=plain))
    assert hsts._http_redirects_to_https("https://example.com", TimeoutConfig()) is False
    monkeypatch.setattr(
        hsts.requests,
        "get",
        Mock(side_effect=requests.RequestException("boom")),
    )
    assert hsts._http_redirects_to_https("https://example.com", TimeoutConfig()) is None


def test_ct_log(monkeypatch):
    """Certificates are deduplicated and limited."""
    entries = [
        {"common_name": "example.com", "serial_number": "1", "name_value": "example.com"},
        {"common_name": "example.com", "serial_number": "1", "name_value": "example.com"},
        {"common_name": "www.example.com", "serial_number": "2"},
        42,
    ]
    response = Mock()
    response.json.return_value = entries
    monkeypatch.setattr(ct_log.requests, "get", Mock(return_value=response))
    report = ct_log.ct_log_certificates("example.com", limit=5)
    assert report["status"] == "ok"
    assert len(report["certificates"]) == 2
    assert len(ct_log.ct_log_certificates("example.com", limit=1)["certificates"]) == 1
    assert len(ct_log.ct_log_rows(report)) == 2
    assert ct_log.ct_log_certificates("")["error"] == "Domain name is empty"

    response.json.return_value = []
    assert ct_log.ct_log_certificates("example.com")["status"] == "empty"
    assert ct_log.ct_log_rows({"domain": "x", "certificates": []})[0]["common_name"] == "—"


@pytest.mark.parametrize(
    "side_effect,expected",
    [
        (requests.RequestException("boom"), "Certificate Transparency query failed"),
        (ValueError("bad"), "Invalid JSON response"),
    ],
)
def test_ct_log_failures(monkeypatch, side_effect, expected):
    """Request and JSON failures produce errors."""
    monkeypatch.setattr(ct_log.requests, "get", Mock(side_effect=side_effect))
    assert ct_log.ct_log_certificates("example.com")["error"] == expected


def test_ct_log_non_list(monkeypatch):
    """A non-list JSON body is rejected."""
    response = Mock()
    response.json.return_value = {"not": "a list"}
    monkeypatch.setattr(ct_log.requests, "get", Mock(return_value=response))
    assert ct_log.ct_log_certificates("example.com")["error"] == "Unexpected response format"


def test_dane_success_and_rows(monkeypatch):
    """TLSA records are formatted with usage and matching names."""
    tlsa = SimpleNamespace(usage=3, selector=1, mtype=1, cert=b"abc")
    answer = [tlsa]
    monkeypatch.setattr(dane, "create_resolver", lambda *_a, **_k: _Resolver(answer=answer))
    report = dane.check_dane("example.com")
    assert report["status"] == "ok"
    assert report["records"][0]["usage_name"] == "DANE-EE"
    assert len(dane.dane_rows(report)) == 5
    assert dane.check_dane("")["status"] == "error"
    assert dane.dane_rows({"domain": "x"})[0]["status"] == "no TLSA records"


def test_dane_no_answer(monkeypatch):
    """A missing TLSA record set is not an error."""
    monkeypatch.setattr(dane, "create_resolver", lambda *_a, **_k: _Resolver(error=dns.resolver.NoAnswer()))
    report = dane.check_dane("example.com")
    assert report["status"] == "missing"
    assert report["error"] is None


@pytest.mark.parametrize(
    "error",
    [dns.resolver.NXDOMAIN(), dns.exception.Timeout(), dns.exception.DNSException()],
)
def test_dane_errors(monkeypatch, error):
    """Resolver errors are collected and reported."""
    monkeypatch.setattr(dane, "create_resolver", lambda *_a, **_k: _Resolver(error=error))
    report = dane.check_dane("example.com")
    assert report["status"] == "error"
    assert report["error"]


def test_dane_unknown_values(monkeypatch):
    """Unknown TLSA identifiers degrade to UNKNOWN labels."""
    tlsa = SimpleNamespace(usage=99, selector=99, mtype=99, cert=b"")
    monkeypatch.setattr(dane, "create_resolver", lambda *_a, **_k: _Resolver(answer=[tlsa]))
    report = dane.check_dane("example.com")
    assert report["records"][0]["usage_name"] == "UNKNOWN"


def _scan_result(states):
    now = datetime.now(UTC)
    results = {
        port: PortResult(port=port, state=state, service="svc", banner="banner") for port, state in states.items()
    }
    return ScanResult(target="example.com", target_ip="192.0.2.1", start_time=now, end_time=now, results=results)


def test_open_ports(monkeypatch):
    """Open ports are enriched with service detection."""
    monkeypatch.setattr(open_ports, "scan_ports", Mock(return_value=[_scan_result({80: "open", 81: "closed"})]))
    monkeypatch.setattr(
        open_ports,
        "detect_service_on_host",
        Mock(
            return_value=SimpleNamespace(
                method="banner", detected_service="HTTP", guessed_service="http", banner="HTTP/1.1"
            )
        ),
    )
    rows = open_ports.check_open_ports("example.com", ports=[80, 81], grab_banner=True)
    assert rows[0]["service"] == "HTTP"
    assert rows[0]["method"] == "banner"

    monkeypatch.setattr(
        open_ports,
        "detect_service_on_host",
        Mock(return_value=SimpleNamespace(method="failed", detected_service=None, guessed_service="http", banner=None)),
    )
    assert open_ports.check_open_ports("example.com", ports=[80], grab_banner=False)[0]["method"] == "port"
    monkeypatch.setattr(open_ports, "scan_ports", Mock(return_value=[]))
    assert open_ports.check_open_ports("example.com") == []


def test_password_hash_detection():
    """Known digest formats are recognised."""
    assert password_strength.identify_hash("$2b$12$" + "a" * 53) == "bcrypt"
    assert password_strength.identify_hash("a" * 32) == "md5"
    assert password_strength.identify_hash("a" * 40) == "sha1"
    assert password_strength.identify_hash("a" * 64) == "sha256"
    assert password_strength.identify_hash("a" * 128) == "sha512"
    assert password_strength.identify_hash("not-a-hash") is None


def test_password_strength_paths():
    """Common, short, repeated and sequential passwords receive penalties."""
    weak = password_strength.analyze_secret("password")
    assert weak["label"] == "weak"
    assert any("common" in issue.lower() for issue in weak["issues"])
    short = password_strength.analyze_secret("Ab1!")
    assert any("12" in issue for issue in short["issues"])
    repeated = password_strength.analyze_secret("aaaaaaaaaaaa")
    assert any("repeated" in issue for issue in repeated["issues"])
    sequence = password_strength.analyze_secret("qwerty12345")
    assert any("sequence" in issue for issue in sequence["issues"])
    strong = password_strength.analyze_secret("Correct-Horse-Battery-Staple-2026")
    assert strong["label"] in {"strong", "very strong"}
    medium = password_strength.analyze_secret("481629375016")
    assert medium["label"] == "medium"
    strong_medium = password_strength.analyze_secret("k3j9m2x7p1q4")
    assert strong_medium["label"] == "strong"
    digits = password_strength.analyze_secret("9182736450")
    assert any("single character class" in issue for issue in digits["issues"])
    empty = password_strength.analyze_secret("")
    assert empty["input_type"] == "empty"
    hashed = password_strength.analyze_secret("a" * 64)
    assert hashed["input_type"] == "hash"
    assert hashed["hash_type"] == "sha256"
    rows = password_strength.password_rows(hashed)
    assert any(row["metric"] == "hash_type" for row in rows)


def test_security_extended_commands(monkeypatch):
    """Security commands format domain results and validate input."""
    monkeypatch.setattr(security_commands, "check_caa", Mock(return_value={"domain": "example.com", "records": []}))
    monkeypatch.setattr(security_commands, "caa_rows", Mock(return_value=[{"tag": "issue"}]))
    assert security_commands.check_caa_command.callback.__wrapped__(("example.com",), TimeoutConfig()) == [
        {"tag": "issue"}
    ]

    monkeypatch.setattr(
        security_commands,
        "check_hsts",
        Mock(return_value={"url": "https://example.com", "error": "x", "status": "missing"}),
    )
    monkeypatch.setattr(
        security_commands, "hsts_rows", Mock(return_value=[{"attribute": "status", "value": "missing"}])
    )
    rows = security_commands.check_hsts_command.callback.__wrapped__(("example.com",), TimeoutConfig(), no_verify=True)
    assert rows[0]["url"] == "https://example.com"

    monkeypatch.setattr(
        security_commands, "ct_log_certificates", Mock(return_value={"domain": "example.com", "certificates": []})
    )
    monkeypatch.setattr(security_commands, "ct_log_rows", Mock(return_value=[{"common_name": "—"}]))
    assert security_commands.ct_log_command.callback.__wrapped__(("example.com",), 5, TimeoutConfig()) == [
        {"common_name": "—"}
    ]

    monkeypatch.setattr(security_commands, "check_open_ports", Mock(return_value=[{"port": 80}]))
    assert security_commands.check_open_ports_command.callback.__wrapped__(
        ("example.com",), "80", 5, TimeoutConfig(), no_banner=True
    ) == [{"port": 80}]
    with pytest.raises(Exception):
        security_commands.check_open_ports_command.callback.__wrapped__(
            ("example.com",), "bad", 5, TimeoutConfig(), no_banner=True
        )
    monkeypatch.setattr(security_commands, "check_open_ports", Mock(return_value=[]))
    empty = security_commands.check_open_ports_command.callback.__wrapped__(
        ("example.com",), None, 5, TimeoutConfig(), no_banner=False
    )
    assert empty[0]["service"] == "no open ports"

    monkeypatch.setattr(security_commands, "check_dane", Mock(return_value={"domain": "example.com", "records": []}))
    monkeypatch.setattr(security_commands, "dane_rows", Mock(return_value=[{"service": "smtp"}]))
    assert security_commands.check_dane_command.callback.__wrapped__(("example.com",), TimeoutConfig()) == [
        {"service": "smtp"}
    ]

    monkeypatch.setattr(
        security_commands, "analyze_secret", Mock(return_value={"input_type": "password", "score": 10, "label": "weak"})
    )
    monkeypatch.setattr(security_commands, "password_rows", Mock(return_value=[{"metric": "score", "value": 10}]))
    assert security_commands.password_strength_command.callback.__wrapped__("secret", read_stdin=False) == [
        {"metric": "score", "value": 10}
    ]
    runner = CliRunner()
    assert runner.invoke(security_commands.password_strength_command, ["--stdin"], input="secret").exit_code == 0
    assert runner.invoke(security_commands.password_strength_command, ["--stdin"], input="").exit_code == 2
