"""DNS zone, DNSSEC, DoH, IDN and email validation tests."""

from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import Mock

import dns.exception
import dns.resolver
import pytest
import requests

from nadzoring.commands import dns_commands
from nadzoring.dns_lookup import dnssec, doh, email_validation, idn, zone
from nadzoring.utils.timeout import TimeoutConfig


def test_parent_domain():
    """Parent extraction stops at single-label names."""
    assert zone._parent_domain("example.com") == "com"
    assert zone._parent_domain("localhost") is None


def test_zone_empty_and_full(monkeypatch):
    """Zone reports handle empty input and collect all record types."""
    assert zone.check_zone("   ")["error"] == "Domain name is empty"

    def fake_resolve(domain, record_type, _nameserver, _config, *, include_ttl=False):
        values = {
            "SOA": ["ns1.example.com hostmaster.example.com 1 2 3 4 5"],
            "NS": ["ns1.example.com"],
            "A": ["192.0.2.1"],
            "AAAA": [],
            "MX": ["10 mail.example.com"],
            "TXT": ["v=spf1 -all"],
        }
        return {
            "domain": domain,
            "record_type": record_type,
            "records": values.get(record_type, []),
            "ttl": 60,
            "error": None,
            "response_time": 1.0,
        }

    monkeypatch.setattr(zone, "resolve_with_timer", fake_resolve)
    report = zone.check_zone("example.com", timeout_config=TimeoutConfig())
    assert report["is_zone"] is True
    assert report["parent"] == "com"
    assert report["parent_ns"] == ["ns1.example.com"]
    rows = zone.zone_rows(report)
    assert any(row["type"] == "PARENT-NS" for row in rows)
    assert any(row["type"] == "AAAA" and row["status"] == "missing" for row in rows)


def test_zone_errors_and_single_label(monkeypatch):
    """Missing SOA and parent data are represented without exceptions."""

    def fake_resolve(domain, record_type, _nameserver, _config, *, include_ttl=False):
        if record_type == "SOA":
            return {"records": [], "error": "Domain does not exist", "ttl": None}
        return {"records": [], "error": "No records", "ttl": None}

    monkeypatch.setattr(zone, "resolve_with_timer", fake_resolve)
    report = zone.check_zone("localhost")
    assert report["is_zone"] is False
    assert report["parent"] is None
    rows = zone.zone_rows(report)
    assert rows[0]["status"] == "error"


def test_zone_rows_parent_without_ns(monkeypatch):
    """A parent row can report missing delegation."""
    report = {"domain": "a.example", "records": {}, "parent": "example", "parent_ns": []}
    rows = zone.zone_rows(report)
    assert rows[0]["status"] == "missing"


class _FakeResolver:
    def __init__(self, answers):
        self.answers = answers

    def resolve(self, domain, record_type):
        value = self.answers.get(record_type, [])
        if isinstance(value, Exception):
            raise value
        return value


def test_dnssec_signed_delegated_and_rows(monkeypatch):
    """DNSKEY and DS presence map to signed and delegated states."""
    key = SimpleNamespace(flags=257, protocol=3, algorithm=8)
    ds = SimpleNamespace(key_tag=1, algorithm=8, digest_type=2)
    monkeypatch.setattr(dnssec, "create_resolver", lambda *_a, **_k: _FakeResolver({"DNSKEY": [key], "DS": [ds]}))
    report = dnssec.check_dnssec("example.com")
    assert report["status"] == "signed"
    assert "RSASHA256" in report["dnskeys"][0]
    assert "SHA-256" in report["ds"][0]
    assert len(dnssec.dnssec_rows(report)) == 3

    monkeypatch.setattr(dnssec, "create_resolver", lambda *_a, **_k: _FakeResolver({"DNSKEY": [], "DS": [ds]}))
    assert dnssec.check_dnssec("example.com")["status"] == "delegated"


@pytest.mark.parametrize(
    "error",
    [dns.resolver.NoAnswer(), dns.resolver.NXDOMAIN(), dns.exception.Timeout(), dns.exception.DNSException()],
)
def test_dnssec_errors(monkeypatch, error):
    """Resolver failures are returned as error fields."""
    monkeypatch.setattr(dnssec, "create_resolver", lambda *_a, **_k: _FakeResolver({"DNSKEY": error, "DS": error}))
    report = dnssec.check_dnssec("example.com")
    assert report["status"] == "unsigned"
    assert report["error"]


def test_dnssec_unknown_algorithms_and_empty(monkeypatch):
    """Unknown algorithm identifiers and empty answers are handled."""
    key = SimpleNamespace(flags=1, protocol=3, algorithm=99)
    ds = SimpleNamespace(key_tag=1, algorithm=8, digest_type=99)
    monkeypatch.setattr(dnssec, "create_resolver", lambda *_a, **_k: _FakeResolver({"DNSKEY": [key], "DS": [ds]}))
    report = dnssec.check_dnssec("example.com")
    assert "UNKNOWN" in report["dnskeys"][0]
    assert "UNKNOWN" in report["ds"][0]
    monkeypatch.setattr(dnssec, "create_resolver", lambda *_a, **_k: _FakeResolver({"DNSKEY": [], "DS": []}))
    empty = dnssec.check_dnssec("example.com")
    assert empty["status"] == "unsigned"
    assert empty["error"] is None
    assert dnssec.check_dnssec("  ")["status"] == "error"
    assert dnssec.dnssec_rows({"domain": "x"})[0]["status"] == "unknown"


class _DohResponse:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        """Pretend the response is successful."""

    def json(self):
        """Return the configured payload."""
        return self.payload


def test_doh_success_and_rows(monkeypatch):
    """Successful DoH answers are deduplicated and flattened."""
    payload = {"Status": 0, "Answer": [{"data": "192.0.2.1."}, {"data": "192.0.2.1"}, {"bad": "x"}]}
    monkeypatch.setattr(doh.requests, "get", Mock(return_value=_DohResponse(payload)))
    report = doh.query_doh("example.com", "A")
    assert report["records"] == ["192.0.2.1"]
    assert report["status"] == "ok"
    assert len(doh.doh_rows(report)) == 1
    assert doh.doh_rows({"domain": "x", "status": "error", "error": "boom"})[0]["value"] == "boom"


def test_doh_status_variants(monkeypatch):
    """NXDOMAIN, protocol errors, empty answers and bad payloads are handled."""
    monkeypatch.setattr(doh.requests, "get", Mock(return_value=_DohResponse([1, 2])))
    assert doh.query_doh("example.com")["error"] == "Unexpected response format"

    for payload, expected in [
        ({"Status": 3}, "nxdomain"),
        ({"Status": 2}, "error"),
        ({"Status": 0, "Answer": []}, "no_records"),
        ({}, "no_records"),
    ]:
        monkeypatch.setattr(doh.requests, "get", Mock(return_value=_DohResponse(payload)))
        assert doh.query_doh("example.com")["status"] == expected


def test_doh_failures(monkeypatch):
    """Request, JSON and timeout failures are returned as errors."""
    monkeypatch.setattr(doh.requests, "get", Mock(side_effect=requests.RequestException("boom")))
    assert doh.query_doh("example.com")["error"] == "Request failed"

    monkeypatch.setattr(doh.requests, "get", Mock(return_value=_DohResponse({})))
    monkeypatch.setattr(_DohResponse, "json", Mock(side_effect=ValueError("bad")))
    assert doh.query_doh("example.com")["error"] == "Invalid JSON response"

    @contextmanager
    def raising(_config):
        raise doh.OperationTimeoutError()
        yield

    monkeypatch.setattr(doh, "timeout_context", raising)
    assert doh.query_doh("example.com")["error"] == "Operation exceeded lifetime timeout"


def test_doh_empty_domain():
    """An empty name is rejected before the request."""
    assert doh.query_doh("")["error"] == "Domain name is empty"


def test_idn_conversion(monkeypatch):
    """Unicode and ASCII forms are converted both ways."""
    assert idn.convert_idn("")["error"] == "Domain name is empty"
    converted = idn.convert_idn("пример.рф")
    assert converted["ascii"] == "xn--e1afmkfd.xn--p1ai"
    assert converted["changed"] is True
    plain = idn.convert_idn("example.com")
    assert plain["changed"] is False
    invalid = idn.convert_idn("a" * 300 + ".com")
    assert invalid["error"]

    decoded, error = idn._to_unicode("пример")
    assert decoded is None
    assert error


def test_email_validation():
    """Address syntax rules cover valid, invalid and IDN inputs."""
    valid = email_validation.validate_email_format("user@example.com")
    assert valid["valid"] is True
    assert email_validation.validate_email_format("")["issues"] == ["Address is empty"]
    assert "exceeds" in email_validation.validate_email_format("a" * 250 + "@example.com")["issues"][0]
    assert email_validation.validate_email_format("a@b@c")["issues"] == ["Address must contain exactly one @"]
    assert "@example.com" in email_validation.validate_email_format("@example.com")["input"]
    assert "Local part is empty" in email_validation.validate_email_format("@example.com")["issues"]
    assert "disallowed" in email_validation.validate_email_format("bad space@example.com")["issues"][0]
    assert "start or end" in email_validation.validate_email_format(".user@example.com")["issues"][0]
    assert "consecutive" in email_validation.validate_email_format("a..b@example.com")["issues"][0]
    assert "exceeds" in email_validation.validate_email_format("a" * 65 + "@example.com")["issues"][0]

    idn_report = email_validation.validate_email_format("user@пример.рф")
    assert idn_report["valid"] is True
    assert idn_report["ascii_domain"] == "xn--e1afmkfd.xn--p1ai"
    invalid_domain = email_validation.validate_email_format("user@-bad.example")
    assert invalid_domain["valid"] is False


def test_email_validation_invalid_idn(monkeypatch):
    """IDN encoding failures are reported."""
    report = email_validation.validate_email_format("user@\ud800.com")
    assert report["valid"] is False


def test_configured_nameserver(monkeypatch):
    """A configured default nameserver is used when no flag is given."""
    assert dns_commands._nameserver("1.1.1.1") == "1.1.1.1"
    monkeypatch.setattr(dns_commands, "active_config", lambda: SimpleNamespace(nameservers=("9.9.9.9",)))
    assert dns_commands._nameserver(None) == "9.9.9.9"
    monkeypatch.setattr(dns_commands, "active_config", lambda: SimpleNamespace(nameservers=()))
    assert dns_commands._nameserver(None) is None


def test_dns_extended_commands(monkeypatch):
    """New DNS commands format domain results."""
    monkeypatch.setattr(dns_commands, "check_zone", Mock(return_value={"domain": "example.com"}))
    monkeypatch.setattr(dns_commands, "zone_rows", Mock(return_value=[{"type": "SOA"}]))
    assert dns_commands.zone_command.callback.__wrapped__(("example.com",), None, TimeoutConfig()) == [{"type": "SOA"}]

    monkeypatch.setattr(dns_commands, "check_dnssec", Mock(return_value={"domain": "example.com"}))
    monkeypatch.setattr(dns_commands, "dnssec_rows", Mock(return_value=[{"type": "DNSKEY"}]))
    assert dns_commands.dnssec_command.callback.__wrapped__(("example.com",), None, TimeoutConfig()) == [
        {"type": "DNSKEY"}
    ]

    monkeypatch.setattr(
        dns_commands,
        "query_doh",
        Mock(
            return_value={
                "domain": "example.com",
                "record_type": "A",
                "server": "s",
                "records": ["1.2.3.4"],
                "status": "ok",
            }
        ),
    )
    rows = dns_commands.doh_command.callback.__wrapped__(("example.com",), "s", "A", TimeoutConfig())
    assert rows[0]["value"] == "1.2.3.4"

    email_rows = dns_commands.validate_email_format_command.callback.__wrapped__(("user@example.com", "bad"))
    assert email_rows[0]["valid"] == "yes"
    assert email_rows[1]["valid"] == "no"

    idn_rows = dns_commands.idn_command.callback.__wrapped__(("пример.рф",))
    assert idn_rows[0]["changed"] == "yes"
