"""Tests for provider and ASN detection."""

from __future__ import annotations

from typing import Any

import pytest
import requests

from nadzoring.blocking import provider as provider_module
from nadzoring.blocking.provider import (
    _empty_fields,
    _enrich_with_ripe,
    _fetch_json,
    _from_ipapi,
    _from_ipinfo,
    _layer,
    _local_context,
    _lookup_fields,
    _parse_asn,
    detect_provider,
)
from nadzoring.network_base.route_table import RouteEntry
from nadzoring.utils.timeout import OperationTimeoutError, TimeoutConfig


class FakeResponse:
    """Minimal requests.Response double."""

    def __init__(self, payload: Any = None, *, status_code: int = 200, json_error: Exception | None = None) -> None:
        self.payload = payload
        self.status_code = status_code
        self.json_error = json_error

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code}")

    def json(self) -> Any:
        if self.json_error is not None:
            raise self.json_error
        return self.payload


class FakeSocket:
    """Minimal UDP socket double for local IP detection."""

    def __init__(self, *, sockname: tuple[str, int] | None = None, error: Exception | None = None) -> None:
        self.sockname = sockname or ("192.0.2.10", 12345)
        self.error = error
        self.closed = False

    def connect(self, address: tuple[str, int]) -> None:
        _ = address
        if self.error is not None:
            raise self.error

    def getsockname(self) -> tuple[str, int]:
        return self.sockname

    def close(self) -> None:
        self.closed = True


def test_fetch_json_success(monkeypatch):
    monkeypatch.setattr(provider_module.requests, "get", lambda *args, **kwargs: FakeResponse({"ip": "192.0.2.1"}))
    assert _fetch_json("https://api", TimeoutConfig(lifetime=1)) == {"ip": "192.0.2.1"}


@pytest.mark.parametrize(
    "response",
    [
        FakeResponse(status_code=500),
        FakeResponse({"ok": True}, json_error=ValueError("bad")),
        FakeResponse(["not", "a", "dict"]),
    ],
)
def test_fetch_json_failures(monkeypatch, response):
    monkeypatch.setattr(provider_module.requests, "get", lambda *args, **kwargs: response)
    assert _fetch_json("https://api", TimeoutConfig(lifetime=1)) is None


def test_fetch_json_request_exception(monkeypatch):
    def fail(*args, **kwargs):
        raise requests.ConnectionError("no network")

    monkeypatch.setattr(provider_module.requests, "get", fail)
    assert _fetch_json("https://api", TimeoutConfig(lifetime=1)) is None


@pytest.mark.parametrize(
    ("value", "expected"),
    [("AS12389 Rostelecom", "AS12389"), ("Rostelecom", None), (12389, None), (None, None)],
)
def test_parse_asn(value, expected):
    assert _parse_asn(value) == expected


def test_local_context_success(monkeypatch):
    sock = FakeSocket()
    monkeypatch.setattr(provider_module.socket, "socket", lambda *args: sock)
    monkeypatch.setattr(
        provider_module,
        "get_route_table",
        lambda: [RouteEntry("default", "192.168.1.1", None, "eth0", None, None)],
    )
    assert _local_context() == ("192.0.2.10", "192.168.1.1")
    assert sock.closed


def test_local_context_socket_error(monkeypatch):
    sock = FakeSocket(error=OSError("no route"))
    monkeypatch.setattr(provider_module.socket, "socket", lambda *args: sock)
    monkeypatch.setattr(provider_module, "get_route_table", list)
    local_ip, gateway = _local_context()
    assert local_ip is None
    assert gateway is None


def test_local_context_skips_zero_gateway(monkeypatch):
    monkeypatch.setattr(provider_module.socket, "socket", lambda *args: FakeSocket())
    monkeypatch.setattr(
        provider_module,
        "get_route_table",
        lambda: [
            RouteEntry("default", "0.0.0.0", None, "eth0", None, None),
            RouteEntry("default", "10.0.0.1", None, "eth0", None, None),
        ],
    )
    assert _local_context()[1] == "10.0.0.1"


def test_from_ipinfo():
    result = _from_ipinfo(
        {
            "ip": "192.0.2.1",
            "org": "AS123 Example ISP",
            "city": "Moscow",
            "region": "Moscow",
            "country": "RU",
        },
        "ipinfo.io",
    )
    assert result["asn"] == "AS123"
    assert result["organization"] == "AS123 Example ISP"
    assert result["source"] == "ipinfo.io"


def test_from_ipinfo_missing_fields():
    result = _from_ipinfo({}, "ipinfo.io")
    assert result["public_ip"] is None
    assert result["asn"] is None
    assert result["organization"] is None


def test_from_ipapi_asn_field():
    result = _from_ipapi(
        {
            "ip": "192.0.2.2",
            "asn": "AS456",
            "org": "Example",
            "city": "Kazan",
            "region": "Tatarstan",
            "country_name": "Russia",
        },
        "ipapi.co",
    )
    assert result["asn"] == "AS456"
    assert result["country"] == "Russia"


def test_from_ipapi_org_fallback():
    result = _from_ipapi({"ip": "192.0.2.2", "org": "AS789 Example"}, "ipapi.co")
    assert result["asn"] == "AS789"


def test_from_ipapi_missing_fields():
    result = _from_ipapi({}, "ipapi.co")
    assert result["public_ip"] is None
    assert result["country"] is None


def test_enrich_with_ripe_no_ip():
    fields = _empty_fields()
    _enrich_with_ripe(fields, TimeoutConfig(lifetime=1))
    assert fields["asn"] is None


def test_enrich_with_ripe_already_complete(monkeypatch):
    fields = _empty_fields()
    fields.update({"public_ip": "192.0.2.1", "asn": "AS1", "organization": "Example"})
    called = False

    def fake_fetch(*args):
        nonlocal called
        called = True
        return {}

    monkeypatch.setattr(provider_module, "_fetch_json", fake_fetch)
    _enrich_with_ripe(fields, TimeoutConfig(lifetime=1))
    assert called is False


def test_enrich_with_ripe_payload_none(monkeypatch):
    fields = _empty_fields()
    fields["public_ip"] = "192.0.2.1"
    monkeypatch.setattr(provider_module, "_fetch_json", lambda *args: None)
    _enrich_with_ripe(fields, TimeoutConfig(lifetime=1))
    assert fields["asn"] is None


def test_enrich_with_ripe_bad_data(monkeypatch):
    fields = _empty_fields()
    fields["public_ip"] = "192.0.2.1"
    monkeypatch.setattr(provider_module, "_fetch_json", lambda *args: {"data": []})
    _enrich_with_ripe(fields, TimeoutConfig(lifetime=1))
    assert fields["asn"] is None


def test_enrich_with_ripe_success(monkeypatch):
    fields = _empty_fields()
    fields["public_ip"] = "192.0.2.1"
    payload = {"data": {"asns": [{"asn": 123, "holder": "Example ISP"}]}}
    monkeypatch.setattr(provider_module, "_fetch_json", lambda *args: payload)
    _enrich_with_ripe(fields, TimeoutConfig(lifetime=1))
    assert fields["asn"] == "AS123"
    assert fields["organization"] == "Example ISP"


def test_enrich_with_ripe_empty_asns(monkeypatch):
    fields = _empty_fields()
    fields["public_ip"] = "192.0.2.1"
    monkeypatch.setattr(provider_module, "_fetch_json", lambda *args: {"data": {"asns": []}})
    _enrich_with_ripe(fields, TimeoutConfig(lifetime=1))
    assert fields["asn"] is None


def test_lookup_fields_ipinfo(monkeypatch):
    monkeypatch.setattr(provider_module, "_fetch_json", lambda url, config: {"ip": "192.0.2.1", "org": "AS1 X"})
    monkeypatch.setattr(provider_module, "_enrich_with_ripe", lambda fields, config: None)
    fields = _lookup_fields(TimeoutConfig(lifetime=1))
    assert fields["public_ip"] == "192.0.2.1"


def test_lookup_fields_fallback(monkeypatch):
    responses = iter([None, {"ip": "192.0.2.2", "asn": "AS2"}])
    monkeypatch.setattr(provider_module, "_fetch_json", lambda *args: next(responses))
    monkeypatch.setattr(provider_module, "_enrich_with_ripe", lambda fields, config: None)
    fields = _lookup_fields(TimeoutConfig(lifetime=1))
    assert fields["public_ip"] == "192.0.2.2"


def test_lookup_fields_both_fail(monkeypatch):
    monkeypatch.setattr(provider_module, "_fetch_json", lambda *args: None)
    monkeypatch.setattr(provider_module, "_enrich_with_ripe", lambda fields, config: None)
    fields = _lookup_fields(TimeoutConfig(lifetime=1))
    assert fields["public_ip"] is None


def test_layer_shape():
    result = _layer("ok", "provider_detected", "detail", "high", 1.0)
    assert result["layer"] == "provider"


def test_detect_provider_success(monkeypatch):
    monkeypatch.setattr(provider_module, "_local_context", lambda: ("192.0.2.10", "192.168.1.1"))
    monkeypatch.setattr(
        provider_module,
        "_lookup_fields",
        lambda config: {
            "public_ip": "203.0.113.5",
            "asn": "AS123",
            "organization": "Example ISP",
            "city": "Moscow",
            "region": "Moscow",
            "country": "RU",
            "source": "ipinfo.io",
        },
    )
    info = detect_provider(timeout_config=TimeoutConfig(lifetime=1))
    assert info["layer"]["status"] == "ok"
    assert info["public_ip"] == "203.0.113.5"
    assert info["local_ip"] == "192.0.2.10"
    assert "AS123" in info["layer"]["detail"]


def test_detect_provider_unavailable(monkeypatch):
    monkeypatch.setattr(provider_module, "_local_context", lambda: (None, None))
    monkeypatch.setattr(provider_module, "_lookup_fields", lambda config: _empty_fields())
    info = detect_provider(timeout_config=TimeoutConfig(lifetime=1))
    assert info["layer"]["status"] == "error"
    assert info["error"] == "No provider API could determine the public IP"


def test_detect_provider_timeout(monkeypatch):
    monkeypatch.setattr(provider_module, "_local_context", lambda: ("192.0.2.10", "192.168.1.1"))

    def fail(config):
        raise OperationTimeoutError

    monkeypatch.setattr(provider_module, "_lookup_fields", fail)
    info = detect_provider(timeout_config=TimeoutConfig(lifetime=1))
    assert info["layer"]["status"] == "error"
    assert info["error"] == "Provider lookup exceeded its lifetime timeout"
    assert info["local_ip"] == "192.0.2.10"
