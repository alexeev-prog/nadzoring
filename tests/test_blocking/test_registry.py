"""Tests for registry mirror checks."""

from __future__ import annotations

from typing import Any

import pytest
import requests

from nadzoring.blocking import registry as registry_module
from nadzoring.blocking.registry import (
    _extract_domains,
    _fetch_list,
    _index_entries,
    _layer,
    _match_domain,
    _normalize_domain,
    _normalize_entry,
    check_registry,
)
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


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("Example.COM.", "example.com"),
        ("*.Example.COM", "*.example.com"),
        ("https://example.com/path?q=1", "example.com"),
        ("example.com:8080", "example.com"),
        ("", None),
        (123, None),
        ("https://", None),
    ],
)
def test_normalize_entry(value, expected):
    assert _normalize_entry(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("https://Example.COM/path?q=1", "example.com"),
        ("example.com.", "example.com"),
    ],
)
def test_normalize_domain(value, expected):
    assert _normalize_domain(value) == expected


def test_index_entries():
    exact, wildcards = _index_entries(["example.com", "*.example.org", "example.net"])
    assert exact == {"example.com", "example.net"}
    assert wildcards == {"example.org"}


def test_match_domain_exact_and_parent():
    entries = ["example.com"]
    assert _match_domain("example.com", entries) == ["example.com"]
    assert _match_domain("sub.example.com", entries) == ["example.com"]


def test_match_domain_wildcard():
    assert _match_domain("sub.example.org", ["*.example.org"]) == ["*.example.org"]
    assert _match_domain("example.org", ["*.example.org"]) == ["*.example.org"]


def test_match_domain_no_match():
    assert _match_domain("other.com", ["example.com"]) == []


def test_match_domain_limit():
    domain = "a.b.c.d.e.f.g.h.i.j.k.example.com"
    labels = domain.split(".")
    entries = [".".join(labels[index:]) for index in range(len(labels))]
    assert len(_match_domain(domain, entries)) == 10


def test_fetch_list_success(monkeypatch):
    monkeypatch.setattr(registry_module.requests, "get", lambda *args, **kwargs: FakeResponse(["a", "b"]))
    assert _fetch_list("https://registry", TimeoutConfig(lifetime=1)) == ["a", "b"]


@pytest.mark.parametrize(
    "response",
    [
        FakeResponse({"not": "a list"}),
        FakeResponse(status_code=500),
        FakeResponse(json_error=ValueError("bad")),
    ],
)
def test_fetch_list_failures(monkeypatch, response):
    monkeypatch.setattr(registry_module.requests, "get", lambda *args, **kwargs: response)
    assert _fetch_list("https://registry", TimeoutConfig(lifetime=1)) is None


def test_fetch_list_request_exception(monkeypatch):
    def fail(*args, **kwargs):
        raise requests.ConnectionError("no network")

    monkeypatch.setattr(registry_module.requests, "get", fail)
    assert _fetch_list("https://registry", TimeoutConfig(lifetime=1)) is None


def test_extract_domains():
    payload = [
        "example.com",
        {"domains": ["example.org", "https://example.net/path", 42]},
        {"domains": "not-a-list"},
        {"other": "value"},
        42,
    ]
    assert _extract_domains(payload) == ["example.com", "example.org", "example.net"]


def test_layer_shape():
    result = _layer("listed", "registry_listed", "detail", "medium", 1.0)
    assert result["layer"] == "registry"
    assert result["status"] == "listed"


def test_check_registry_empty_domain():
    result = check_registry("")
    assert result["layer"]["status"] == "error"
    assert result["layer"]["reason"] == "registry_invalid"


def test_check_registry_timeout(monkeypatch):
    def fail(*args):
        raise OperationTimeoutError

    monkeypatch.setattr(registry_module, "_fetch_list", fail)
    result = check_registry("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["layer"]["status"] == "error"
    assert result["layer"]["reason"] == "registry_timeout"


def test_check_registry_unavailable(monkeypatch):
    monkeypatch.setattr(registry_module, "_fetch_list", lambda *args: None)
    result = check_registry("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["layer"]["status"] == "error"
    assert result["layer"]["reason"] == "registry_unavailable"
    assert result["listed"] is None


def test_check_registry_listed(monkeypatch):
    responses = iter([["example.com"], [{"domains": ["example.org"]}]])
    monkeypatch.setattr(registry_module, "_fetch_list", lambda *args: next(responses))
    result = check_registry("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["layer"]["status"] == "listed"
    assert result["listed"] is True
    assert result["matched"] == ["example.com"]
    assert result["checked_domains"] == 2


def test_check_registry_dpi_listed(monkeypatch):
    responses = iter([["other.com"], [{"domains": ["example.com"]}]])
    monkeypatch.setattr(registry_module, "_fetch_list", lambda *args: next(responses))
    result = check_registry("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["listed"] is True
    assert result["dpi_listed"] is True
    assert result["matched"] == ["example.com"]


def test_check_registry_not_listed(monkeypatch):
    responses = iter([["other.com"], [{"domains": ["another.com"]}]])
    monkeypatch.setattr(registry_module, "_fetch_list", lambda *args: next(responses))
    result = check_registry("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["layer"]["status"] == "ok"
    assert result["listed"] is False
    assert result["dpi_listed"] is False
    assert result["checked_domains"] == 2


def test_check_registry_without_dpi(monkeypatch):
    calls: list[str] = []

    def fake_fetch(url, config):
        calls.append(url)
        return ["other.com"]

    monkeypatch.setattr(registry_module, "_fetch_list", fake_fetch)
    result = check_registry("example.com", timeout_config=TimeoutConfig(lifetime=1), include_dpi=False)
    assert calls == [registry_module.REGISTRY_URL]
    assert result["dpi_listed"] is None
    assert result["layer"]["status"] == "ok"


def test_check_registry_main_unavailable_dpi_works(monkeypatch):
    responses = iter([None, [{"domains": ["another.com"]}]])
    monkeypatch.setattr(registry_module, "_fetch_list", lambda *args: next(responses))
    result = check_registry("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["layer"]["status"] == "inconclusive"
    assert result["layer"]["reason"] == "registry_partial"
    assert result["listed"] is False


def test_check_registry_main_unavailable_dpi_match(monkeypatch):
    responses = iter([None, [{"domains": ["example.com"]}]])
    monkeypatch.setattr(registry_module, "_fetch_list", lambda *args: next(responses))
    result = check_registry("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["layer"]["status"] == "listed"
    assert result["listed"] is True


def test_check_registry_custom_urls(monkeypatch):
    calls: list[str] = []

    def fake_fetch(url, config):
        calls.append(url)
        return []

    monkeypatch.setattr(registry_module, "_fetch_list", fake_fetch)
    check_registry(
        "example.com",
        timeout_config=TimeoutConfig(lifetime=1),
        registry_url="https://custom/domains",
        dpi_url="https://custom/dpi",
    )
    assert calls == ["https://custom/domains", "https://custom/dpi"]
