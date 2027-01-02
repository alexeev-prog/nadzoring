"""Tests for HTTP block-page detection."""

from __future__ import annotations

from typing import Any

import pytest
import requests

from nadzoring.blocking import http as http_module
from nadzoring.blocking.http import (
    _classify,
    _decode_body,
    _empty_attempt,
    _fetch,
    _find_markers,
    _is_block_host,
    _layer,
    _process_response,
    _request,
    check_http,
)
from nadzoring.utils.timeout import OperationTimeoutError, TimeoutConfig


class FakeResponse:
    """Minimal requests.Response double."""

    def __init__(
        self,
        *,
        status_code: int = 200,
        headers: dict[str, str] | None = None,
        url: str = "https://example.com/",
        content: bytes = b"",
        encoding: str | None = "utf-8",
        apparent_encoding: str | None = None,
        chunks: list[bytes] | None = None,
    ) -> None:
        self.status_code = status_code
        self.headers = headers or {}
        self.url = url
        self.content = content
        self.encoding = encoding
        self.apparent_encoding = apparent_encoding
        self.chunks = chunks
        self.closed = False

    def iter_content(self, chunk_size: int = 8192) -> Any:
        _ = chunk_size
        if self.chunks is not None:
            yield from self.chunks
        else:
            yield self.content

    def close(self) -> None:
        self.closed = True


def attempt(
    status: str = "ok",
    *,
    markers: list[str] | None = None,
    status_code: int | None = 200,
    error: str | None = None,
) -> dict[str, Any]:
    return {
        "url": "https://example.com/",
        "status": status,
        "status_code": status_code,
        "final_url": "https://example.com/",
        "block_page": status in {"blocked", "legal_block"},
        "markers": markers or [],
        "server": None,
        "content_type": "text/html",
        "body_preview": "",
        "duration_ms": 1.0,
        "error": error,
    }


def test_empty_attempt_shape():
    result = _empty_attempt("https://example.com/", "boom")
    assert result["status"] == "error"
    assert result["error"] == "boom"


def test_is_block_host():
    assert _is_block_host(None) is False
    assert _is_block_host("") is False
    assert _is_block_host("https://blocked.rkn.gov.ru/page") is True
    assert _is_block_host("https://sub.blocked.rkn.gov.ru/page") is True
    assert _is_block_host("http://78.17.32.10/") is True
    assert _is_block_host("http://109.70.27.5/") is True
    assert _is_block_host("https://example.com/") is False
    assert _is_block_host("https://not-an-ip/") is False


def test_decode_body_explicit_encoding():
    response = FakeResponse(encoding="utf-8")
    assert _decode_body(response, "привет".encode()) == "привет"


def test_decode_body_uses_apparent_encoding():
    response = FakeResponse(encoding="iso-8859-1", apparent_encoding="utf-8")
    assert _decode_body(response, "привет".encode()) == "привет"


def test_decode_body_invalid_encoding():
    response = FakeResponse(encoding="bad-encoding", apparent_encoding=None)
    assert _decode_body(response, b"hello") == "hello"


def test_find_markers():
    assert _find_markers("Доступ ограничен по решению Роскомнадзора") == [
        "доступ ограничен",
        "по решению роскомнадзора",
    ]
    assert _find_markers("normal page") == []


def test_request_disables_verification(monkeypatch):
    response = FakeResponse()
    captured: dict[str, Any] = {}

    def fake_get(url, **kwargs):
        captured.update(kwargs)
        captured["url"] = url
        return response

    monkeypatch.setattr(http_module.requests, "get", fake_get)
    result = _request("https://example.com/", TimeoutConfig(connect=1, read=2, lifetime=3))
    assert result is response
    assert captured["verify"] is False
    assert captured["timeout"] == (1, 2)
    assert captured["url"] == "https://example.com/"


def test_process_response_legal_block():
    response = FakeResponse(status_code=451, content=b"blocked")
    result = _process_response(response, "https://example.com/", 0.0)
    assert result["status"] == "legal_block"
    assert result["block_page"] is True


def test_process_response_block_host():
    response = FakeResponse(url="https://blocked.rkn.gov.ru/page", content=b"hello")
    result = _process_response(response, "https://example.com/", 0.0)
    assert result["status"] == "blocked"
    assert result["block_page"] is True


def test_process_response_markers_with_403():
    response = FakeResponse(status_code=403, content="Доступ ограничен".encode())
    result = _process_response(response, "https://example.com/", 0.0)
    assert result["status"] == "blocked"
    assert "доступ ограничен" in result["markers"]


def test_process_response_markers_with_200_are_not_a_block_page():
    response = FakeResponse(status_code=200, content="Доступ ограничен".encode())
    result = _process_response(response, "https://example.com/", 0.0)
    assert result["status"] == "ok"
    assert result["block_page"] is False


def test_process_response_normal():
    response = FakeResponse(
        status_code=200,
        headers={"Content-Type": "text/html; charset=utf-8", "Server": "nginx"},
        content=b"<html>hello</html>",
    )
    result = _process_response(response, "https://example.com/", 0.0)
    assert result["status"] == "ok"
    assert result["server"] == "nginx"
    assert result["content_type"] == "text/html; charset=utf-8"
    assert result["body_preview"] == "<html>hello</html>"


def test_process_response_chunks_and_limit():
    response = FakeResponse(chunks=[b"a" * 40000, b"b" * 40000])
    result = _process_response(response, "https://example.com/", 0.0)
    assert len(result["body_preview"]) <= 512
    assert result["status"] == "ok"


@pytest.mark.parametrize(
    ("error", "prefix"),
    [
        (requests.exceptions.SSLError("ssl"), "TLS error"),
        (requests.exceptions.Timeout("timeout"), "Timeout"),
        (requests.exceptions.ConnectionError("conn"), "Connection error"),
        (requests.exceptions.RequestException("request"), "Request error"),
        (OSError("os"), "Response error"),
        (ValueError("value"), "Response error"),
    ],
)
def test_fetch_exception_mapping(monkeypatch, error, prefix):
    def fail(*args, **kwargs):
        raise error

    monkeypatch.setattr(http_module, "_request", fail)
    result = _fetch("https://example.com/", TimeoutConfig(lifetime=1))
    assert result["status"] == "error"
    assert result["error"].startswith(prefix)


def test_fetch_success_closes_response(monkeypatch):
    response = FakeResponse(content=b"ok")
    monkeypatch.setattr(http_module, "_request", lambda *args: response)
    result = _fetch("https://example.com/", TimeoutConfig(lifetime=1))
    assert result["status"] == "ok"
    assert response.closed is True


def test_layer_shape():
    result = _layer("ok", "http_ok", "detail", "high", 1.0)
    assert result["layer"] == "http"
    assert result["status"] == "ok"


def test_classify_legal_block():
    result = _classify(attempt("legal_block", status_code=451), attempt("ok"))
    assert result["status"] == "blocked"
    assert result["reason"] == "http_legal_block"


def test_classify_blocked_markers():
    result = _classify(attempt("blocked", markers=["доступ ограничен"]), attempt("ok"))
    assert result["status"] == "blocked"
    assert result["reason"] == "http_blockpage"
    assert "доступ ограничен" in result["detail"]


def test_classify_blocked_without_markers():
    result = _classify(attempt("blocked"), attempt("error"))
    assert result["status"] == "blocked"
    assert "block-page host" in result["detail"]


def test_classify_https_ok():
    result = _classify(attempt("ok"), attempt("error"))
    assert result["status"] == "ok"
    assert result["reason"] == "http_ok"


def test_classify_http_only():
    result = _classify(attempt("error", error="tls"), attempt("ok"))
    assert result["status"] == "suspicious"
    assert result["reason"] == "http_https_failed"


def test_classify_both_failed():
    result = _classify(attempt("error", error="tls"), attempt("error", error="http"))
    assert result["status"] == "inconclusive"
    assert result["reason"] == "http_unreachable"


def test_check_http_invalid_target():
    result = check_http("")
    assert result["layer"]["status"] == "error"
    assert result["layer"]["reason"] == "http_invalid_target"


def test_check_http_timeout(monkeypatch):
    def fail(*args):
        raise OperationTimeoutError

    monkeypatch.setattr(http_module, "_fetch", fail)
    result = check_http("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["layer"]["status"] == "error"
    assert result["layer"]["reason"] == "http_timeout"


def test_check_http_normal(monkeypatch):
    attempts = [attempt("ok"), attempt("ok", status_code=200)]
    monkeypatch.setattr(http_module, "_fetch", lambda *args: attempts.pop(0))
    result = check_http("example.com", timeout_config=TimeoutConfig(lifetime=1))
    assert result["layer"]["status"] == "ok"
    assert result["https"]["status"] == "ok"
    assert result["http"]["status"] == "ok"


def test_check_http_plain_disabled(monkeypatch):
    calls: list[str] = []

    def fake_fetch(url, config):
        calls.append(url)
        return attempt("ok")

    monkeypatch.setattr(http_module, "_fetch", fake_fetch)
    result = check_http("example.com", timeout_config=TimeoutConfig(lifetime=1), check_plain_http=False)
    assert len(calls) == 1
    assert result["http"]["error"] == "plain HTTP probe disabled"


def test_check_http_http_scheme_uses_https_443(monkeypatch):
    urls: list[str] = []

    def fake_fetch(url, config):
        urls.append(url)
        return attempt("ok")

    monkeypatch.setattr(http_module, "_fetch", fake_fetch)
    check_http("http://example.com/", timeout_config=TimeoutConfig(lifetime=1))
    assert urls[0] == "https://example.com/"
    assert urls[1] == "http://example.com/"


def test_check_http_custom_port(monkeypatch):
    urls: list[str] = []

    def fake_fetch(url, config):
        urls.append(url)
        return attempt("ok")

    monkeypatch.setattr(http_module, "_fetch", fake_fetch)
    check_http("https://example.com:8443/path", timeout_config=TimeoutConfig(lifetime=1))
    assert urls[0] == "https://example.com:8443/path"
    assert urls[1] == "http://example.com/path"


def test_is_block_host_without_hostname():
    assert _is_block_host("https:///path") is False


def test_process_response_skips_empty_chunks():
    response = FakeResponse(chunks=[b"", b"hello"])
    result = _process_response(response, "https://example.com/", 0.0)
    assert result["status"] == "ok"
    assert result["body_preview"] == "hello"


def test_fetch_operation_timeout_propagates(monkeypatch):
    """Lifetime timeout errors are re-raised out of HTTP fetches."""
    def fail(*args):
        raise OperationTimeoutError

    monkeypatch.setattr(http_module, "_request", fail)
    with pytest.raises(OperationTimeoutError):
        _fetch("https://example.com/", TimeoutConfig(lifetime=1))
