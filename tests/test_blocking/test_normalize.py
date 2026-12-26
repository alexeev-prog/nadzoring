"""Tests for target normalization."""

import pytest

from nadzoring.blocking.normalize import (
    NormalizedTarget,
    build_url,
    is_ip_address,
    normalize_target,
)


def test_is_ip_address_variants():
    assert is_ip_address("192.0.2.1")
    assert is_ip_address("2001:db8::1")
    assert is_ip_address("[2001:db8::1]")
    assert not is_ip_address("example.com")
    assert not is_ip_address("")


def test_normalize_plain_domain():
    target = normalize_target("Example.COM.")
    assert target.host == "example.com"
    assert target.port == 443
    assert target.scheme == "https"
    assert target.path == "/"
    assert not target.is_ip
    assert target.display_host == "example.com"


def test_normalize_http_url():
    target = normalize_target("http://example.com/path?q=1")
    assert target.host == "example.com"
    assert target.port == 80
    assert target.scheme == "http"
    assert target.path == "/path"


def test_normalize_custom_port_and_path():
    target = normalize_target("example.com:8443/path")
    assert target.port == 8443
    assert target.scheme == "https"
    assert target.path == "/path"


def test_normalize_ipv6_and_brackets():
    target = normalize_target("[2001:db8::1]")
    assert target.host == "2001:db8::1"
    assert target.is_ip
    assert target.display_host == "[2001:db8::1]"
    assert build_url(target, port=8443) == "https://[2001:db8::1]:8443/"


def test_normalize_default_port_override():
    target = normalize_target("example.com", default_port=8443)
    assert target.port == 8443


@pytest.mark.parametrize("value", ["", "   "])
def test_normalize_empty(value):
    with pytest.raises(ValueError, match="empty"):
        normalize_target(value)


def test_normalize_unsupported_scheme():
    with pytest.raises(ValueError, match="Unsupported scheme"):
        normalize_target("ftp://example.com")


def test_normalize_missing_host():
    with pytest.raises(ValueError, match="Invalid target"):
        normalize_target("https://")


def test_normalize_invalid_port():
    with pytest.raises(ValueError, match="Invalid port"):
        normalize_target("https://example.com:not-a-port")


def test_normalized_target_properties():
    target = NormalizedTarget("x", "example.com", 443, "https", "/")
    assert target.is_ip is False
    assert target.display_host == "example.com"


def test_build_url_default_ports():
    target = normalize_target("https://example.com/")
    assert build_url(target) == "https://example.com/"
    assert build_url(target, scheme="http", port=80) == "http://example.com/"
    assert build_url(target, port=8443) == "https://example.com:8443/"


def test_build_url_non_default_http_port():
    target = normalize_target("example.com")
    assert build_url(target, scheme="http", port=8080) == "http://example.com:8080/"
