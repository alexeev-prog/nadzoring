"""Tests for the blocking-method catalogue."""

from nadzoring.blocking.methods import METHODS, list_methods


def test_methods_catalogue_is_complete():
    ids = [method["id"] for method in METHODS]
    assert len(ids) == len(set(ids))
    assert len(ids) >= 10
    for method in METHODS:
        assert method["layer"]
        assert method["protocols"]
        assert method["signature"]
        assert method["detection"]
        assert method["confidence"] in {"high", "medium", "low"}


def test_list_methods_all():
    assert list_methods() == list(METHODS)


def test_list_methods_filter():
    filtered = list_methods("tls")
    assert filtered
    assert all(method["layer"] == "tls" for method in filtered)


def test_list_methods_filter_is_case_insensitive():
    assert list_methods("  DNS ") == [method for method in METHODS if method["layer"] == "dns"]


def test_list_methods_unknown_layer():
    assert list_methods("unknown") == []
