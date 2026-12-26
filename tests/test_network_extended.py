"""Extended network diagnostics tests."""

from contextlib import contextmanager
from pathlib import Path
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import Mock

import dns.resolver
import requests

from nadzoring.arp import scan as arp_scan_module
from nadzoring.commands import arp_commands, network_commands
from nadzoring.network_base import (
    asn,
    availability,
    bandwidth,
    dns_leak,
    http_tools,
    interfaces,
    latency,
    mtr,
    site_trace,
)
from nadzoring.utils.timeout import TimeoutConfig


class _AnswerItem:
    def __init__(self, value):
        self.strings = [value]


class _TxtResolver:
    def __init__(self, mapping):
        self.mapping = mapping

    def resolve(self, name, _record_type):
        value = self.mapping.get(name)
        if isinstance(value, Exception):
            raise value
        if value is None:
            raise dns.resolver.NoAnswer()
        return [_AnswerItem(value)]


def test_asn_origin_names():
    """Origin query names reverse IPv4 octets and IPv6 nibbles."""
    assert asn._origin_name(__import__("ipaddress").ip_address("8.8.8.8")) == "8.8.8.8.origin.asn.cymru.com"
    assert asn._origin_name(__import__("ipaddress").ip_address("2001:db8::1")).endswith(".origin6.asn.cymru.com")


def test_asn_parsers():
    """TXT records are parsed with padding for short values."""
    origin = asn._parse_origin("15169 | 8.8.8.0/24 | US | arin | 1992-12-01")
    assert origin["asn"] == "15169"
    assert asn._parse_origin("1")["prefix"] == ""
    org = asn._parse_org("15169 | US | arin | 2000-03-30 | GOOGLE, US")
    assert org["organization"] == "GOOGLE, US"
    assert asn._parse_org("1")["organization"] == ""


def test_asn_lookup_success_and_errors(monkeypatch):
    """ASN lookups cover private, invalid, missing and successful answers."""
    assert asn.asn_lookup("not-an-ip")["error"] == "Invalid IP address"
    assert asn.asn_lookup("192.168.1.1")["status"] == "private"

    monkeypatch.setattr(asn, "create_resolver", lambda *_a, **_k: _TxtResolver({}))
    assert asn.asn_lookup("8.8.8.8")["error"] == "No ASN information"

    mapping = {
        "8.8.8.8.origin.asn.cymru.com": b"15169 | 8.8.8.0/24 | US | arin | 1992-12-01",
        "AS15169.asn.cymru.com": b"15169 | US | arin | 2000-03-30 | GOOGLE, US",
    }
    monkeypatch.setattr(asn, "create_resolver", lambda *_a, **_k: _TxtResolver(mapping))
    report = asn.asn_lookup("8.8.8.8")
    assert report["status"] == "ok"
    assert report["organization"] == "GOOGLE, US"

    mapping["8.8.8.8.origin.asn.cymru.com"] = b"abc | 8.8.8.0/24 | US | arin | x"
    report_no_org = asn.asn_lookup("8.8.8.8")
    assert report_no_org["organization"] is None


def test_asn_query_txt_empty(monkeypatch):
    """Empty TXT values and resolver failures return None."""

    class EmptyResolver:
        def resolve(self, _name, _type):
            return [_AnswerItem(b"")]

    assert asn._query_txt("name", EmptyResolver()) is None  # type: ignore[arg-type]


def test_route_announce(monkeypatch):
    """Prefix lookups validate CIDR and attach the prefix."""
    assert asn.route_announce("bad")["error"] == "Invalid network prefix"
    monkeypatch.setattr(asn, "asn_lookup", Mock(return_value={"ip": "8.8.8.8", "status": "ok"}))
    row = asn.route_announce("8.8.8.0/24")
    assert row["announced_prefix"] == "8.8.8.0/24"
    assert row["status"] == "ok"


class _StreamResponse:
    def __init__(self, chunks):
        self.chunks = chunks

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def raise_for_status(self):
        """Pretend success."""

    def iter_content(self, chunk_size=65536):
        """Yield configured chunks."""
        yield from self.chunks


def test_bandwidth(monkeypatch):
    """Download measurement reports throughput and handles failures."""
    assert bandwidth._normalize_url("example.com") == "https://example.com"
    assert bandwidth.measure_download("https://")["error"] == "Invalid target"

    monkeypatch.setattr(bandwidth.requests, "get", Mock(return_value=_StreamResponse([b"", b"a" * 100])))
    report = bandwidth.measure_download("example.com", max_bytes=100)
    assert report["status"] == "ok"
    assert report["bytes"] == 100

    monkeypatch.setattr(bandwidth.requests, "get", Mock(return_value=_StreamResponse([])))
    assert bandwidth.measure_download("example.com")["status"] == "empty"

    monkeypatch.setattr(bandwidth.requests, "get", Mock(side_effect=requests.RequestException("boom")))
    assert "Download failed" in bandwidth.measure_download("example.com")["error"]


class _Socket:
    def __init__(self, error=None):
        self.error = error

    def __enter__(self):
        if self.error:
            raise self.error
        return self

    def __exit__(self, *_args):
        return False


def test_latency_measurement(monkeypatch):
    """TCP latency samples aggregate success and failure."""
    monkeypatch.setattr(latency.socket, "create_connection", Mock(return_value=_Socket()))
    report = latency.measure_tcp_latency("example.com", samples=3)
    assert report["status"] == "ok"
    assert report["summary"]["count"] == 3

    monkeypatch.setattr(latency.socket, "create_connection", Mock(side_effect=OSError("refused")))
    down = latency.measure_tcp_latency("example.com", samples=1)
    assert down["status"] == "down"
    assert down["error"] == "refused"

    attempts = {"count": 0}

    def connect(*_args, **_kwargs):
        attempts["count"] += 1
        if attempts["count"] == 1:
            return _Socket()
        raise OSError("refused")

    monkeypatch.setattr(latency.socket, "create_connection", Mock(side_effect=connect))
    degraded = latency.measure_tcp_latency("example.com", samples=2)
    assert degraded["status"] == "degraded"
    assert degraded["loss_pct"] == 50.0


def test_interface_inventory(monkeypatch, tmp_path):
    """Interface metadata is merged from netifaces, ip and sysfs."""
    monkeypatch.setattr(interfaces.netifaces, "interfaces", Mock(return_value=["eth0"]))
    monkeypatch.setattr(
        interfaces.netifaces,
        "ifaddresses",
        Mock(
            return_value={
                interfaces.netifaces.AF_LINK: [{"addr": "aa:bb"}],
                interfaces.netifaces.AF_INET: [{"addr": "192.0.2.1", "netmask": "255.255.255.0"}],
                interfaces.netifaces.AF_INET6: [{"addr": "::1"}],
            }
        ),
    )
    monkeypatch.setattr(interfaces.shutil, "which", Mock(return_value="/sbin/ip"))
    monkeypatch.setattr(
        interfaces.subprocess,
        "check_output",
        Mock(return_value="2: eth0: <UP> mtu 1500 state UP\n"),
    )
    monkeypatch.setattr(interfaces, "_link_speed", lambda _iface: 1000)
    rows = interfaces.list_interfaces()
    assert rows[0]["mtu"] == 1500
    assert rows[0]["speed_mbps"] == 1000
    assert rows[0]["ipv4"] == "192.0.2.1"


def test_interface_metadata_failures(monkeypatch):
    """Missing platform tools and unreadable sysfs degrade to None."""
    monkeypatch.setattr(interfaces.shutil, "which", Mock(return_value=None))
    assert interfaces._link_metadata() == {}
    monkeypatch.setattr(interfaces.shutil, "which", Mock(return_value="/sbin/ip"))
    monkeypatch.setattr(interfaces.subprocess, "check_output", Mock(side_effect=OSError("boom")))
    assert interfaces._link_metadata() == {}
    monkeypatch.setattr(interfaces.subprocess, "check_output", Mock(return_value="garbage\n"))
    assert interfaces._link_metadata() == {}
    monkeypatch.setattr(Path, "read_text", Mock(side_effect=OSError("boom")))
    assert interfaces._link_speed("eth0") is None
    monkeypatch.setattr(Path, "read_text", Mock(return_value="-1\n"))
    assert interfaces._link_speed("eth0") is None
    monkeypatch.setattr(Path, "read_text", Mock(return_value="not-a-number"))
    assert interfaces._link_speed("eth0") is None
    monkeypatch.setattr(interfaces.netifaces, "interfaces", Mock(side_effect=OSError("boom")))
    assert interfaces.list_interfaces() == []
    monkeypatch.setattr(interfaces.netifaces, "interfaces", Mock(return_value=["eth0"]))
    monkeypatch.setattr(interfaces.netifaces, "ifaddresses", Mock(side_effect=ValueError("boom")))
    assert interfaces.list_interfaces() == []


def _egress_response(payload):
    response = Mock()
    response.json.return_value = payload
    return response


def test_public_egress(monkeypatch):
    """Egress discovery falls back between JSON services."""
    monkeypatch.setattr(
        dns_leak.requests,
        "get",
        Mock(
            side_effect=[requests.RequestException("boom"), _egress_response({"ip": "203.0.113.5", "org": "AS1 Test"})]
        ),
    )
    report = dns_leak._public_egress(TimeoutConfig())
    assert report["ip"] == "203.0.113.5"
    assert report["asn"] == "AS1"

    monkeypatch.setattr(dns_leak.requests, "get", Mock(return_value=_egress_response({"missing": "ip"})))
    assert dns_leak._public_egress(TimeoutConfig())["error"] == "Egress lookup failed"


def test_dns_leak_resolver_relations(monkeypatch):
    """Resolver rows classify private, same-ASN and third-party resolvers."""
    monkeypatch.setattr(
        dns_leak,
        "asn_lookup",
        Mock(
            side_effect=lambda ip, **_k: (
                {"status": "ok", "asn": "1", "organization": "Org"}
                if ip == "1.1.1.1"
                else {"status": "ok", "asn": "2", "organization": "Other"}
            )
        ),
    )
    rows = dns_leak._resolver_rows(["192.168.1.1", "bad", "1.1.1.1", "8.8.8.8"], "1", TimeoutConfig())
    assert rows[0]["relation"] == "local_resolver"
    assert rows[1]["scope"] == "invalid"
    assert rows[2]["relation"] == "same_as_egress"
    assert rows[3]["relation"] == "third_party"

    monkeypatch.setattr(dns_leak, "asn_lookup", Mock(return_value={"status": "error"}))
    assert dns_leak._resolver_rows(["8.8.8.8"], "1", TimeoutConfig())[0]["relation"] == "unknown"


def test_dns_leak_test(monkeypatch):
    """Leak verdicts cover visible, local and error cases."""
    monkeypatch.setattr(
        dns_leak,
        "_public_egress",
        Mock(
            return_value={
                "ip": "203.0.113.5",
                "country": "US",
                "asn": "1",
                "organization": "Org",
                "source": "x",
                "error": None,
            }
        ),
    )
    monkeypatch.setattr(dns_leak.dns.resolver, "Resolver", Mock(return_value=SimpleNamespace(nameservers=["1.1.1.1"])))
    monkeypatch.setattr(dns_leak, "_resolver_rows", Mock(return_value=[{"relation": "third_party"}]))
    assert dns_leak.dns_leak_test()["verdict"] == "resolver_visible"

    monkeypatch.setattr(dns_leak, "_resolver_rows", Mock(return_value=[{"relation": "local_resolver"}]))
    assert dns_leak.dns_leak_test()["status"] == "warning"

    monkeypatch.setattr(dns_leak, "_resolver_rows", Mock(return_value=[{"relation": "unknown"}]))
    assert dns_leak.dns_leak_test()["status"] == "inconclusive"

    monkeypatch.setattr(
        dns_leak,
        "_public_egress",
        Mock(return_value={"ip": None, "country": "", "asn": "", "organization": "", "source": None, "error": "fail"}),
    )
    assert dns_leak.dns_leak_test()["status"] == "error"


def test_dns_leak_egress_asn_lookup(monkeypatch):
    """When the echo service omits the ASN, one lookup fills it in."""
    monkeypatch.setattr(
        dns_leak,
        "_public_egress",
        Mock(
            return_value={
                "ip": "203.0.113.5",
                "country": "US",
                "asn": "",
                "organization": "",
                "source": "x",
                "error": None,
            }
        ),
    )
    monkeypatch.setattr(dns_leak, "asn_lookup", Mock(return_value={"status": "ok", "asn": "1"}))
    monkeypatch.setattr(dns_leak.dns.resolver, "Resolver", Mock(side_effect=RuntimeError("no resolver")))
    report = dns_leak.dns_leak_test()
    assert report["egress_asn"] == "1"
    assert report["resolvers"] == []


def test_mtr_aggregation(monkeypatch):
    """Repeated traces aggregate loss and RTT per hop."""
    hop_one = SimpleNamespace(hop=1, host="gw", ip="192.0.2.1", rtt_ms=[1.0, None])
    hop_two = SimpleNamespace(hop=2, host=None, ip=None, rtt_ms=[None])
    monkeypatch.setattr(mtr, "traceroute", Mock(side_effect=[[hop_one, hop_two], [hop_one]]))
    rows = mtr.mtr("example.com", cycles=2)
    assert rows[0]["loss_pct"] == 0.0
    assert rows[1]["loss_pct"] == 100.0
    assert rows[0]["avg_ms"] == 1.0
    assert mtr._hop_rows("x", []) == []


def test_availability(monkeypatch):
    """Availability classification covers DNS, HTTPS and HTTP fallbacks."""
    monkeypatch.setattr(availability.socket, "gethostbyname", Mock(side_effect=__import__("socket").gaierror))
    assert availability.check_availability("example.com")["status"] == "dns_error"

    monkeypatch.setattr(availability.socket, "gethostbyname", Mock(return_value="192.0.2.1"))
    monkeypatch.setattr(
        availability,
        "http_ping",
        Mock(return_value=SimpleNamespace(error=None, status_code=200, total_ms=12.0)),
    )
    assert availability.check_availability("https://example.com")["status"] == "up"

    monkeypatch.setattr(
        availability,
        "http_ping",
        Mock(
            side_effect=[
                SimpleNamespace(error="down", status_code=None, total_ms=None),
                SimpleNamespace(error=None, status_code=503, total_ms=5.0),
            ]
        ),
    )
    fallback = availability.check_availability("example.com")
    assert fallback["status"] == "degraded"
    assert fallback["scheme"] == "http"

    monkeypatch.setattr(
        availability,
        "http_ping",
        Mock(return_value=SimpleNamespace(error="down", status_code=None, total_ms=None)),
    )
    assert availability.check_availability("example.com")["status"] == "down"


def test_availability_history():
    """Uptime is computed from stored availability observations."""
    records = [
        {"timestamp": datetime.now(UTC).isoformat(), "kind": "availability", "target": "a", "status": "up"},
        {"timestamp": datetime.now(UTC).isoformat(), "kind": "availability", "target": "a", "status": "down"},
        {"timestamp": datetime.now(UTC).isoformat(), "kind": "availability", "target": "a", "status": "unknown"},
        {"timestamp": datetime.now(UTC).isoformat(), "kind": "http", "target": "a", "status": "up"},
    ]
    summary = availability.availability_history("a", records)
    assert summary["samples"] == 2
    assert summary["uptime_pct"] == 50.0
    assert availability.availability_history("missing", [])["samples"] == 0


def test_site_trace(monkeypatch):
    """DNS, path and layer rows are combined into one result."""
    monkeypatch.setattr(
        site_trace,
        "trace_dns",
        Mock(return_value={"hops": [{"nameserver": "a", "records": ["1.2.3.4"]}, {"nameserver": "b", "error": "x"}]}),
    )
    monkeypatch.setattr(
        site_trace,
        "traceroute",
        Mock(return_value=[SimpleNamespace(hop=1, host="gw", ip="192.0.2.1", rtt_ms=[1.0, None])]),
    )
    monkeypatch.setattr(
        site_trace,
        "diagnose",
        Mock(
            return_value={
                "verdict": "blocked",
                "layers": [
                    {"layer": "dns", "status": "blocked", "reason": "r", "detail": "d"},
                    {"layer": "tcp", "status": "ok", "reason": "r2", "detail": "d2"},
                ],
            }
        ),
    )
    rows = site_trace.trace_site("example.com")
    assert [row["stage"] for row in rows] == ["dns", "dns", "path", "layer", "layer", "summary"]

    monkeypatch.setattr(site_trace, "trace_dns", Mock(return_value={"hops": []}))
    monkeypatch.setattr(site_trace, "traceroute", Mock(return_value=[]))
    empty = site_trace.trace_site("example.com")
    assert empty[0]["status"] == "error"
    assert empty[1]["status"] == "error"


@contextmanager
def _no_timeout(_config):
    yield


def test_http_tools(monkeypatch):
    """HTTP status, headers and methods handle success and failures."""
    monkeypatch.setattr(http_tools, "timeout_context", _no_timeout)
    history_item = SimpleNamespace(status_code=301, headers={"Location": "https://example.com/"})
    response = Mock(
        status_code=200,
        reason="OK",
        url="https://example.com/",
        history=[history_item],
        headers={"X-Test": "1"},
        content=b"body",
    )
    response.elapsed.total_seconds.return_value = 0.1
    monkeypatch.setattr(http_tools.requests, "request", Mock(return_value=response))
    status = http_tools.http_status("example.com")
    assert status["status_code"] == 200
    assert status["redirects"][0]["status_code"] == 301

    monkeypatch.setattr(http_tools.requests, "request", Mock(side_effect=requests.RequestException("boom")))
    assert http_tools.http_status("example.com")["error"] == "RequestException"

    @contextmanager
    def raising(_config):
        raise http_tools.OperationTimeoutError()
        yield

    monkeypatch.setattr(http_tools, "timeout_context", raising)
    assert http_tools.http_status("example.com")["error"] == "Operation exceeded lifetime timeout"
    assert http_tools.http_headers("example.com")["error"] == "Operation exceeded lifetime timeout"
    monkeypatch.setattr(http_tools, "timeout_context", _no_timeout)

    monkeypatch.setattr(http_tools.requests, "get", Mock(return_value=response))
    headers = http_tools.http_headers("example.com")
    assert headers["headers"] == {"X-Test": "1"}

    monkeypatch.setattr(http_tools.requests, "get", Mock(side_effect=requests.RequestException("boom")))
    assert http_tools.http_headers("example.com")["error"] == "RequestException"


def test_http_methods(monkeypatch):
    """OPTIONS, HEAD and GET probes record statuses and Allow."""
    monkeypatch.setattr(http_tools, "timeout_context", _no_timeout)
    session = Mock()
    session.request.side_effect = [
        SimpleNamespace(status_code=204, headers={"Allow": "GET, POST"}),
        SimpleNamespace(status_code=405, headers={}),
        requests.RequestException("boom"),
    ]
    monkeypatch.setattr(http_tools.requests, "Session", Mock(return_value=session))
    report = http_tools.http_methods("example.com")
    assert report["allow"] == ["GET", "POST"]
    assert report["probed"]["HEAD"] == 405
    assert report["probed"]["GET"] == "RequestException"

    @contextmanager
    def raising(_config):
        raise http_tools.OperationTimeoutError()
        yield

    monkeypatch.setattr(http_tools, "timeout_context", raising)
    assert http_tools.http_methods("example.com")["error"] == "Operation exceeded lifetime timeout"


def test_http_sitemap(monkeypatch):
    """Sitemap indexes, duplicates and HEAD failures are handled."""
    sitemap = """<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
    <url><loc>https://example.com/a</loc></url><url><loc>https://example.com/a</loc></url>
    <url><loc>https://example.com/b</loc></url></urlset>"""
    index = """<sitemapindex><sitemap><loc>https://example.com/child.xml</loc></sitemap></sitemapindex>"""
    responses = {
        "https://example.com/sitemap.xml": Mock(text=sitemap),
        "https://example.com/child.xml": Mock(text=sitemap),
    }
    monkeypatch.setattr(http_tools.requests, "get", Mock(side_effect=lambda url, **_k: responses[url]))
    monkeypatch.setattr(http_tools.requests, "head", Mock(return_value=SimpleNamespace(status_code=200)))
    rows = http_tools.http_sitemap("example.com", max_urls=1)
    assert len(rows) == 1
    assert rows[0]["status"] == 200

    responses["https://example.com/sitemap.xml"] = Mock(text=index)
    rows_index = http_tools.http_sitemap("https://example.com/sitemap.xml", max_urls=10)
    assert len(rows_index) == 2

    monkeypatch.setattr(http_tools.requests, "head", Mock(side_effect=requests.RequestException("boom")))
    assert http_tools.http_sitemap("example.com")[0]["status"] == "error"

    monkeypatch.setattr(http_tools.requests, "get", Mock(side_effect=requests.RequestException("boom")))
    assert http_tools.http_sitemap("example.com")[0]["detail"] == "RequestException"

    responses["https://example.com/sitemap.xml"] = Mock(text=index)
    responses.pop("https://example.com/child.xml")
    monkeypatch.setattr(
        http_tools.requests,
        "get",
        Mock(
            side_effect=lambda url, **_k: (
                responses[url] if url in responses else (_ for _ in ()).throw(requests.RequestException("child"))
            )
        ),
    )
    assert http_tools.http_sitemap("example.com")[0]["status"] == "empty"

    monkeypatch.setattr(http_tools.requests, "get", Mock(return_value=Mock(text=sitemap)))
    monkeypatch.setattr(http_tools.requests, "head", Mock(return_value=SimpleNamespace(status_code=404)))
    assert http_tools.http_sitemap("example.com", max_urls=10)[0]["detail"] == "http error"

    monkeypatch.setattr(http_tools.requests, "get", Mock(return_value=Mock(text="<urlset></urlset>")))
    assert http_tools.http_sitemap("example.com")[0]["status"] == "empty"


def test_xml_locs():
    """XML helpers distinguish url sets from sitemap indexes."""
    urls, sitemaps = http_tools._xml_locs("<urlset><url><loc>a</loc></url></urlset>")
    assert urls == ["a"]
    assert sitemaps == []
    urls, sitemaps = http_tools._xml_locs("<sitemapindex><sitemap><loc>b</loc></sitemap></sitemapindex>")
    assert urls == []
    assert sitemaps == ["b"]
    assert http_tools._xml_locs("not xml") == ([], [])


def test_arp_scan(monkeypatch):
    """ARP scan validates subnets and handles privileged failures."""
    assert arp_scan_module._validate_subnet("bad") == "Invalid IPv4 subnet"
    assert arp_scan_module._validate_subnet("2001:db8::/64") == "Only IPv4 subnets are supported"
    assert "too large" in arp_scan_module._validate_subnet("10.0.0.0/8")
    assert str(arp_scan_module._validate_subnet("192.168.1.0/24")) == "192.168.1.0/24"
    assert arp_scan_module.arp_scan("bad")[0]["source"] == "Invalid IPv4 subnet"

    monkeypatch.setattr(arp_scan_module, "srp", Mock(side_effect=OSError("permission")))
    failed = arp_scan_module.arp_scan("192.168.1.0/24")
    assert "ARP scan failed" in failed[0]["source"]

    received = SimpleNamespace(psrc="192.168.1.2", hwsrc="aa:bb")
    monkeypatch.setattr(arp_scan_module, "srp", Mock(return_value=([(None, received)], [])))
    rows = arp_scan_module.arp_scan("192.168.1.0/24")
    assert rows[0]["ip"] == "192.168.1.2"
    assert rows[0]["source"] == "arp_scan"

    monkeypatch.setattr(arp_scan_module, "srp", Mock(return_value=([], [])))
    monkeypatch.setattr(
        arp_scan_module,
        "ARPCache",
        Mock(
            return_value=SimpleNamespace(
                get_cache=lambda: [
                    SimpleNamespace(ip_address="192.168.1.9", mac_address=None, interface="eth0"),
                    SimpleNamespace(ip_address="10.0.0.1", mac_address="x", interface="eth0"),
                    SimpleNamespace(ip_address="bad", mac_address="x", interface="eth0"),
                ]
            )
        ),
    )
    cached = arp_scan_module.arp_scan("192.168.1.0/24", include_cache=True)
    assert cached[0]["source"] == "arp_cache"

    monkeypatch.setattr(arp_scan_module, "ARPCache", Mock(side_effect=RuntimeError("boom")))
    assert arp_scan_module.arp_scan("192.168.1.0/24", include_cache=True) == []
    assert arp_scan_module._is_ip("1.2.3.4") is True
    assert arp_scan_module._is_ip("bad") is False


def test_network_extended_commands(monkeypatch, tmp_path):
    """New network commands format results and write history."""
    monkeypatch.setattr(network_commands, "measure_download", Mock(return_value={"url": "u", "status": "ok"}))
    assert network_commands.bandwidth_test_command.callback.__wrapped__(
        "example.com", 1024, 1.0, TimeoutConfig(), no_verify=True
    ) == [{"url": "u", "status": "ok"}]

    monkeypatch.setattr(
        network_commands,
        "measure_tcp_latency",
        Mock(
            return_value={
                "status": "ok",
                "sent": 1,
                "received": 1,
                "loss_pct": 0.0,
                "summary": {
                    "avg_ms": 10.0,
                    "min_ms": 10.0,
                    "max_ms": 10.0,
                    "median_ms": 10.0,
                    "p95_ms": 10.0,
                    "jitter_ms": 0.0,
                },
            }
        ),
    )
    rows = network_commands.latency_trend_command.callback.__wrapped__(
        ("example.com",), 443, 1, 2, 0.0, str(tmp_path / "h.jsonl"), TimeoutConfig(), no_history=False
    )
    assert len(rows) == 2
    assert rows[1]["direction"] == "stable"

    monkeypatch.setattr(network_commands, "list_interfaces", Mock(return_value=[]))
    assert network_commands.interface_command.callback.__wrapped__()[0]["ipv4"] == "no interfaces found"

    monkeypatch.setattr(
        network_commands,
        "dns_leak_test",
        Mock(
            return_value={
                "public_ip": "1.2.3.4",
                "egress_asn": "1",
                "country": "US",
                "resolvers": [{"resolver": "8.8.8.8", "scope": "public", "asn": "1", "relation": "same_as_egress"}],
                "verdict": "resolver_visible",
                "status": "ok",
            }
        ),
    )
    assert network_commands.dns_leak_command.callback.__wrapped__(TimeoutConfig())[0]["resolver"] == "8.8.8.8"

    monkeypatch.setattr(network_commands, "mtr", Mock(return_value=[{"hop": 1}]))
    assert network_commands.traceroute_command.callback.__wrapped__(
        ("example.com",),
        30,
        TimeoutConfig(),
        use_sudo=False,
        continuous=True,
        cycles=2,
        per_hop_timeout=1.0,
        quiet=True,
    ) == [{"hop": 1}]


def test_arp_scan_command(monkeypatch):
    """The ARP scan command forwards options."""
    monkeypatch.setattr(arp_commands, "arp_scan", Mock(return_value=[{"ip": "192.168.1.2"}]))
    rows = arp_commands.scan_subnet_command.callback.__wrapped__(
        "192.168.1.0/24", "eth0", 1.0, TimeoutConfig(), include_cache=True
    )
    assert rows == [{"ip": "192.168.1.2"}]
