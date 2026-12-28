"""Constants used by RKN blocking diagnostics.

The lists below are deliberately conservative.  A match is reported as
evidence, never as proof: ISP block pages and DNS sinkholes differ between
operators and change over time.
"""

from ipaddress import ip_network

CONTROL_DOH_URL: str = "https://cloudflare-dns.com/dns-query"
"""Primary DNS-over-HTTPS endpoint used as a control resolver."""

FALLBACK_DOH_URL: str = "https://dns.google/resolve"
"""Fallback DNS-over-HTTPS endpoint."""

DEFAULT_CONTROL_RESOLVERS: tuple[str, ...] = ("1.1.1.1", "8.8.8.8", "9.9.9.9")
"""Public recursive resolvers queried over UDP as a control path."""

DEFAULT_PROTOCOL_PORTS: tuple[int, ...] = (80, 443, 22, 25, 3389, 993, 853)
"""Common service ports probed by the ``protocols`` command."""

BLOCK_PAGE_HOSTS: frozenset[str] = frozenset(
    (
        "blocked.rkn.gov.ru",
        "eais.rkn.gov.ru",
        "zapret-info.gov.ru",
    ),
)
"""Hostnames commonly used by Russian registry block pages."""

BLOCK_PAGE_NETWORKS: tuple[str, ...] = (
    "78.17.32.0/19",
    "109.70.27.0/24",
)
"""Networks historically used for Russian ISP block pages."""

SINKHOLE_NETWORKS: tuple[str, ...] = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "::/128",
    "::1/128",
    "2001:db8::/32",
    "fc00::/7",
    "fe80::/10",
)
"""Private, reserved and documentation ranges used by DNS sinkholes."""

_BLOCK_PAGE_NETWORKS = tuple(ip_network(value) for value in BLOCK_PAGE_NETWORKS)
_SINKHOLE_NETWORKS = tuple(ip_network(value) for value in SINKHOLE_NETWORKS)

BLOCK_PAGE_MARKERS: tuple[str, ...] = (
    "доступ ограничен",
    "доступ к ресурсу ограничен",
    "доступ к запрашиваемому ресурсу ограничен",
    "по решению роскомнадзора",
    "решением роскомнадзора",
    "единый реестр",
    "запрещённой информации",
    "запрещенной информации",
    "rkn.gov.ru",
    "zapret-info",
    "blocked by roskomnadzor",
    "access to the requested resource is restricted",
    "unavailable for legal reasons",
)
"""Lowercase substrings that appear on Russian ISP block pages."""

HTTP_USER_AGENT: str = "nadzoring-blocking/1.0 (+https://github.com/alexeev-prog/nadzoring)"
"""User-Agent sent by HTTP probes."""

MAX_HTTP_BODY: int = 65536
"""Maximum number of response bytes read by the HTTP probe."""

DEFAULT_MAX_ADDRESSES: int = 4
"""Maximum number of resolved addresses probed per host."""

QUIC_PROBE_VERSION: int = 0x1A2A3A4A
"""Reserved QUIC version used to elicit a Version Negotiation response."""

QUIC_PROBE_SIZE: int = 1200
"""Minimum UDP payload that QUIC servers accept for probing."""
