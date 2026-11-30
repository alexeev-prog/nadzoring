"""RKN blocking diagnostics.

The package performs read-only network probes and explains which layer of
the path failed: DNS, TCP, TLS/SNI, HTTP, QUIC, or registry listing.  It does
not change routing, resolver settings, or TLS behaviour, and it does not
provide circumvention instructions.
"""

from nadzoring.blocking.diagnose import (
    diagnose,
    diagnose_many,
    provider_row,
    report_to_rows,
)
from nadzoring.blocking.dns import check_dns, is_sinkhole_ip
from nadzoring.blocking.http import check_http
from nadzoring.blocking.methods import METHODS, list_methods
from nadzoring.blocking.models import (
    BlockingMethod,
    BlockReport,
    DnsCheckReport,
    HttpCheckReport,
    LayerReport,
    ProviderInfo,
    QuicCheckReport,
    RegistryCheckReport,
    TcpCheckReport,
    TlsCheckReport,
)
from nadzoring.blocking.normalize import NormalizedTarget, normalize_target
from nadzoring.blocking.provider import detect_provider
from nadzoring.blocking.quic import check_quic
from nadzoring.blocking.registry import check_registry
from nadzoring.blocking.tcp import check_tcp, resolve_addresses
from nadzoring.blocking.tls import check_tls, parse_certificate

__all__: list[str] = [
    "METHODS",
    "BlockReport",
    "BlockingMethod",
    "DnsCheckReport",
    "HttpCheckReport",
    "LayerReport",
    "NormalizedTarget",
    "ProviderInfo",
    "QuicCheckReport",
    "RegistryCheckReport",
    "TcpCheckReport",
    "TlsCheckReport",
    "check_dns",
    "check_http",
    "check_quic",
    "check_registry",
    "check_tcp",
    "check_tls",
    "detect_provider",
    "diagnose",
    "diagnose_many",
    "is_sinkhole_ip",
    "list_methods",
    "normalize_target",
    "parse_certificate",
    "provider_row",
    "report_to_rows",
    "resolve_addresses",
]
