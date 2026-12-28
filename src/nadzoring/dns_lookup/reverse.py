"""Reverse DNS lookup: IP address → hostname (PTR record).

Typical usage::

    from nadzoring.dns_lookup.reverse import reverse_dns
    from nadzoring.utils.result import unwrap

    result = reverse_dns("8.8.8.8")
    if result["error"]:
        print("Lookup failed:", result["error"])
    else:
        print("Hostname:", result["hostname"])
        print("RTT:", result["response_time"], "ms")

    # Or raise on error:
    safe_result = unwrap(result)
    print(safe_result["hostname"])
"""

from logging import Logger
from time import time

from dns import exception as dns_exception
from dns import resolver as dns_resolver
from dns import reversename
from dns.name import Name
from dns.resolver import Answer, Resolver

from nadzoring.dns_lookup.errors import DNSReverseError
from nadzoring.dns_lookup.types import ReverseDNSResult
from nadzoring.dns_lookup.utils import create_resolver
from nadzoring.logger import get_logger
from nadzoring.utils.timeout import TimeoutConfig

logger: Logger = get_logger(__name__)


def _make_result(ip_address: str) -> ReverseDNSResult:
    """Return a zeroed reverse-lookup result dict."""
    return {
        "ip_address": ip_address,
        "hostname": None,
        "error": None,
        "response_time": None,
    }


def reverse_dns(
    ip_address: str,
    nameserver: str | None = None,
    timeout_config: TimeoutConfig | None = None,
) -> ReverseDNSResult:
    """Perform a reverse DNS lookup to resolve an IP address to a hostname.

    Queries the PTR record for *ip_address* using
    :func:`dns.reversename.from_address` for automatic ``in-addr.arpa`` /
    ``ip6.arpa`` name construction. Both IPv4 and IPv6 are supported.

    The function never raises; all failures are returned in the ``"error"``
    field so that callers can handle them uniformly. Error strings are
    defined in :data:`nadzoring.dns_lookup.errors.DNSReverseError`.

    Args:
        ip_address: IPv4 or IPv6 address to look up (e.g. ``"8.8.8.8"``).
        nameserver: Optional nameserver IP address. ``None`` uses the
            system default resolvers.
        timeout_config: Unified timeout configuration. If None, uses default.

    Returns:
        :class:`~.types.ReverseDNSResult` dict with the following keys:

        - ``ip_address``: The original address queried (always present).
        - ``hostname``: Resolved hostname with trailing dot stripped, or
          ``None`` when the lookup failed.
        - ``error``: Error message string on failure; ``None`` on success.
        - ``response_time``: Query round-trip time in milliseconds (2 d.p.),
          or ``None`` when the query timed out.

    Examples:
        Successful lookup::

            result = reverse_dns("8.8.8.8")
            assert result["hostname"] == "dns.google"
            assert result["error"] is None

        Missing PTR record::

            result = reverse_dns("192.168.1.1")
            assert result["hostname"] is None
            assert result["error"] == "No PTR record"

        IPv6 address::

            result = reverse_dns("2001:4860:4860::8888")
            print(result["hostname"])  # dns.google

        Using a custom nameserver::

            result = reverse_dns("8.8.8.8", nameserver="1.1.1.1")

        Type-safe error handling::

            from nadzoring.dns_lookup.errors import DNSReverseError

            result = reverse_dns("10.0.0.1")
            if result["error"] == "No PTR record":
                print("No reverse DNS configured")
            elif result["error"] == "Query timeout":
                print("Nameserver did not respond")
    """
    if timeout_config is None:
        timeout_config = TimeoutConfig()

    result: ReverseDNSResult = _make_result(ip_address)
    error: DNSReverseError | None = None

    try:
        resolver: Resolver = create_resolver(nameserver, timeout_config)
        reverse_name: Name = reversename.from_address(ip_address)

        start_time: float = time()
        answers: Answer = resolver.resolve(reverse_name, "PTR")
    except (dns_resolver.NoAnswer, dns_resolver.NXDOMAIN) as exc:
        error = "No reverse DNS" if isinstance(exc, dns_resolver.NXDOMAIN) else "No PTR record"
    except (dns_exception.Timeout, ValueError) as exc:
        if isinstance(exc, dns_exception.Timeout):
            error = "Query timeout"
            logger.debug("Reverse DNS timeout for %s", ip_address)
        else:
            error = "Invalid IP address"
            logger.debug("Invalid IP for reverse lookup: %s", ip_address)
    except Exception:
        error = "Resolver error"
        logger.debug("Reverse DNS failed for %s", ip_address)
    else:
        result["response_time"] = round((time() - start_time) * 1000, 2)
        if answers:
            result["hostname"] = str(answers[0]).rstrip(".")
    result["error"] = error

    return result
