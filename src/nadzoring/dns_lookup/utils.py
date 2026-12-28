"""Utility functions for the DNS lookup module.

This module provides the low-level building blocks used by the rest of
``nadzoring.dns_lookup``:

- :func:`create_resolver` — build a configured ``dnspython`` resolver
- :func:`extract_records` — format raw resolver answers into strings
- :func:`resolve_with_timer` — single-query entry point with timing and
  structured error handling
- :func:`get_public_dns_servers` — return the built-in list of well-known
  public resolvers

None of the functions in this module raise on DNS errors; all failures are
surfaced through the ``"error"`` field of the returned :class:`~.types.DNSResult`
dict. Error strings are defined in :mod:`nadzoring.dns_lookup.errors` and
are Literal types for type-safe handling.

Callers that prefer exceptions should wrap the result themselves or
use :mod:`nadzoring.utils.result` helpers like :func:`~nadzoring.utils.result.unwrap`.
"""

from collections.abc import Callable, Mapping
from logging import Logger
from time import time
from types import MappingProxyType

from dns import asyncresolver as dns_asyncresolver
from dns import exception as dns_exception
from dns import resolver as dns_resolver

from nadzoring._native import dispatch
from nadzoring.dns_lookup.types import DNSResult, RecordType
from nadzoring.logger import get_logger
from nadzoring.utils.timeout import (
    OperationTimeoutError,
    TimeoutConfig,
    timeout_context,
)

logger: Logger = get_logger(__name__)

_DEFAULT_TIMEOUT: float = 5.0
_DEFAULT_LIFETIME: float = 10.0

_PUBLIC_DNS_SERVERS: tuple[str, ...] = (
    "8.8.8.8",  # Google
    "8.8.4.4",  # Google
    "1.1.1.1",  # Cloudflare
    "1.0.0.1",  # Cloudflare
    "208.67.222.222",  # OpenDNS
    "208.67.220.220",  # OpenDNS
    "9.9.9.9",  # Quad9
    "149.112.112.112",  # Quad9
    "64.6.64.6",  # Verisign
    "64.6.65.6",  # Verisign
)


def _default_timeout_config() -> TimeoutConfig:
    """Return the default timeout configuration for DNS queries."""
    return TimeoutConfig(connect=_DEFAULT_TIMEOUT, read=_DEFAULT_TIMEOUT, lifetime=_DEFAULT_LIFETIME)


def create_resolver(
    nameserver: str | None = None,
    timeout_config: TimeoutConfig | None = None,
) -> dns_resolver.Resolver:
    """Create and configure a ``dnspython`` resolver instance.

    Args:
        nameserver: Optional nameserver IP address. When ``None`` the
            system default resolvers are used.
        timeout_config: Unified timeout configuration. When ``None`` uses default.

    Returns:
        Configured :class:`dns.resolver.Resolver` ready for queries.

    Examples:
        >>> resolver = create_resolver("8.8.8.8", timeout_config)
        >>> answers = resolver.resolve("example.com", "A")
    """
    if timeout_config is None:
        timeout_config = _default_timeout_config()

    resolver = dns_resolver.Resolver()
    resolver.timeout = timeout_config.read
    resolver.lifetime = timeout_config.lifetime

    if nameserver:
        resolver.nameservers = [nameserver]
    return resolver


def create_async_resolver(
    nameserver: str | None = None,
    timeout_config: TimeoutConfig | None = None,
) -> dns_asyncresolver.Resolver:
    """Create and configure an async ``dnspython`` resolver instance.

    Args:
        nameserver: Optional nameserver IP address. When ``None`` the
            system default resolvers are used.
        timeout_config: Unified timeout configuration. When ``None`` uses default.

    Returns:
        Configured :class:`dns.asyncresolver.Resolver` ready for async queries.

    Examples:
        >>> import asyncio
        >>> async def _run() -> None:
        ...     resolver = create_async_resolver("8.8.8.8", timeout_config)
        ...     answers = await resolver.resolve("example.com", "A")
        ...     print(len(answers) > 0)
        >>> asyncio.run(_run())
        True
    """
    if timeout_config is None:
        timeout_config = _default_timeout_config()

    resolver = dns_asyncresolver.Resolver()
    resolver.timeout = timeout_config.read
    resolver.lifetime = timeout_config.lifetime
    if nameserver:
        resolver.nameservers = [nameserver]
    return resolver


def _extract_mx_records(answers: dns_resolver.Answer) -> list[str]:
    """Extract and format MX records from a resolver answer."""
    records: list[str] = []
    for answer in answers:
        exchange = str(answer.exchange).rstrip(".")
        records.append(f"{answer.preference} {exchange}")
    return records


def _extract_txt_records(answers: dns_resolver.Answer) -> list[str]:
    """Extract and format TXT records, joining multi-part strings."""
    records: list[str] = []
    for answer in answers:
        parts: list[str] = [part.decode("utf-8") if isinstance(part, bytes) else str(part) for part in answer.strings]
        records.append("".join(parts))
    return records


def _extract_soa_records(answers: dns_resolver.Answer) -> list[str]:
    """Extract and format SOA records into a single space-joined string."""
    records: list[str] = []
    for soa in answers:
        fields = (
            soa.mname,
            soa.rname,
            soa.serial,
            soa.refresh,
            soa.retry,
            soa.expire,
            soa.minimum,
        )
        records.append(" ".join(str(field) for field in fields))
    return records


def _extract_default_records(answers: dns_resolver.Answer) -> list[str]:
    """Extract generic DNS records, stripping trailing dots."""
    return [str(answer).rstrip(".") for answer in answers]


_EXTRACTORS: Mapping[str, Callable[[dns_resolver.Answer], list[str]]] = MappingProxyType({
    "MX": _extract_mx_records,
    "TXT": _extract_txt_records,
    "SOA": _extract_soa_records,
})


def extract_records(answers: dns_resolver.Answer, record_type: str) -> list[str]:
    """Extract and format DNS records from a resolver answer.

    Applies record-type-specific formatting:

    - **MX** — ``"priority mailserver"``
    - **TXT** — all string parts joined into one string
    - **SOA** — space-joined SOA fields
    - **other** — plain ``str()`` with trailing dot stripped

    Args:
        answers: :class:`dns.resolver.Answer` returned by
            :meth:`Resolver.resolve`.
        record_type: DNS record type string (e.g. ``"A"``, ``"MX"``).

    Returns:
        List of formatted record strings.

    Examples:
        >>> answers = resolver.resolve("example.com", "MX")
        >>> extract_records(answers, "MX")
        ['10 mail.example.com', '20 backup.example.com']
    """
    return dispatch("extract_dns_records", _extract_records_python, answers, record_type)


def _extract_records_python(answers: dns_resolver.Answer, record_type: str) -> list[str]:
    """Format DNS answers with the pure-Python fallback."""
    extractor: Callable[[dns_resolver.Answer], list[str]] = _EXTRACTORS.get(
        record_type,
        _extract_default_records,
    )
    return extractor(answers)


def _make_empty_result(
    domain: str,
    record_type: RecordType,
) -> DNSResult:
    """Return a zeroed :class:`~.types.DNSResult` dict."""
    return {
        "domain": domain,
        "record_type": record_type,
        "records": [],
        "ttl": None,
        "error": None,
        "response_time": None,
    }


def _perform_sync_query(
    result: DNSResult,
    domain: str,
    record_type: RecordType,
    nameserver: str | None,
    timeout_config: TimeoutConfig,
    *,
    include_ttl: bool,
) -> None:
    """Run one synchronous DNS query and populate result fields."""
    resolver: dns_resolver.Resolver = create_resolver(nameserver, timeout_config)
    start_time: float = time()
    answers: dns_resolver.Answer = resolver.resolve(domain, record_type)
    result["response_time"] = round((time() - start_time) * 1000, 2)
    if answers.rrset and include_ttl:
        result["ttl"] = answers.rrset.ttl
    result["records"] = extract_records(answers, record_type)


async def _perform_async_query(
    result: DNSResult,
    domain: str,
    record_type: RecordType,
    nameserver: str | None,
    timeout_config: TimeoutConfig,
    *,
    include_ttl: bool,
) -> None:
    """Run one asynchronous DNS query and populate result fields."""
    resolver: dns_asyncresolver.Resolver = create_async_resolver(nameserver, timeout_config)
    start_time: float = time()
    answers: dns_resolver.Answer = await resolver.resolve(domain, record_type)
    result["response_time"] = round((time() - start_time) * 1000, 2)
    if answers.rrset and include_ttl:
        result["ttl"] = answers.rrset.ttl
    result["records"] = extract_records(answers, record_type)


def _apply_resolver_error(
    result: DNSResult,
    domain: str,
    record_type: RecordType,
    exc: Exception,
) -> None:
    """Store a resolver error message and optional debug log."""
    if isinstance(exc, dns_resolver.NoAnswer):
        result["error"] = "No records of requested type"
    elif isinstance(exc, dns_resolver.NXDOMAIN):
        result["error"] = "Domain does not exist"
    elif isinstance(exc, dns_exception.Timeout):
        result["error"] = "Query timeout"
        logger.debug("DNS query timeout for %s %s", domain, record_type)
    else:
        result["error"] = "Resolver error"
        logger.debug("DNS resolution failed for %s %s: %s", domain, record_type, exc)


def _run_sync_query(
    result: DNSResult,
    domain: str,
    record_type: RecordType,
    nameserver: str | None,
    timeout_config: TimeoutConfig,
    *,
    include_ttl: bool,
) -> None:
    """Execute a synchronous query, capturing resolver errors."""
    try:
        _perform_sync_query(
            result,
            domain,
            record_type,
            nameserver,
            timeout_config,
            include_ttl=include_ttl,
        )
    except Exception as exc:
        _apply_resolver_error(result, domain, record_type, exc)


def resolve_with_timer(
    domain: str,
    record_type: RecordType = "A",
    nameserver: str | None = None,
    timeout_config: TimeoutConfig | None = None,
    *,
    include_ttl: bool = False,
) -> DNSResult:
    """Perform DNS resolution with timing and structured error handling.

    Resolves *domain* for *record_type*, measuring response time and
    optionally capturing TTL. All DNS errors are surfaced through the
    ``"error"`` field rather than raised as exceptions, making this safe
    to call in automated scripts without try/except.

    Error strings returned in the ``"error"`` field are defined in
    :data:`nadzoring.dns_lookup.errors.DNSResolveError` and are Literal
    types for type-safe handling.

    Args:
        domain: Domain name to resolve (e.g. ``"example.com"``).
        record_type: DNS record type to query. Defaults to ``"A"``.
        nameserver: Optional nameserver IP; ``None`` uses the system
            default.
        timeout_config: Unified timeout configuration. If None, uses default.
        include_ttl: Include TTL value in result. Defaults to ``False``.

    Returns:
        :class:`~.types.DNSResult` dict. Always check ``result["error"]``
        before using ``result["records"]``.

    Examples:
        Basic A record lookup::

            result = resolve_with_timer("example.com")
            if not result["error"]:
                print(result["records"])

        MX lookup with TTL::

            result = resolve_with_timer("example.com", "MX", include_ttl=True)
            if not result["error"]:
                print(result["records"], result["ttl"])

        Using a custom nameserver::

            result = resolve_with_timer("example.com", nameserver="1.1.1.1")

        Type-safe error handling::

            from nadzoring.dns_lookup.errors import DNSResolveError

            result = resolve_with_timer("nonexistent.example.com", "A")
            if result["error"] == "Domain does not exist":
                print("The domain does not exist")
            elif result["error"] == "Query timeout":
                print("The nameserver did not respond")
    """
    result: DNSResult = _make_empty_result(domain, record_type)

    if timeout_config is None:
        timeout_config = _default_timeout_config()

    try:
        with timeout_context(timeout_config):
            _run_sync_query(
                result,
                domain,
                record_type,
                nameserver,
                timeout_config,
                include_ttl=include_ttl,
            )
    except OperationTimeoutError:
        result["error"] = "Operation exceeded lifetime timeout"

    return result


async def resolve_with_timer_async(
    domain: str,
    record_type: RecordType = "A",
    nameserver: str | None = None,
    *,
    include_ttl: bool = False,
    timeout_config: TimeoutConfig | None = None,
) -> DNSResult:
    """Async variant of :func:`resolve_with_timer` with identical output shape.

    Error strings returned in the ``"error"`` field are defined in
    :data:`nadzoring.dns_lookup.errors.DNSResolveError` and are Literal
    types for type-safe handling.

    Args:
        domain: Domain name to resolve (e.g. ``"example.com"``).
        record_type: DNS record type to query. Defaults to ``"A"``.
        nameserver: Optional nameserver IP; ``None`` uses the system
            default.
        include_ttl: Include TTL value in result. Defaults to ``False``.
        timeout_config: Unified timeout configuration. If None, uses default.

    Returns:
        :class:`~.types.DNSResult` dict using the same keys and error
        semantics as :func:`resolve_with_timer`.

    Examples:
        Basic A record lookup::

            import asyncio


            async def _run() -> None:
                result = await resolve_with_timer_async("example.com")
                if not result["error"]:
                    print(result["records"])


            asyncio.run(_run())

        Using a custom nameserver::

            import asyncio


            async def _run() -> None:
                result = await resolve_with_timer_async(
                    "example.com",
                    nameserver="1.1.1.1",
                )
                print(result["response_time"])


            asyncio.run(_run())
    """
    if timeout_config is None:
        timeout_config = _default_timeout_config()

    result: DNSResult = _make_empty_result(domain, record_type)

    try:
        await _perform_async_query(
            result,
            domain,
            record_type,
            nameserver,
            timeout_config,
            include_ttl=include_ttl,
        )
    except Exception as exc:
        _apply_resolver_error(result, domain, record_type, exc)

    return result


def get_public_dns_servers() -> list[str]:
    """Return a list of well-known public DNS server IP addresses.

    Includes resolvers from Google, Cloudflare, OpenDNS, Quad9, and
    Verisign.

    Returns:
        A new list of DNS server IP address strings (copy of internal
        constant, safe to mutate).

    Examples:
        >>> servers = get_public_dns_servers()
        >>> "8.8.8.8" in servers
        True
        >>> "1.1.1.1" in servers
        True
    """
    return list(_PUBLIC_DNS_SERVERS)
