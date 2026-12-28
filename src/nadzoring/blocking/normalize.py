"""Target normalization for blocking diagnostics."""

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlparse

_HTTP_PORT: int = 80
_HTTPS_PORT: int = 443


@dataclass(frozen=True)
class NormalizedTarget:
    """Parsed user target.

    Attributes:
        original: The string supplied by the user.
        host: Lowercase hostname or IP address without brackets or a
            trailing dot.
        port: TCP port to probe.
        scheme: ``https`` or ``http``.
        path: Request path with a leading slash.
    """

    original: str
    host: str
    port: int
    scheme: str
    path: str

    @property
    def is_ip(self) -> bool:
        """Whether the host is an IP literal."""
        return is_ip_address(self.host)

    @property
    def display_host(self) -> str:
        """Host formatted for URLs, with IPv6 addresses in brackets."""
        return f"[{self.host}]" if ":" in self.host else self.host


def is_ip_address(value: str) -> bool:
    """Return ``True`` when *value* is a valid IPv4 or IPv6 literal.

    Args:
        value: Host or address string.

    Returns:
        ``True`` for a valid IP literal, otherwise ``False``.
    """
    try:
        ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return False
    return True


def normalize_target(target: str, default_port: int | None = None) -> NormalizedTarget:
    """Normalize a hostname, URL or URL-without-scheme into probe parameters.

    The function accepts ``example.com``, ``example.com/path``,
    ``https://example.com/path`` and IP literals (including bracketed IPv6).
    It does not perform DNS resolution.

    Args:
        target: Hostname, IP address or URL supplied by the user.
        default_port: Port used when the target does not specify one.  When
            omitted, 443 is used for HTTPS targets and 80 for HTTP targets.

    Returns:
        Parsed target.

    Raises:
        ValueError: If the target is empty or has no valid hostname.
    """
    raw = target.strip()
    if not raw:
        msg = "Target must not be empty"
        raise ValueError(msg)

    candidate = raw if "://" in raw else f"//{raw}"
    parsed = urlparse(candidate)
    scheme = (parsed.scheme or "https").lower()
    if scheme not in {"http", "https"}:
        msg = f"Unsupported scheme: {scheme}"
        raise ValueError(msg)

    host = (parsed.hostname or "").strip().rstrip(".")
    if not host:
        msg = f"Invalid target: {target}"
        raise ValueError(msg)

    try:
        port = parsed.port
    except ValueError as exc:
        msg = f"Invalid port in target: {target}"
        raise ValueError(msg) from exc

    if port is None:
        fallback_port = _HTTP_PORT if scheme == "http" else _HTTPS_PORT
        port = fallback_port if default_port is None else default_port

    path = parsed.path or "/"

    return NormalizedTarget(
        original=target,
        host=host,
        port=port,
        scheme=scheme,
        path=path,
    )


def build_url(target: NormalizedTarget, *, scheme: str | None = None, port: int | None = None) -> str:
    """Build a URL for HTTP probes.

    Args:
        target: Normalized target.
        scheme: Override the target scheme.
        port: Override the target port.  Standard ports are omitted from
            the URL for readability.

    Returns:
        URL string without a fragment.
    """
    selected_scheme = scheme or target.scheme
    selected_port = target.port if port is None else port
    default_port = _HTTP_PORT if selected_scheme == "http" else _HTTPS_PORT
    authority = target.display_host if selected_port == default_port else f"{target.display_host}:{selected_port}"
    return f"{selected_scheme}://{authority}{target.path}"
