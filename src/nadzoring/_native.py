"""Optional Rust acceleration with a transparent pure-Python fallback.

The ``nadzoring-native`` distribution installs a top-level extension module
named ``_nadzoring_native``.  Every accelerated helper in the codebase calls
:func:`dispatch`, which either invokes the compiled function or the existing
pure-Python implementation.  This keeps public behaviour identical when the
extra is not installed and makes both branches directly testable.

Runtime selection
-----------------
``NADZORING_RUNTIME`` (or :func:`set_runtime` / :func:`runtime_context`)
controls which implementation is used per helper:

* ``auto`` (default) — use Rust when the native module is installed and the
  helper exists, otherwise fall back to Python;
* ``native`` — require Rust; raise :class:`NativeRuntimeError` when the native
  backend or helper is unavailable;
* ``python`` — always use the pure-Python implementation.

Set ``NADZORING_DISABLE_NATIVE=1`` to force the fallback globally in
benchmarks or troubleshooting.  ``_set_native_module`` is intended for tests
and the benchmark harness.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Generator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from importlib import import_module
from typing import Any, cast

_TRUTHY = frozenset(("1", "true", "yes", "on"))

RUNTIMES: tuple[str, ...] = ("auto", "native", "python")

NATIVE_FUNCTIONS: tuple[str, ...] = (
    "identify_hash",
    "password_metrics",
    "lookup_template",
    "render_template_string",
    "validate_domain",
    "validate_ipv4",
    "validate_ipv6",
    "validate_ip",
    "validate_domains",
    "validate_ips",
    "extract_dns_records",
    "sanitize_name",
    "escape_label",
    "slugify",
    "env_key",
    "shlex_quote",
    "strip_ansi",
    "parse_mac",
)


class NativeRuntimeError(RuntimeError):
    """Raised when the Rust runtime is forced but the native backend cannot serve a call."""


def _load_native() -> Any | None:
    """Import the optional native module unless disabled or unavailable."""
    if os.environ.get("NADZORING_DISABLE_NATIVE", "").strip().lower() in _TRUTHY:
        return None
    try:
        return import_module("_nadzoring_native")
    except ImportError:
        return None


def _env_runtime() -> str:
    """Read the default runtime mode from ``NADZORING_RUNTIME``."""
    raw = os.environ.get("NADZORING_RUNTIME", "").strip().lower()
    return raw if raw in RUNTIMES else "auto"


def _normalise_runtime(mode: str | None) -> str:
    """Validate a runtime mode, treating ``None`` as ``auto``."""
    if mode is None:
        return "auto"
    if not isinstance(mode, str) or mode not in RUNTIMES:
        allowed = ", ".join(RUNTIMES)
        raise ValueError(f"runtime must be one of: {allowed}")
    return mode


@dataclass
class _RuntimeState:
    """Mutable process-wide runtime state."""

    module: Any | None
    runtime: str


_STATE = _RuntimeState(module=_load_native(), runtime=_env_runtime())
_RUNTIME_VAR: ContextVar[str | None] = ContextVar("nadzoring_runtime", default=None)


def _set_native_module(module: Any | None) -> None:
    """Replace the active native module (tests and benchmark comparisons)."""
    _STATE.module = module


def native_available() -> bool:
    """Return whether the compiled native backend is active."""
    return _STATE.module is not None


def native_module() -> Any | None:
    """Return the active native module, if any."""
    return _STATE.module


def native_functions() -> list[str]:
    """Return the names of native helpers exposed by the active module."""
    module = _STATE.module
    if module is None:
        return []
    return [name for name in NATIVE_FUNCTIONS if callable(getattr(module, name, None))]


def get_runtime() -> str:
    """Return the active runtime mode (``auto``, ``native`` or ``python``)."""
    return _RUNTIME_VAR.get() or _STATE.runtime


def set_runtime(mode: str | None) -> None:
    """Set the process-default runtime mode."""
    _STATE.runtime = _normalise_runtime(mode)


@contextmanager
def runtime_context(mode: str | None) -> Generator[None, None, None]:
    """Temporarily override the runtime mode for the current context."""
    token = _RUNTIME_VAR.set(_normalise_runtime(mode))
    try:
        yield
    finally:
        _RUNTIME_VAR.reset(token)


def dispatch[ResultT](name: str, fallback: Callable[..., ResultT], *args: Any, **kwargs: Any) -> ResultT:
    """Call the native implementation by name, or *fallback* when unavailable.

    Args:
        name: Function name exported by ``_nadzoring_native``.
        fallback: Pure-Python implementation with the same contract.
        *args: Positional arguments forwarded to the implementation.
        **kwargs: Keyword arguments forwarded to the implementation.

    Returns:
        The native result or the fallback result.

    Raises:
        NativeRuntimeError: When the runtime is forced to ``native`` and the
            native module or helper is unavailable.
    """
    mode = get_runtime()
    if mode == "python":
        return fallback(*args, **kwargs)
    module = _STATE.module
    if module is not None:
        function = getattr(module, name, None)
        if callable(function):
            return cast(ResultT, function(*args, **kwargs))
    if mode == "native":
        if module is None:
            raise NativeRuntimeError(
                "Rust native acceleration is not installed; install the nadzoring-native "
                "package (or build native/ with maturin), or select the Python runtime",
            )
        raise NativeRuntimeError(f"Rust native function is unavailable: {name}")
    return fallback(*args, **kwargs)


def dispatch_batch[ResultT](name: str, fallback: Callable[..., ResultT], *args: Any, **kwargs: Any) -> ResultT:
    """Alias for :func:`dispatch` used by batch-validated helpers.

    Keeping a named entry point documents the batch boundary and keeps the
    dispatch rule in one place (DRY).
    """
    return dispatch(name, fallback, *args, **kwargs)
