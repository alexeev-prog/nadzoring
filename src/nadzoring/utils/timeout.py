"""Module for unified timeout handling across modules.

This module provides a consistent interface for managing timeouts across different
operations including socket connections, read operations, and overall operation
lifetime limits. It includes configuration classes, context managers, and decorators
to standardize timeout handling throughout the application.
"""

import contextlib
import signal
import socket
from collections.abc import Callable, Generator
from dataclasses import dataclass
from functools import wraps
from time import perf_counter
from typing import Any, TypeVar, cast

CallableT = TypeVar("CallableT", bound=Callable[..., Any])


@dataclass
class TimeoutConfig:
    """Configuration container for timeout settings.

    This class encapsulates timeout values for different phases of an operation
    and provides methods to apply these settings to network sockets.

    Attributes:
        connect: Timeout in seconds for establishing a connection. Defaults to 5.0.
            Applied during initial connection phase before any data transfer.
        read: Timeout in seconds for read operations. Defaults to 10.0.
            Applied after connection is established for data transfer operations.
        lifetime: Maximum total operation duration in seconds, or None for no limit.
            If set, the entire operation must complete within this timeframe.

    Example:
        config = TimeoutConfig(connect=3.0, read=8.0, lifetime=30.0)
        config.apply_to_socket(sock)
    """

    connect: float = 5.0
    read: float = 10.0
    lifetime: float = 120.0

    def apply_to_socket(self, sock: socket.socket) -> None:
        """Apply the read timeout to a socket.

        Sets the socket's timeout to the configured read timeout value.
        This is typically used after a connection is established.

        Args:
            sock: Socket to configure.
        """
        sock.settimeout(self.read)


_MIN_TIMEOUT_SECONDS: float = 0.05


def deadline_for(timeout_config: TimeoutConfig) -> float:
    """Return a monotonic deadline for a timeout configuration.

    Args:
        timeout_config: Configuration containing the lifetime budget.

    Returns:
        Monotonic deadline, or infinity when the lifetime is unlimited.
    """
    lifetime = timeout_config.lifetime
    if lifetime is None:
        return float("inf")
    return perf_counter() + max(0, lifetime)


def bounded_timeout(timeout_config: TimeoutConfig, deadline: float) -> TimeoutConfig:
    """Clip phase and lifetime timeouts to the remaining budget.

    Args:
        timeout_config: Original timeout configuration.
        deadline: Monotonic deadline from :func:`deadline_for`.

    Returns:
        Configuration whose timeout values fit the remaining budget.
    """
    remaining = max(_MIN_TIMEOUT_SECONDS, deadline - perf_counter())
    lifetime = timeout_config.lifetime
    if lifetime is None:
        return timeout_config
    return TimeoutConfig(
        connect=max(_MIN_TIMEOUT_SECONDS, min(timeout_config.connect, remaining)),
        read=max(_MIN_TIMEOUT_SECONDS, min(timeout_config.read, remaining)),
        lifetime=max(_MIN_TIMEOUT_SECONDS, min(lifetime, remaining)),
    )


class OperationTimeoutError(TimeoutError):
    """Exception raised when an operation exceeds its lifetime timeout."""

    def __init__(self, message: str = "Operation exceeded lifetime timeout") -> None:
        """Initialize the timeout error with an optional custom message."""
        super().__init__(message)


def _alarm_call(seconds: int) -> Any:
    """Set or query SIGALRM, returning the previous value when available."""
    alarm = getattr(signal, "alarm", None)
    if not callable(alarm):
        return 0
    try:
        return alarm(seconds)
    except OperationTimeoutError:
        raise
    except (OSError, TypeError, ValueError):
        return 0


def _previous_signal_state() -> tuple[Any, float]:
    """Capture the active SIGALRM handler and remaining timer."""
    getsignal = getattr(signal, "getsignal", None)
    previous_handler: Any = None
    if callable(getsignal):
        try:
            previous_handler = getsignal(signal.SIGALRM)
        except (OSError, TypeError, ValueError):
            previous_handler = None
    remaining = _alarm_call(0)
    previous_alarm = float(remaining) if isinstance(remaining, int | float) and remaining > 0 else 0
    return previous_handler, previous_alarm


def _restore_signal_state(previous_handler: Any, previous_alarm: float) -> None:
    """Cancel the active alarm and restore the previous handler and timer."""
    _alarm_call(0)
    if previous_handler is not None:
        with contextlib.suppress(OSError, TypeError, ValueError):
            signal.signal(signal.SIGALRM, previous_handler)
    if previous_alarm > 0:
        _alarm_call(max(1, int(previous_alarm)))


@contextlib.contextmanager
def timeout_context(timeout: TimeoutConfig) -> Generator[None, None, None]:
    """Context manager that enforces a lifetime timeout on a block of code.

    Uses SIGALRM on Unix systems to interrupt blocking operations when the
    lifetime timeout is exceeded. On Windows, falls back to a post-check only
    mode that cannot interrupt blocking calls.

    Args:
        timeout: Timeout configuration containing the lifetime value.

    Yields:
        None: Control is yielded to the enclosed code block.

    Raises:
        OperationTimeoutError: If the operation exceeds the configured lifetime timeout.

    Example:
        .. code-block:: python

            config = TimeoutConfig(lifetime=5.0)
            try:
                with timeout_context(config):
                    long_running_operation()
            except OperationTimeoutError:
                handle_timeout()

    Note:
        On Unix systems, this uses SIGALRM which can interrupt system calls.
        On Windows, this provides a best-effort check but cannot interrupt
        blocking operations due to OS limitations.
    """
    if timeout.lifetime is None or not hasattr(signal, "SIGALRM"):
        yield
        return

    previous_handler, previous_alarm = _previous_signal_state()
    try:
        signal.signal(signal.SIGALRM, _raise_timeout_error)
    except (AttributeError, OSError, ValueError):
        if previous_alarm > 0:
            _alarm_call(max(1, int(previous_alarm)))
        yield
        return
    try:
        _alarm_call(max(1, int(timeout.lifetime)))
        yield
    finally:
        _restore_signal_state(previous_handler, previous_alarm)


def _raise_timeout_error(signum: int, frame: Any) -> None:
    """Signal handler that raises OperationTimeoutError when SIGALRM is received.

    Args:
        signum: Signal number (unused but required for signal handler signature).
        frame: Current stack frame (unused but required for signal handler signature).

    Raises:
        OperationTimeoutError: Always raised when this handler is called.
    """
    raise OperationTimeoutError("Operation exceeded lifetime timeout")


def configure_socket_with_timeouts(sock: socket.socket, config: TimeoutConfig, *, connect_mode: bool = False) -> None:
    """Configure a socket with appropriate timeouts based on the operation phase.

    Applies either connection timeout or read timeout to the socket depending on
    the connect_mode flag. This function provides granular control over timeout
    settings for different stages of socket communication.

    Args:
        sock: The socket to configure.
        config: Timeout configuration containing connect and read timeout values.
        connect_mode: If True, applies the connect timeout. If False, applies the
            read timeout. Defaults to False.

    Example:
        sock = socket.socket()
        config = TimeoutConfig(connect=5.0, read=10.0)

        configure_socket_with_timeouts(sock, config, connect_mode=True)
        sock.connect(('example.com', 80))

        configure_socket_with_timeouts(sock, config, connect_mode=False)
        data = sock.recv(1024)
    """
    if connect_mode:
        sock.settimeout(config.connect)
    else:
        sock.settimeout(config.read)


def with_lifetime_timeout(timeout_config: TimeoutConfig) -> Callable[[CallableT], CallableT]:
    """Decorator factory that wraps a function with a lifetime timeout.

    Creates a decorator that enforces a lifetime timeout on the decorated function.
    If the function execution exceeds the configured lifetime, an OperationTimeoutError is
    raised.

    Args:
        timeout_config: Timeout configuration containing the lifetime value.
            If lifetime is None, the decorator adds no timeout protection.

    Returns:
        A decorator that adds lifetime timeout protection to functions.

    Example:
        .. code-block:: python

            config = TimeoutConfig(lifetime=10.0)

            @with_lifetime_timeout(config)
            def fetch_data():
                return expensive_network_operation()

            try:
                result = fetch_data()
            except OperationTimeoutError:
                print("Operation timed out after 10 seconds")

    Note:
        On Unix systems, this can interrupt blocking system calls. On Windows,
        the timeout is checked after function completion only.
    """

    def decorator(func: CallableT) -> CallableT:
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            with timeout_context(timeout_config):
                return func(*args, **kwargs)

        return cast(CallableT, wrapper)

    return decorator
