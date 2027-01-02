"""Shared runtime state and timeout resolution for MCP tools."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from nadzoring.config import NadzoringConfig, load_config
from nadzoring.mcp.validation import TimedInput
from nadzoring.utils.timeout import TimeoutConfig
from nadzoring.web.logs import default_log_path
from nadzoring.web.tokens import tokens_path


@dataclass(frozen=True)
class ToolRuntime:
    """Configuration shared by all MCP tool invocations.

    Attributes:
        config: Resolved Nadzoring configuration.
        allow_mutating: Whether mutating tools are exposed.
        tokens_file: API token store used for HTTP bearer authentication.
    """

    config: NadzoringConfig
    allow_mutating: bool = False
    tokens_file: Path | None = None

    @classmethod
    def from_config(
        cls,
        config: NadzoringConfig | None = None,
        *,
        allow_mutating: bool | None = None,
        tokens_file: Path | None = None,
    ) -> ToolRuntime:
        """Build runtime from configuration with explicit overrides.

        Args:
            config: Optional configuration; defaults to :func:`load_config`.
            allow_mutating: Optional override for mutating tool exposure.
            tokens_file: Optional token store path override.

        Returns:
            Immutable runtime shared by MCP tool invocations.
        """
        resolved = config or load_config()
        effective_mutating = resolved.mcp_allow_mutating if allow_mutating is None else allow_mutating
        log_file = resolved.web_log_file or default_log_path()
        return cls(
            config=resolved,
            allow_mutating=effective_mutating,
            tokens_file=tokens_file or tokens_path(log_file),
        )


def _phase_timeout(value: float | None, fallback: float, generic: float | None) -> float:
    """Resolve a phase timeout using CLI precedence rules."""
    if value is None:
        if generic is None:
            return fallback
        return generic
    return value


def timeout_from_input(args: TimedInput, config: NadzoringConfig) -> TimeoutConfig:
    """Resolve a :class:`TimeoutConfig` from tool input and configuration.

    Args:
        args: Tool input carrying optional timeout overrides.
        config: Resolved Nadzoring configuration defaults.

    Returns:
        Phase-aware timeout configuration for the tool invocation.
    """
    lifetime = config.timeout if args.timeout is None else args.timeout
    return TimeoutConfig(
        connect=_phase_timeout(args.connect_timeout, config.connect_timeout, args.timeout),
        read=_phase_timeout(args.read_timeout, config.read_timeout, args.timeout),
        lifetime=lifetime,
    )
