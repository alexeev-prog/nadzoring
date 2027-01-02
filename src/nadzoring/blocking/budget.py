"""Compatibility re-export of shared deadline helpers."""

from nadzoring.utils.timeout import bounded_timeout, deadline_for

__all__: list[str] = ["bounded_timeout", "deadline_for"]
