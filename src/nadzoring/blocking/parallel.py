"""Compatibility re-export of shared parallel helpers."""

from nadzoring.utils.parallel import MAX_PARALLEL_WORKERS, parallel_map

MAX_PROBE_WORKERS: int = MAX_PARALLEL_WORKERS

__all__: list[str] = ["MAX_PROBE_WORKERS", "parallel_map"]
