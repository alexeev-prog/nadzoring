"""Tests for blocking probe parallelism and deadline budgets."""

from __future__ import annotations

from time import perf_counter
from typing import Any, cast

from nadzoring.blocking import budget, parallel
from nadzoring.utils import timeout as timeout_utils
from nadzoring.utils.timeout import TimeoutConfig


def test_parallel_map_empty_single_and_parallel_order():
    """parallel_map handles empty/single inputs and preserves order in threads."""
    calls: list[int] = []
    assert parallel.parallel_map(lambda value: calls.append(value) or value, []) == []
    assert calls == []
    assert parallel.parallel_map(lambda value: value * 2, [3]) == [6]
    result = parallel.parallel_map(lambda value: value * value, [3, 1, 2])
    assert result == [9, 1, 4]


def test_parallel_map_caps_worker_count():
    """max_workers is bounded by the number of items and at least one."""
    result = parallel.parallel_map(lambda value: value + 1, [1, 2, 3], max_workers=0)
    assert result == [2, 3, 4]


def test_deadline_for_and_bounded_timeout_clip_values():
    """Deadline helpers clip phase timeouts and enforce a minimum floor."""
    config = TimeoutConfig(connect=5, read=10, lifetime=30)
    deadline = budget.deadline_for(config)
    assert deadline > perf_counter()
    clipped = budget.bounded_timeout(config, deadline)
    assert clipped.connect <= 5
    assert clipped.read <= 10
    assert clipped.lifetime <= 30

    expired = budget.bounded_timeout(config, deadline - 100)
    assert expired.connect == timeout_utils._MIN_TIMEOUT_SECONDS
    assert expired.read == timeout_utils._MIN_TIMEOUT_SECONDS
    assert expired.lifetime == timeout_utils._MIN_TIMEOUT_SECONDS


def test_budget_helpers_accept_unlimited_lifetime():
    """Unlimited lifetime configurations are returned unchanged."""
    config = TimeoutConfig(connect=5, read=10, lifetime=cast(Any, None))
    deadline = budget.deadline_for(config)
    assert deadline == float("inf")
    assert budget.bounded_timeout(config, deadline) is config


def test_run_parallel_clips_config_for_multi_item_batches():
    """Budget-aware parallel calls pass a clipped config to each worker."""
    from nadzoring.utils import parallel as shared_parallel

    config = TimeoutConfig(connect=5, read=10, lifetime=10)
    seen: list[float] = []

    def worker(item: int, timeout: TimeoutConfig) -> int:
        seen.append(timeout.lifetime)
        return item * 2

    assert shared_parallel.run_parallel(worker, [1, 2], config) == [2, 4]
    assert len(seen) == 2
    assert all(0 < lifetime <= 10 for lifetime in seen)
    assert shared_parallel.run_parallel(worker, [3], config) == [6]
    assert shared_parallel.run_parallel(worker, [], config) == []
    assert shared_parallel.parallel_map(lambda value: value, []) == []
