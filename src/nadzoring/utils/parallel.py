"""Ordered bounded parallelism and budget-aware execution for independent tasks."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from functools import partial

from nadzoring.utils.timeout import TimeoutConfig, bounded_timeout, deadline_for

MAX_PARALLEL_WORKERS: int = 4


def parallel_map[ItemT, ResultT](
    func: Callable[[ItemT], ResultT],
    items: Sequence[ItemT],
    *,
    max_workers: int = MAX_PARALLEL_WORKERS,
) -> list[ResultT]:
    """Apply *func* to *items* concurrently while preserving input order.

    Args:
        func: Callable applied to each item.
        items: Input values; tasks must be independent and individually bounded.
        max_workers: Maximum number of worker threads.

    Returns:
        Results in the same order as *items*.
    """
    if not items:
        return []
    if len(items) == 1:
        return [func(items[0])]
    workers = max(1, min(max_workers, len(items)))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        return list(executor.map(func, items))


def _bounded_task[ItemT, ResultT](
    func: Callable[[ItemT, TimeoutConfig], ResultT],
    timeout_config: TimeoutConfig,
    deadline: float,
    item: ItemT,
) -> ResultT:
    """Execute one item with the remaining batch budget."""
    return func(item, bounded_timeout(timeout_config, deadline))


def run_parallel[ItemT, ResultT](
    func: Callable[[ItemT, TimeoutConfig], ResultT],
    items: Sequence[ItemT],
    timeout_config: TimeoutConfig,
    *,
    max_workers: int = MAX_PARALLEL_WORKERS,
) -> list[ResultT]:
    """Run independent tasks in parallel with one shared lifetime budget.

    Each task receives a timeout configuration clipped to the remaining call
    budget, so queued work cannot multiply the configured lifetime timeout.

    Args:
        func: Callable receiving one item and its clipped timeout config.
        items: Tasks to execute concurrently.
        timeout_config: Shared lifetime timeout for the whole batch.
        max_workers: Maximum number of worker threads.

    Returns:
        Results in the same order as *items*.
    """
    if len(items) == 1:
        return [func(items[0], timeout_config)]
    deadline = deadline_for(timeout_config)
    runner = partial(_bounded_task, func, timeout_config, deadline)
    return parallel_map(runner, items, max_workers=max_workers)
