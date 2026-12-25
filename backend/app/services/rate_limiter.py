"""Bounded in-process sliding-window counters.

This implementation is intentionally simple and deterministic for a single gateway
process. For multi-replica deployments, replace the backend with Redis so limits
and blocked-burst state are shared. The dashboard documents this limitation.
"""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict, deque


class SlidingWindowCounter:
    MAX_WINDOW_SECONDS = 300
    MAX_KEYS = 10_000

    def __init__(self) -> None:
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._decisions: dict[str, deque[tuple[float, str]]] = defaultdict(deque)
        self._auth_failures: dict[str, deque[float]] = defaultdict(deque)
        self._lock = asyncio.Lock()

    async def record_request(self, client_key: str, tool_key: str) -> None:
        now = time.monotonic()
        async with self._lock:
            self._prune_locked(self._events[client_key], now, self.MAX_WINDOW_SECONDS)
            self._events[client_key].append(now)
            self._prune_locked(self._events[tool_key], now, self.MAX_WINDOW_SECONDS)
            self._events[tool_key].append(now)
            if len(self._events) > self.MAX_KEYS:
                self._evict_oldest_locked(self._events)

    async def count(self, key: str, window_seconds: int) -> int:
        now = time.monotonic()
        window = max(1, min(window_seconds, self.MAX_WINDOW_SECONDS))
        async with self._lock:
            queue = self._events.get(key)
            if not queue:
                return 0
            self._prune_locked(queue, now, window)
            return len(queue)

    async def record_decision(self, client_key: str, decision: str) -> None:
        now = time.monotonic()
        async with self._lock:
            queue = self._decisions[client_key]
            self._prune_decision_locked(queue, now, 60)
            queue.append((now, decision))
            if len(self._decisions) > self.MAX_KEYS:
                self._evict_oldest_decision_locked(self._decisions)

    async def count_blocked(self, client_key: str, window_seconds: int = 60) -> int:
        now = time.monotonic()
        window = max(1, min(window_seconds, self.MAX_WINDOW_SECONDS))
        async with self._lock:
            queue = self._decisions.get(client_key)
            if not queue:
                return 0
            self._prune_decision_locked(queue, now, window)
            return sum(1 for _, decision in queue if decision == "block")

    async def record_auth_failure(self, source: str) -> int:
        now = time.monotonic()
        async with self._lock:
            queue = self._auth_failures[source]
            self._prune_locked(queue, now, 60)
            queue.append(now)
            return len(queue)

    async def auth_failure_count(self, source: str) -> int:
        now = time.monotonic()
        async with self._lock:
            queue = self._auth_failures.get(source)
            if not queue:
                return 0
            self._prune_locked(queue, now, 60)
            return len(queue)

    async def clear_all(self) -> None:
        async with self._lock:
            self._events.clear()
            self._decisions.clear()
            self._auth_failures.clear()

    def _prune_locked(self, queue: deque[float], now: float, window: int) -> None:
        cutoff = now - window
        while queue and queue[0] < cutoff:
            queue.popleft()

    def _prune_decision_locked(self, queue: deque[tuple[float, str]], now: float, window: int) -> None:
        cutoff = now - window
        while queue and queue[0][0] < cutoff:
            queue.popleft()

    @staticmethod
    def _evict_oldest_locked(mapping: dict[str, deque]) -> None:
        oldest = min(mapping, key=lambda key: mapping[key][-1] if mapping[key] else 0)
        mapping.pop(oldest, None)

    @staticmethod
    def _evict_oldest_decision_locked(mapping: dict[str, deque[tuple[float, str]]]) -> None:
        oldest = min(mapping, key=lambda key: mapping[key][-1][0] if mapping[key] else 0)
        mapping.pop(oldest, None)
