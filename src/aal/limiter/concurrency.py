"""Per-key in-flight cap.

Design rules carried over from production lessons:
  * acquire never blocks a worker thread; callers get a fast False and retry later
  * release can never drive a count negative (double release is a no-op, not a corruption)
  * bookkeeping can't fail an acquire after the permit is taken
"""

from __future__ import annotations

from collections import defaultdict


class ConcurrencyLimiter:
    def __init__(self, max_in_flight: int) -> None:
        if max_in_flight <= 0:
            raise ValueError("max_in_flight must be > 0")
        self.max_in_flight = max_in_flight
        self._in_flight: dict[str, int] = defaultdict(int)
        self.peak: dict[str, int] = defaultdict(int)

    def try_acquire(self, key: str) -> bool:
        if self._in_flight[key] >= self.max_in_flight:
            return False
        self._in_flight[key] += 1
        self.peak[key] = max(self.peak[key], self._in_flight[key])
        return True

    def release(self, key: str) -> None:
        if self._in_flight.get(key, 0) > 0:
            self._in_flight[key] -= 1

    def in_flight(self, key: str) -> int:
        return self._in_flight.get(key, 0)
