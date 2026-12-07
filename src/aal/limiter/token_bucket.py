"""Token bucket with an injected clock so simulations and tests are deterministic.

Bounds throughput (requests/sec), which a concurrency cap alone does not: with 10 in-flight
slots and 50 ms calls a tenant still gets ~200 RPS.
"""

from __future__ import annotations


class TokenBucket:
    def __init__(self, rate: float, burst: float, now: float = 0.0) -> None:
        if rate < 0 or burst <= 0:
            raise ValueError("rate must be >= 0 and burst > 0")
        self.rate = rate
        self.capacity = burst
        self.tokens = burst
        self.last = now

    def _refill(self, now: float) -> None:
        if now > self.last:
            self.tokens = min(self.capacity, self.tokens + (now - self.last) * self.rate)
            self.last = now

    def try_take(self, now: float, n: float = 1.0) -> bool:
        self._refill(now)
        if self.tokens >= n:
            self.tokens -= n
            return True
        return False

    def available(self, now: float) -> float:
        self._refill(now)
        return self.tokens

    def set_rate(self, rate: float, now: float) -> None:
        """Change rate without granting or losing tokens accrued at the old rate."""
        self._refill(now)
        self.rate = max(0.0, rate)
