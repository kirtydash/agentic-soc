"""Per-tenant LLM token budget, built on the same token bucket that rate-limits enrichment.

The noisy-neighbour problem returns at the agent tier: one tenant under a big attack could
consume the whole model budget and starve investigations for everyone else. Each tenant gets
a bucket; a model call is allowed only while the tenant's bucket is positive, and actual usage
is charged after the call (it can go negative, which blocks further calls until refill).
"""

from __future__ import annotations

import time
from collections.abc import Callable

from aal.limiter.token_bucket import TokenBucket


class TenantTokenBudget:
    def __init__(self, tokens_per_tenant: float, refill_per_s: float = 0.0,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.capacity = tokens_per_tenant
        self.refill = refill_per_s
        self.clock = clock
        self._b: dict[str, TokenBucket] = {}
        self.spent: dict[str, int] = {}

    def _bucket(self, tenant: str) -> TokenBucket:
        if tenant not in self._b:
            self._b[tenant] = TokenBucket(self.refill, self.capacity, self.clock())
        return self._b[tenant]

    def allow(self, tenant: str) -> bool:
        return self._bucket(tenant).available(self.clock()) > 0

    def charge(self, tenant: str, tokens: int) -> None:
        b = self._bucket(tenant)
        b.available(self.clock())  # refill up to now
        b.tokens -= tokens  # may go negative: blocks the next call
        self.spent[tenant] = self.spent.get(tenant, 0) + tokens

    def remaining(self, tenant: str) -> float:
        return self._bucket(tenant).available(self.clock())
