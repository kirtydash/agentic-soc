import pytest

from aal.limiter import ConcurrencyLimiter, TokenBucket


class TestTokenBucket:
    def test_allows_burst_then_blocks(self):
        b = TokenBucket(rate=10, burst=5, now=0)
        assert all(b.try_take(0) for _ in range(5))
        assert not b.try_take(0)

    def test_refills_at_rate(self):
        b = TokenBucket(rate=10, burst=5, now=0)
        for _ in range(5):
            b.try_take(0)
        assert b.try_take(0.1)  # 1 token after 100ms
        assert not b.try_take(0.1)

    def test_never_exceeds_capacity(self):
        b = TokenBucket(rate=10, burst=5, now=0)
        assert b.available(1000) == 5

    def test_set_rate_keeps_accrued_tokens(self):
        b = TokenBucket(rate=10, burst=100, now=0)
        b.tokens = 0
        b.set_rate(1, now=1.0)  # accrued 10 at the old rate
        assert b.available(1.0) == pytest.approx(10)

    def test_rejects_bad_config(self):
        with pytest.raises(ValueError):
            TokenBucket(rate=-1, burst=1)


class TestConcurrencyLimiter:
    def test_caps_in_flight(self):
        c = ConcurrencyLimiter(2)
        assert c.try_acquire("a") and c.try_acquire("a")
        assert not c.try_acquire("a")
        assert c.try_acquire("b")  # other tenants unaffected

    def test_double_release_is_noop(self):
        c = ConcurrencyLimiter(1)
        c.try_acquire("a")
        c.release("a")
        c.release("a")
        assert c.in_flight("a") == 0
        assert c.try_acquire("a")
        assert not c.try_acquire("a")
