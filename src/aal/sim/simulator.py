"""Discrete-time simulation of a shared management API.

The API has fixed capacity (req/s). Two traffic classes compete for it:
  * console: interactive, latency-sensitive, constant arrival rate
  * enrichment: one API call per threat event (the amplifier)

Strategies:
  none          single FIFO for everything (today's failure mode)
  flat          console priority class + fixed per-tenant token buckets
  adaptive      flat + detector + heuristic triage + policy (dedupe/prioritize/throttle)
  adaptive-llm  adaptive, with LLMTriager instead of the heuristic
"""

from __future__ import annotations

import math
from collections import defaultdict, deque
from dataclasses import dataclass, field

from aal.cluster.campaign import CampaignDeduper
from aal.detect.anomaly import AnomalyDetector
from aal.limiter.token_bucket import TokenBucket
from aal.models import BurstKind, TenantLimits, ThreatEvent
from aal.policy.engine import PolicyEngine
from aal.triage.base import Triager
from aal.triage.heuristic import HeuristicTriager
from aal.triage.sanitize import sanitize

STRATEGIES = ("none", "flat", "adaptive", "adaptive-llm")


@dataclass
class SimConfig:
    dt: float = 0.1
    api_capacity_rps: float = 600.0
    tenant_rate: float = 20.0
    tenant_burst: float = 40.0
    max_queue: int = 20_000
    limit_hold_s: float = 60.0


@dataclass
class SimResult:
    scenario: str
    strategy: str
    console_wait_ms: list[float] = field(default_factory=list)
    latency_by_kind: dict[str, list[float]] = field(default_factory=lambda: defaultdict(list))
    total_by_kind: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    dropped_by_kind: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    api_calls: int = 0
    merged: int = 0
    decisions: list[dict] = field(default_factory=list)
    triage_calls: int = 0

    @staticmethod
    def pct(values: list[float], p: float) -> float:
        if not values:
            return float("nan")
        s = sorted(values)
        return s[min(len(s) - 1, math.ceil(p / 100 * len(s)) - 1)]

    def summary(self) -> dict:
        out = {
            "scenario": self.scenario,
            "strategy": self.strategy,
            "console_p99_ms": round(self.pct(self.console_wait_ms, 99), 1),
            "api_calls": self.api_calls,
            "merged": self.merged,
            "triage_calls": self.triage_calls,
        }
        for kind, total in sorted(self.total_by_kind.items()):
            done = len(self.latency_by_kind.get(kind, []))
            out[f"{kind}_handled_pct"] = round(100 * done / total, 1) if total else None
            out[f"{kind}_p95_s"] = round(self.pct(self.latency_by_kind.get(kind, []), 95), 2)
        return out


class Simulator:
    def __init__(
        self,
        strategy: str,
        config: SimConfig | None = None,
        triager: Triager | None = None,
        policy: PolicyEngine | None = None,
    ) -> None:
        if strategy not in STRATEGIES:
            raise ValueError(f"unknown strategy {strategy!r}; pick one of {STRATEGIES}")
        if strategy == "adaptive-llm" and triager is None:
            raise ValueError("adaptive-llm needs an LLMTriager")
        self.strategy = strategy
        self.cfg = config or SimConfig()
        self.triager = triager or HeuristicTriager()
        self.policy = policy or PolicyEngine()

    def run(self, scenario) -> SimResult:
        cfg = self.cfg
        res = SimResult(scenario=scenario.name, strategy=self.strategy)
        adaptive = self.strategy.startswith("adaptive")
        detector = AnomalyDetector() if adaptive else None
        deduper = CampaignDeduper()

        shared: deque = deque()  # strategy=none: (kind, arrival, event|None)
        console_q: deque[float] = deque()
        tenant_q: dict[str, deque[ThreatEvent]] = defaultdict(deque)
        buckets: dict[str, TokenBucket] = {}
        limits: dict[str, tuple[TenantLimits, float]] = {}

        events = scenario.events
        idx, t, rr = 0, 0.0, 0
        console_acc = 0.0
        horizon = scenario.duration_s + 30.0  # drain time after arrivals stop

        while t < horizon:
            t_next = t + cfg.dt
            # --- arrivals
            if t < scenario.duration_s:
                console_acc += scenario.console_rps * cfg.dt
                while console_acc >= 1.0:
                    console_acc -= 1.0
                    (shared.append(("console", t, None)) if self.strategy == "none"
                     else console_q.append(t))
            while idx < len(events) and events[idx].ts < t_next:
                ev = events[idx]
                idx += 1
                kind = (ev.ground_truth or BurstKind.UNKNOWN).value
                res.total_by_kind[kind] += 1
                if self.strategy == "none":
                    if len(shared) >= cfg.max_queue:
                        res.dropped_by_kind[kind] += 1
                    else:
                        shared.append(("enrich", ev.ts, ev))
                    continue
                q = tenant_q[ev.tenant_id]
                if len(q) >= cfg.max_queue:
                    res.dropped_by_kind[kind] += 1
                else:
                    q.append(ev)
                if detector is not None:
                    signal = detector.observe(ev)
                    if signal is not None:
                        self._apply(signal, limits, buckets, res, t)

            # --- service (completes at the end of the tick)
            now = t_next
            capacity = cfg.api_capacity_rps * cfg.dt
            if self.strategy == "none":
                while capacity >= 1 and shared:
                    kind, arrival, ev = shared.popleft()
                    capacity -= 1
                    res.api_calls += 1
                    if kind == "console":
                        res.console_wait_ms.append((now - arrival) * 1000)
                    else:
                        res.latency_by_kind[(ev.ground_truth or BurstKind.UNKNOWN).value].append(
                            now - arrival
                        )
            else:
                while capacity >= 1 and console_q:  # console priority class
                    res.console_wait_ms.append((now - console_q.popleft()) * 1000)
                    capacity -= 1
                    res.api_calls += 1
                capacity = self._serve_enrichment(
                    now, capacity, tenant_q, buckets, limits, deduper, res, rr
                )
                rr += 1
            t = t_next
        return res

    # ------------------------------------------------------------------ helpers
    def _bucket(self, tenant, buckets, limits, t) -> tuple[TokenBucket, TenantLimits]:
        lim, expires = limits.get(tenant, (TenantLimits(), math.inf))
        if t >= expires:
            lim = TenantLimits()
            limits.pop(tenant, None)
        b = buckets.get(tenant)
        if b is None:
            b = buckets[tenant] = TokenBucket(self.cfg.tenant_rate, self.cfg.tenant_burst, t)
        b.set_rate(self.cfg.tenant_rate * lim.rate_multiplier, t)
        b.capacity = self.cfg.tenant_burst * lim.rate_multiplier
        return b, lim

    def _serve_enrichment(self, t, capacity, tenant_q, buckets, limits, deduper, res, rr):
        tenants = [k for k, q in tenant_q.items() if q]
        if not tenants:
            return capacity
        start = rr % len(tenants)
        ordered = tenants[start:] + tenants[:start]
        ordered.sort(key=lambda k: not limits.get(k, (TenantLimits(), 0))[0].priority)
        for tenant in ordered:
            q = tenant_q[tenant]
            bucket, lim = self._bucket(tenant, buckets, limits, t)
            while q:
                ev = q[0]
                kind = (ev.ground_truth or BurstKind.UNKNOWN).value
                if lim.dedupe and deduper.is_duplicate(ev):
                    q.popleft()
                    res.merged += 1
                    res.latency_by_kind[kind].append(t - ev.ts)
                    continue
                if capacity < 1 or not bucket.try_take(t):
                    break
                q.popleft()
                capacity -= 1
                res.api_calls += 1
                deduper.mark_enriched(ev)
                res.latency_by_kind[kind].append(t - ev.ts)
        return capacity

    def _apply(self, signal, limits, buckets, res, t) -> None:
        window = sanitize(signal)
        verdict = self.triager.triage(signal, window)
        res.triage_calls = getattr(self.triager, "calls", res.triage_calls + 1)
        decision = self.policy.decide(signal, verdict, window.injection_markers)
        limits[signal.tenant_id] = (decision.limits, t + self.cfg.limit_hold_s)
        res.decisions.append(
            {
                "t": round(t, 1),
                "tenant": signal.tenant_id,
                "suggested": verdict.kind.value if verdict else None,
                "final": decision.kind.value,
                "actions": [a.value for a in decision.actions],
                "multiplier": decision.limits.rate_multiplier,
                "injection_markers": window.injection_markers,
                "overrides": decision.overrides,
            }
        )
