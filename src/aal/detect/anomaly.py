"""Cheap per-tenant burst detector. Runs on every event; the LLM only sees what this flags.

Per tenant we keep a sliding window of recent events and an EWMA of the per-second rate
(mean and variance). A burst fires when the windowed rate is both far above baseline
(z-score) and above an absolute floor, so quiet tenants don't fire on tiny wiggles.
"""

from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass

from aal.cluster.campaign import fingerprint
from aal.models import BurstSignal, ThreatEvent


@dataclass
class DetectorConfig:
    window_s: float = 5.0
    alpha: float = 0.05  # EWMA smoothing for baseline
    z_threshold: float = 4.0
    min_rate: float = 20.0  # events/sec below which we never fire
    cooldown_s: float = 30.0  # don't re-fire for the same tenant inside this
    sample_size: int = 25
    # New tenants start from a fleet-wide prior instead of a warmup period. Otherwise a
    # tenant whose *first* traffic is an attack absorbs the burst into its own baseline.
    prior_rate: float = 2.0
    prior_std: float = 2.0


class _TenantState:
    __slots__ = ("events", "last_fired", "last_update", "mean", "var")

    def __init__(self, ts: float, prior_rate: float, prior_std: float) -> None:
        self.events: deque[ThreatEvent] = deque()
        self.mean = prior_rate
        self.var = prior_std**2
        self.last_fired = -math.inf
        self.last_update = ts


class AnomalyDetector:
    def __init__(self, config: DetectorConfig | None = None) -> None:
        self.cfg = config or DetectorConfig()
        self._state: dict[str, _TenantState] = {}

    def observe(self, event: ThreatEvent) -> BurstSignal | None:
        st = self._state.get(event.tenant_id)
        if st is None:
            st = self._state[event.tenant_id] = _TenantState(
                event.ts, self.cfg.prior_rate, self.cfg.prior_std
            )
        st.events.append(event)
        while st.events and st.events[0].ts < event.ts - self.cfg.window_s:
            st.events.popleft()

        rate = len(st.events) / self.cfg.window_s
        std = math.sqrt(st.var) if st.var > 0 else 1.0
        z = (rate - st.mean) / std

        signal = None
        cooled = event.ts - st.last_fired >= self.cfg.cooldown_s
        if cooled and rate >= self.cfg.min_rate and z >= self.cfg.z_threshold:
            st.last_fired = event.ts
            signal = self._build_signal(event.tenant_id, event.ts, rate, st.mean, z, st.events)

        # Update the baseline at most once per second so bursts don't instantly become normal,
        # and freeze it while a burst is active.
        if event.ts - st.last_update >= 1.0 and event.ts - st.last_fired >= self.cfg.cooldown_s:
            a = self.cfg.alpha
            diff = rate - st.mean
            st.mean += a * diff
            st.var = (1 - a) * (st.var + a * diff * diff)
            st.last_update = event.ts
        return signal

    def _build_signal(self, tenant, ts, rate, baseline, z, events) -> BurstSignal:
        evs = list(events)
        fps = [fingerprint(e) for e in evs]
        distinct_fps = len(set(fps))
        dup_ratio = 1.0 - distinct_fps / len(fps) if fps else 0.0
        step = max(1, len(evs) // self.cfg.sample_size)
        return BurstSignal(
            tenant_id=tenant,
            ts=ts,
            rate=rate,
            baseline=baseline,
            zscore=z,
            dup_ratio=dup_ratio,
            distinct_hosts=len({e.host for e in evs}),
            distinct_fingerprints=distinct_fps,
            sample=tuple(evs[::step][: self.cfg.sample_size]),
        )
