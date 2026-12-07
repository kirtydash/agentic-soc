"""Hybrid filter: per-event-type Isolation Forests + learned indicator novelty.

Design decisions, each one measured on the synthetic data (see docs/filter-notes.md):

1. Warm-up before training. Rarity and "new on this host" features need history; computed
   against empty state, the model learns "everything is new" as normal.
2. Indicator novelty next to the forest. Isolation Forest only learns from features that vary
   in normal data. The most security-relevant signals are binary indicators that are ~always 0
   on a normal day (process new on host, encoded command, LOLBin, RDP), so the forest ignores
   them. Each active indicator is weighted by its surprise in training, -log(frequency).
3. One forest and threshold per event type. Logons, process starts and network connections
   have different feature semantics; a single forest treats the sparse logon cluster as one
   near-tied anomaly blob sitting on the threshold, and small drift floods the alerts.
4. Strict ">" threshold, so tied scores don't all pass together.

Everything is learned from attack-free baseline days; nothing is tuned to the synthetic attacks.
`target_pass_rate` sets the LLM's token budget: at 0.5%, ~1 in 200 events reaches an agent.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

import numpy as np
from sklearn.ensemble import IsolationForest

from aal.filter.features import FEATURE_NAMES, FeatureExtractor
from aal.gen.schema import LogEvent

_IDX = {n: i for i, n in enumerate(FEATURE_NAMES)}
INDICATORS = ("new_proc_on_host", "encoded", "lolbin", "off_hours", "new_user_on_host", "rdp")
UNSEEN_TYPE_SCORE = 10.0
_GLOBAL = "__all__"  # key used when per_type is off


def _indicators(X: np.ndarray) -> np.ndarray:
    cols = [X[:, _IDX[n]] > 0 for n in INDICATORS[:-1]]
    cols.append(X[:, _IDX["remote_logon"]] >= 2.0)  # "rdp" is derived
    return np.stack(cols, axis=1).astype(float)


@dataclass
class FilterConfig:
    target_pass_rate: float = 0.005
    n_estimators: int = 200
    batch_size: int = 2_000
    seed: int = 7
    novelty_weight: float = 0.15  # relative to forest scores (~0.35-0.75)
    min_type_samples: int = 30  # fewer training rows than this: treat the type as unseen
    # Ablation knob. "hybrid" is the real filter; the others isolate one half of it.
    #   forest      density model only, no indicator novelty
    #   indicators  indicator novelty only, no density model
    mode: str = "hybrid"
    # One model and threshold per event type (3) vs a single global pair. Ablation knob.
    per_type: bool = True


@dataclass(frozen=True)
class Scored:
    event: LogEvent
    score: float
    passed: bool
    reasons: tuple[str, ...]


class HybridFilter:
    def __init__(self, config: FilterConfig | None = None) -> None:
        self.cfg = config or FilterConfig()
        self.features = FeatureExtractor()
        self.forests: dict[str, IsolationForest] = {}
        self.thresholds: dict[str, float] = {}
        self.surprise = np.zeros(len(INDICATORS))

    # ----------------------------------------------------------------- training
    def fit(self, train: Iterable[LogEvent], warmup: Iterable[LogEvent] = ()) -> HybridFilter:
        """Warm online state on `warmup` (no training), then train and calibrate on `train`."""
        for e in warmup:
            self.features.update(e.without_label())
        types, rows = [], []
        for e in train:
            clean = e.without_label()
            rows.append(self.features.extract_and_update(clean))
            types.append(clean.event_type)
        if not rows:
            raise ValueError("no training events")
        X = np.array(rows)
        types_arr = np.array(types)

        counts = _indicators(X).sum(axis=0)
        self.surprise = -np.log((counts + 1) / (len(X) + 2)) / np.log(len(X) + 2)

        groups = np.unique(types_arr) if self.cfg.per_type else np.array([_GLOBAL])
        for t in groups:
            Xt = X if t == _GLOBAL else X[types_arr == t]
            if len(Xt) < self.cfg.min_type_samples:
                continue
            forest = IsolationForest(
                n_estimators=self.cfg.n_estimators, contamination="auto",
                random_state=self.cfg.seed,
            ).fit(Xt)
            self.forests[str(t)] = forest
            self.thresholds[str(t)] = float(
                np.quantile(self._score_type(str(t), Xt), 1 - self.cfg.target_pass_rate)
            )
        return self

    # ------------------------------------------------------------------ scoring
    def _score_type(self, event_type: str, X: np.ndarray) -> np.ndarray:
        novelty = self.cfg.novelty_weight * (_indicators(X) @ self.surprise)
        if self.cfg.mode == "indicators":
            return novelty
        if self.cfg.mode == "forest":
            novelty = np.zeros(len(X))
        forest = self.forests.get(event_type if self.cfg.per_type else _GLOBAL)
        if forest is None:
            return UNSEEN_TYPE_SCORE + novelty
        return -forest.score_samples(X) + novelty

    def run(self, stream: Iterable[LogEvent]) -> Iterator[Scored]:
        if not self.thresholds:
            raise RuntimeError("call fit() first")
        batch: list[LogEvent] = []
        rows: list[list[float]] = []
        for e in stream:
            rows.append(self.features.extract_and_update(e.without_label()))
            batch.append(e)
            if len(batch) >= self.cfg.batch_size:
                yield from self._flush(batch, rows)
                batch, rows = [], []
        if batch:
            yield from self._flush(batch, rows)

    def _flush(self, batch: list[LogEvent], rows: list[list[float]]) -> Iterator[Scored]:
        X = np.array(rows)
        groups: dict[str, list[int]] = defaultdict(list)
        for i, e in enumerate(batch):
            groups[e.event_type].append(i)
        scores = np.empty(len(batch))
        for t, idx in groups.items():
            scores[idx] = self._score_type(t, X[idx])
        for e, x, s in zip(batch, X, scores, strict=True):
            key = e.event_type if self.cfg.per_type else _GLOBAL
            passed = bool(s > self.thresholds.get(key, -np.inf))
            yield Scored(e, float(s), passed, self._reasons(e, x) if passed else ())

    def _reasons(self, e: LogEvent, x: np.ndarray) -> tuple[str, ...]:
        """Human-readable signals, for the agent and the demo."""
        r = []
        if self.cfg.per_type and e.event_type not in self.forests:
            r.append("event type unseen in baseline")
        checks = (
            ("encoded", 0, "encoded command"),
            ("lolbin", 0, "lolbin"),
            ("new_proc_on_host", 0, "process new on host"),
            ("new_user_on_host", 0, "user new on host"),
            ("pair_rarity", 8, "rare parent-child"),
            ("dest_rarity", 8, "rare destination"),
            ("bytes_out_log", 18, "large outbound transfer"),
            ("off_hours", 0, "off hours"),
        )
        r += [label for name, floor, label in checks if x[_IDX[name]] > floor]
        if x[_IDX["remote_logon"]] >= 2:
            r.append("RDP logon")
        return tuple(r)
