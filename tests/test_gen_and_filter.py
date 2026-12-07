import itertools
from collections import defaultdict
from dataclasses import replace

import pytest

from aal.filter import FilterConfig, HybridFilter
from aal.filter.features import FeatureExtractor
from aal.filter.report import evaluate
from aal.gen import GenConfig, LogEvent, day_of, generate

SMALL = GenConfig(workstations=12, seed=11)


@pytest.fixture(scope="module")
def events():
    return generate(SMALL)


def split(events):
    warm = [e for e in events if day_of(e.ts) == 0]
    train = [e for e in events if day_of(e.ts) == 1]
    rest = [e for e in events if day_of(e.ts) >= 2]
    return warm, train, rest


@pytest.fixture(scope="module")
def filtered(events):
    warm, train, rest = split(events)
    return list(HybridFilter().fit(train, warmup=warm).run(rest))


class TestGenerator:
    def test_deterministic(self):
        a = generate(SMALL)
        b = generate(SMALL)
        assert [e.to_json() for e in a[:500]] == [e.to_json() for e in b[:500]]

    def test_sorted_with_unique_ids(self, events):
        assert all(a.ts <= b.ts for a, b in itertools.pairwise(events))
        assert len({e.id for e in events}) == len(events)

    def test_baseline_days_are_attack_free(self, events):
        assert not [e for e in events if day_of(e.ts) < 2 and e.label.kind in ("attack", "injection")]

    def test_each_attack_spans_several_days_and_stages(self, events):
        days, stages = defaultdict(set), defaultdict(set)
        for e in events:
            if e.label.kind == "attack":
                days[e.label.attack_id].add(day_of(e.ts))
                stages[e.label.attack_id].add(e.label.stage)
        assert len(days) == 3
        for aid in days:
            assert len(days[aid]) >= 3, aid
            assert len(stages[aid]) >= 3, aid

    def test_json_roundtrip(self, events):
        e = next(e for e in events if e.label.kind == "attack")
        assert LogEvent.from_json(e.to_json()) == e
        assert LogEvent.from_json(e.to_json()).label == e.label

    def test_rejects_too_few_days(self):
        with pytest.raises(ValueError):
            generate(GenConfig(days=3, baseline_days=2))


class TestFilter:
    def test_never_reads_labels(self, events):
        """Same scores with and without ground truth attached."""
        warm, train, rest = split(events)
        rest = rest[:20_000]
        cfg = FilterConfig()
        with_labels = [s.score for s in HybridFilter(cfg).fit(train, warm).run(rest)]
        stripped = [replace(e, label=None) for e in rest]
        no_labels = [s.score for s in HybridFilter(cfg).fit(train, warm).run(stripped)]
        assert with_labels == no_labels

    def test_cuts_volume_keeps_most_stages_few_false_positives(self, filtered):
        r = evaluate(filtered)
        # Small config: attacks and the patch window are fixed-size, benign volume is halved, so
        # the pass ratio is higher than the full run's 99.7%. The benign FP rate is the invariant.
        assert r["reduction_pct"] >= 98.0
        assert r["stage_recall_pct"] >= 50.0
        assert r["benign"]["pass_rate_pct"] < 0.5

    def test_unseen_event_type_scores_rarer_than_common_one(self):
        fx = FeatureExtractor()
        common = LogEvent(0, "t", "h", "u", "network_conn", dest_ip="1.1.1.1")
        for _ in range(500):
            fx.update(common)
        unseen = LogEvent(1, "t", "h", "u", "registry_set")
        assert fx.extract(unseen)[-1] > fx.extract(common)[-1]

    def test_fit_needs_training_events(self):
        with pytest.raises(ValueError):
            HybridFilter().fit([])
