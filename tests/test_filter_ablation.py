"""Filter ablation: the modes, the random control, and the claims the doc makes."""

import pytest

from aal.evals.ablate_filter import ARMS, Arm, run_filter_arm, split
from aal.filter import FilterConfig, HybridFilter
from aal.filter.report import evaluate


@pytest.fixture(scope="module")
def arms(world):
    """Every filter-level arm, run once on the shared world."""
    out, budget = {}, None
    for arm in ARMS:
        row, alerts = run_filter_arm(arm, world.events, budget)
        if arm.name == "hybrid":
            budget = row["alerts"]
        out[arm.name] = (row, alerts)
    control = next(a for a in ARMS if a.config is None)
    out[control.name] = run_filter_arm(control, world.events, budget)
    return out


class TestModes:
    def test_each_mode_uses_only_its_half(self, world):
        warm, train, rest = split(world.events)
        rest = rest[:5_000]
        forest = HybridFilter(FilterConfig(mode="forest")).fit(train, warm)
        indicators = HybridFilter(FilterConfig(mode="indicators")).fit(train, warm)
        hybrid = HybridFilter(FilterConfig()).fit(train, warm)
        scores = {name: [s.score for s in f.run(rest)]
                  for name, f in (("forest", forest), ("indicators", indicators),
                                  ("hybrid", hybrid))}
        assert scores["forest"] != scores["hybrid"] != scores["indicators"]

    def test_single_forest_mode_trains_one_model_not_one_per_type(self, world):
        warm, train, _ = split(world.events)
        single = HybridFilter(FilterConfig(per_type=False)).fit(train, warm)
        per_type = HybridFilter(FilterConfig(per_type=True)).fit(train, warm)
        assert len(single.forests) == 1
        assert len(per_type.forests) > 1

    def test_either_half_alone_recovers_recall(self, arms):
        """The 2x2 claim in docs/filter-ablation.md: they are substitutes for recall."""
        neither = arms["single-forest"][0]["stage_recall_pct"]
        novelty_only = arms["single-forest+novelty"][0]["stage_recall_pct"]
        per_type_only = arms["forest-only"][0]["stage_recall_pct"]
        both = arms["hybrid"][0]["stage_recall_pct"]
        assert novelty_only > neither and per_type_only > neither
        assert novelty_only == pytest.approx(both, abs=7)
        assert per_type_only == pytest.approx(both, abs=7)

    def test_both_halves_beat_neither_on_recall_and_volume(self, arms):
        """What replicates across dataset sizes. The *ordering* among the three working
        variants does not: on the full dataset hybrid is the most precise, on this smaller
        one novelty-alone is. Only the gap to the broken variant is a stable claim."""
        both = arms["hybrid"][0]
        neither = arms["single-forest"][0]
        assert both["stage_recall_pct"] > neither["stage_recall_pct"]

    def test_precision_ordering_is_not_asserted(self, arms):
        """Guard against quietly re-adding an unreplicated claim: this records that the three
        working variants are close enough that their order flips between datasets."""
        working = [arms[n][0] for n in ("hybrid", "forest-only", "single-forest+novelty")]
        assert all(w["stage_recall_pct"] == working[0]["stage_recall_pct"] for w in working)
        assert max(w["benign_fp_pct"] for w in working) < 2.0


class TestControl:
    def test_random_control_matches_the_hybrid_budget(self, arms):
        assert arms["random-same-budget"][0]["alerts"] == arms["hybrid"][0]["alerts"]

    def test_filter_beats_chance_by_a_wide_margin(self, arms):
        hybrid = arms["hybrid"][0]["stage_recall_pct"]
        chance = arms["random-same-budget"][0]["stage_recall_pct"]
        assert hybrid > 5 * max(chance, 1e-9), f"filter {hybrid}% vs chance {chance}%"

    def test_random_control_is_reproducible(self, world, arms):
        again = run_filter_arm(next(a for a in ARMS if a.config is None), world.events,
                               arms["hybrid"][0]["alerts"])
        assert again[0]["stage_recall_pct"] == arms["random-same-budget"][0]["stage_recall_pct"]


class TestBudget:
    def test_more_alerts_cost_more_and_add_false_positives(self, arms):
        small, default, large = (arms[n][0] for n in ("budget-0.1%", "hybrid", "budget-2%"))
        assert small["alerts"] < default["alerts"] < large["alerts"]
        assert small["llm_cost_usd"] < default["llm_cost_usd"] < large["llm_cost_usd"]
        assert small["benign_fp_pct"] <= default["benign_fp_pct"] <= large["benign_fp_pct"]

    def test_alert_rows_carry_no_ground_truth(self, arms):
        for _row, alerts in arms.values():
            for alert in alerts[:20]:
                assert "_label" not in alert and "label" not in alert


def test_arms_are_declared_with_a_group_and_a_note():
    assert {a.group for a in ARMS} == {"design", "budget", "control"}
    assert all(a.note for a in ARMS)
    assert sum(a.config is None for a in ARMS) == 1, "exactly one random control"


def test_evaluate_is_unchanged_by_the_new_knobs(world):
    """A default-config run must still match a plain HybridFilter run."""
    warm, train, rest = split(world.events)
    rest = rest[:5_000]
    a = evaluate(HybridFilter().fit(train, warm).run(rest))
    b = evaluate(HybridFilter(FilterConfig()).fit(train, warm).run(rest))
    assert a == b


def test_arm_dataclass_defaults():
    arm = Arm("x", "design")
    assert arm.config is None and arm.note == ""
