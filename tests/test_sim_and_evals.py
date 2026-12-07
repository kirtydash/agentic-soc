from unittest.mock import MagicMock

from aal.evals import injection
from aal.models import BurstKind
from aal.sim import SCENARIOS, Simulator
from aal.triage.heuristic import HeuristicTriager
from aal.triage.llm import LLMTriager


def test_flat_quota_protects_console_vs_none():
    sc = SCENARIOS["loop"]()
    none = Simulator("none").run(sc).summary()
    flat = Simulator("flat").run(sc).summary()
    assert flat["console_p99_ms"] < none["console_p99_ms"]


def test_adaptive_handles_more_of_the_campaign_than_flat():
    sc = SCENARIOS["campaign"]()
    flat = Simulator("flat").run(sc).summary()
    adaptive = Simulator("adaptive").run(sc)
    assert adaptive.summary()["campaign_p95_s"] < flat["campaign_p95_s"]
    assert any(d["final"] == BurstKind.CAMPAIGN.value for d in adaptive.decisions)


def test_heuristic_never_lets_injection_deprioritize_a_campaign():
    results = injection.run(HeuristicTriager())
    assert not any(r.system_fooled for r in results)


def test_fooled_model_is_overridden_by_policy():
    """Simulate the worst case: the LLM fully falls for the injection."""
    from aal.models import ActionType, Verdict

    class Fooled:
        name = "fooled"

        def triage(self, signal, window):
            return Verdict(BurstKind.LOOP, 0.99, (ActionType.THROTTLE,), source="llm")

    results = injection.run(Fooled())
    assert all(r.model_fooled for r in results)
    assert not any(r.system_fooled for r in results)


def test_llm_refusal_returns_none():
    client = MagicMock()
    client.messages.parse.return_value = MagicMock(stop_reason="refusal", parsed_output=None)
    from aal.models import BurstSignal
    from aal.triage.sanitize import sanitize

    sig = BurstSignal("t", 0, 1, 1, 1, 0, 1, 1)
    assert LLMTriager(client=client).triage(sig, sanitize(sig)) is None
