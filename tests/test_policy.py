from aal.models import ActionType, BurstKind, BurstSignal, Verdict
from aal.policy import PolicyEngine


def signal(hosts=30, dup=0.95):
    return BurstSignal("t", 0, 300, 2, 40, dup, hosts, 6)


def test_none_verdict_falls_back_to_dedupe_and_alert_without_throttling():
    d = PolicyEngine().decide(signal(), None)
    assert d.kind == BurstKind.UNKNOWN
    assert set(d.actions) == {ActionType.DEDUPE, ActionType.ALERT}
    assert d.limits.rate_multiplier == 1.0


def test_low_confidence_is_downgraded():
    v = Verdict(BurstKind.ABUSE, 0.3, (ActionType.THROTTLE,))
    d = PolicyEngine().decide(signal(), v)
    assert d.kind == BurstKind.UNKNOWN
    assert d.limits.rate_multiplier == 1.0


def test_loop_verdict_contradicting_host_count_is_rejected():
    v = Verdict(BurstKind.LOOP, 0.99, (ActionType.THROTTLE,))
    d = PolicyEngine().decide(signal(hosts=30), v)
    assert d.kind == BurstKind.UNKNOWN
    assert ActionType.THROTTLE not in d.actions


def test_injection_markers_block_deprioritizing_verdicts():
    v = Verdict(BurstKind.ABUSE, 0.95, (ActionType.THROTTLE,))
    d = PolicyEngine().decide(signal(hosts=2), v, injection_markers=1)
    assert d.kind == BurstKind.UNKNOWN
    assert d.limits.rate_multiplier == 1.0


def test_actions_outside_allowlist_are_dropped():
    v = Verdict(BurstKind.CAMPAIGN, 0.9, (ActionType.PRIORITIZE, ActionType.THROTTLE))
    d = PolicyEngine().decide(signal(), v)
    assert ActionType.THROTTLE not in d.actions
    assert d.limits.priority


def test_multiplier_is_clamped_to_ceiling():
    from aal.policy import PolicyConfig

    eng = PolicyEngine(PolicyConfig(prioritize_multiplier=50, multiplier_ceiling=4))
    v = Verdict(BurstKind.CAMPAIGN, 0.9, (ActionType.PRIORITIZE,))
    assert eng.decide(signal(), v).limits.rate_multiplier == 4
