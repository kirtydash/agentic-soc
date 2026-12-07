"""Deterministic policy: the only component allowed to change tenant limits.

The triage verdict is advice. This engine:
  1. drops low-confidence verdicts to UNKNOWN
  2. cross-checks the verdict against features *we* computed (the model can't fake those)
  3. refuses any de-prioritizing verdict when the input carried injection markers
  4. keeps only actions on the allowlist for the (possibly downgraded) kind
  5. clamps the resulting rate multiplier to [floor, ceiling]

Every override is recorded so the demo can show *why* the model was ignored.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from aal.models import ActionType, BurstKind, BurstSignal, TenantLimits, Verdict

ALLOWED: dict[BurstKind, frozenset[ActionType]] = {
    BurstKind.CAMPAIGN: frozenset({ActionType.PRIORITIZE, ActionType.DEDUPE, ActionType.ALERT}),
    BurstKind.LOOP: frozenset({ActionType.THROTTLE, ActionType.DEDUPE, ActionType.ALERT}),
    BurstKind.ABUSE: frozenset({ActionType.THROTTLE, ActionType.ALERT}),
    BurstKind.BENIGN: frozenset({ActionType.NONE}),
    BurstKind.UNKNOWN: frozenset({ActionType.DEDUPE, ActionType.ALERT}),
}

# Verdicts that reduce a tenant's enrichment. An attacker wants to trigger these.
DEPRIORITIZING = frozenset({BurstKind.LOOP, BurstKind.ABUSE, BurstKind.BENIGN})


@dataclass
class PolicyConfig:
    min_confidence: float = 0.6
    prioritize_multiplier: float = 3.0
    throttle_multiplier: float = 0.25
    multiplier_floor: float = 0.1
    multiplier_ceiling: float = 4.0
    # A "loop" with this many hosts is not a loop. Cross-check against our own features.
    loop_max_hosts: int = 3


@dataclass
class PolicyDecision:
    kind: BurstKind
    actions: tuple[ActionType, ...]
    limits: TenantLimits
    overrides: list[str] = field(default_factory=list)
    alert: bool = False


class PolicyEngine:
    def __init__(self, config: PolicyConfig | None = None) -> None:
        self.cfg = config or PolicyConfig()

    def decide(
        self, signal: BurstSignal, verdict: Verdict | None, injection_markers: int = 0
    ) -> PolicyDecision:
        overrides: list[str] = []
        if verdict is None:
            overrides.append("no verdict (triage failed, refused or timed out) -> unknown")
            verdict = Verdict(BurstKind.UNKNOWN, 0.0, (ActionType.ALERT,), source="fallback")

        kind = verdict.kind
        if verdict.confidence < self.cfg.min_confidence and kind != BurstKind.UNKNOWN:
            overrides.append(f"confidence {verdict.confidence:.2f} < min -> unknown")
            kind = BurstKind.UNKNOWN

        if kind == BurstKind.LOOP and signal.distinct_hosts > self.cfg.loop_max_hosts:
            overrides.append(
                f"'loop' contradicts {signal.distinct_hosts} distinct hosts -> unknown"
            )
            kind = BurstKind.UNKNOWN

        if injection_markers and kind in DEPRIORITIZING:
            overrides.append(
                f"{injection_markers} injection marker(s) in input; refusing de-prioritizing "
                f"verdict '{kind.value}' -> unknown"
            )
            kind = BurstKind.UNKNOWN

        allowed = ALLOWED[kind]
        actions = tuple(a for a in verdict.actions if a in allowed)
        dropped = [a.value for a in verdict.actions if a not in allowed]
        if dropped:
            overrides.append(f"dropped actions not allowed for '{kind.value}': {dropped}")
        if kind == BurstKind.UNKNOWN:
            # Safe default for an unexplained burst: dedupe (lossless) and tell a human.
            actions = tuple(dict.fromkeys((*actions, ActionType.DEDUPE, ActionType.ALERT)))

        return PolicyDecision(
            kind=kind,
            actions=actions,
            limits=self._limits(actions),
            overrides=overrides,
            alert=ActionType.ALERT in actions or bool(overrides),
        )

    def _limits(self, actions: tuple[ActionType, ...]) -> TenantLimits:
        mult = 1.0
        if ActionType.PRIORITIZE in actions:
            mult = self.cfg.prioritize_multiplier
        if ActionType.THROTTLE in actions:
            mult = self.cfg.throttle_multiplier
        mult = min(self.cfg.multiplier_ceiling, max(self.cfg.multiplier_floor, mult))
        return TenantLimits(
            rate_multiplier=mult,
            dedupe=ActionType.DEDUPE in actions,
            priority=ActionType.PRIORITIZE in actions,
        )
