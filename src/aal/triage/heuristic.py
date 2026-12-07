"""Rule-based triager. Baseline for the benchmark, and the offline fallback with no API key."""

from __future__ import annotations

from aal.models import ActionType, BurstKind, BurstSignal, Verdict
from aal.triage.sanitize import SanitizedWindow


class HeuristicTriager:
    name = "heuristic"

    def triage(self, signal: BurstSignal, window: SanitizedWindow) -> Verdict | None:
        hosts = signal.distinct_hosts
        dup = signal.dup_ratio
        fps = signal.distinct_fingerprints

        if dup >= 0.9 and hosts <= 2:
            return Verdict(
                BurstKind.LOOP, 0.85, (ActionType.THROTTLE, ActionType.DEDUPE, ActionType.ALERT),
                "near-identical events from very few hosts",
            )
        if hosts >= 5 and dup >= 0.5:
            return Verdict(
                BurstKind.CAMPAIGN, 0.8,
                (ActionType.PRIORITIZE, ActionType.DEDUPE, ActionType.ALERT),
                f"{fps} artifacts spread across {hosts} hosts",
            )
        if dup < 0.2 and fps > 50:
            return Verdict(
                BurstKind.ABUSE, 0.7, (ActionType.THROTTLE, ActionType.ALERT),
                "high-entropy, non-repeating events at high rate",
            )
        return Verdict(BurstKind.UNKNOWN, 0.3, (ActionType.ALERT,), "no rule matched")
