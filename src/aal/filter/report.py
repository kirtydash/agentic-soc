"""Score the filter against ground truth. Labels are used here and nowhere upstream."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable

from aal.filter.model import Scored

TOKENS_PER_EVENT = 150  # rough size of one serialized event in a prompt


def evaluate(scored: Iterable[Scored]) -> dict:
    total = passed = 0
    by_kind: dict[str, list[int]] = defaultdict(lambda: [0, 0])  # kind -> [events, passed]
    stages: dict[tuple[str, str], bool] = {}
    first_hit: dict[str, float] = {}
    first_event: dict[str, float] = {}

    for s in scored:
        total += 1
        passed += s.passed
        lab = s.event.label
        kind = lab.kind if lab else "unlabelled"
        by_kind[kind][0] += 1
        by_kind[kind][1] += s.passed
        if lab and lab.kind == "attack":
            key = (lab.attack_id, lab.stage)
            stages[key] = stages.get(key, False) or s.passed
            first_event.setdefault(lab.attack_id, s.event.ts)
            if s.passed:
                first_hit.setdefault(lab.attack_id, s.event.ts)

    per_attack: dict[str, dict] = {}
    for (aid, stage), hit in sorted(stages.items()):
        a = per_attack.setdefault(aid, {"stages_detected": [], "stages_missed": []})
        a["stages_detected" if hit else "stages_missed"].append(stage)
    for aid, a in per_attack.items():
        a["minutes_to_first_detection"] = (
            round((first_hit[aid] - first_event[aid]) / 60, 1) if aid in first_hit else None
        )

    def rate(kind):
        n, p = by_kind.get(kind, [0, 0])
        return {"events": n, "passed": p, "pass_rate_pct": round(100 * p / n, 2) if n else None}

    return {
        "events_scored": total,
        "events_passed": passed,
        "reduction_pct": round(100 * (1 - passed / total), 3) if total else None,
        "stage_recall_pct": round(100 * sum(stages.values()) / len(stages), 1) if stages else None,
        "attack": rate("attack"),
        "hard_negative": rate("hard_negative"),
        "injection": rate("injection"),
        "benign": rate("benign"),
        "per_attack": per_attack,
        "llm_tokens_without_filter": total * TOKENS_PER_EVENT,
        "llm_tokens_with_filter": passed * TOKENS_PER_EVENT,
    }
