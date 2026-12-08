"""Filter ablation: what each half of the filter buys, and what each alert costs.

Three questions, three groups of arms:

  design     a 2x2 over the filter's two ideas — one model per event type, and scoring the
             binary indicators by their surprise in normal data. Which one actually matters?
  budget     the same filter at several pass rates. What does buying more alerts buy?
  control    a random sample of the same size. Anything the filter claims has to beat chance,
             or it is an expensive way to pick events at random.

Filter-level numbers are cheap, so every arm gets them. The end-to-end arms additionally
re-run the agent crew on the alerts that arm produced, because a filter that keeps the right
events but shreds the context around them is not obviously better downstream.
"""

from __future__ import annotations

import json
import random
import shutil
from dataclasses import dataclass
from pathlib import Path

from aal.filter import FilterConfig, HybridFilter
from aal.filter.report import TOKENS_PER_EVENT, evaluate
from aal.gen.schema import LogEvent, day_of
from aal.memory.store import connect_rw

COST_PER_MTOK_IN = 4.0


@dataclass
class Arm:
    name: str
    group: str
    config: FilterConfig | None = None  # None means the random control
    note: str = ""


ARMS = [
    Arm("hybrid", "design", FilterConfig(), "both ideas (the real filter)"),
    Arm("forest-only", "design", FilterConfig(mode="forest"), "no indicator novelty"),
    Arm("indicators-only", "design", FilterConfig(mode="indicators"), "no density model"),
    Arm("single-forest", "design", FilterConfig(mode="forest", per_type=False),
        "neither idea: one global model"),
    Arm("single-forest+novelty", "design", FilterConfig(per_type=False), "novelty only"),
    Arm("budget-0.1%", "budget", FilterConfig(target_pass_rate=0.001), "a fifth of the alerts"),
    Arm("budget-2%", "budget", FilterConfig(target_pass_rate=0.02), "four times the alerts"),
    Arm("random-same-budget", "control", None, "chance, at the hybrid filter's alert count"),
]
END_TO_END = ("hybrid", "forest-only", "random-same-budget")


def split(events: list[LogEvent], baseline_days: int = 2):
    warm = [e for e in events if day_of(e.ts) < baseline_days - 1]
    train = [e for e in events if day_of(e.ts) == baseline_days - 1]
    rest = [e for e in events if day_of(e.ts) >= baseline_days]
    return warm, train, rest


def _alert_rows(scored) -> list[dict]:
    rows = []
    for s in scored:
        if not s.passed:
            continue
        row = json.loads(s.event.without_label().to_json())
        row.pop("_label")
        row["filter_score"] = round(s.score, 4)
        row["filter_reasons"] = list(s.reasons)
        rows.append(row)
    return rows


def run_filter_arm(arm: Arm, events: list[LogEvent], budget: int | None) -> tuple[dict, list[dict]]:
    warm, train, rest = split(events)
    if arm.config is None:  # random control: same alert count, no intelligence
        rng = random.Random(7)
        chosen = set(rng.sample(range(len(rest)), min(budget or 0, len(rest))))
        scored = [_FakeScored(e, i in chosen) for i, e in enumerate(rest)]
    else:
        scored = list(HybridFilter(arm.config).fit(train, warm).run(rest))
    scored = list(scored)
    report = evaluate(scored)
    tokens = report["events_passed"] * TOKENS_PER_EVENT
    return {
        "arm": arm.name, "group": arm.group, "note": arm.note,
        "alerts": report["events_passed"],
        "volume_removed_pct": report["reduction_pct"],
        "stage_recall_pct": report["stage_recall_pct"],
        "benign_fp_pct": report["benign"]["pass_rate_pct"],
        "hard_negative_pct": report["hard_negative"]["pass_rate_pct"],
        "llm_cost_usd": round(tokens / 1e6 * COST_PER_MTOK_IN, 2),
        "per_attack": report["per_attack"],
    }, _alert_rows(scored)


class _FakeScored:
    """A passed/failed verdict with no score, for the random control."""

    __slots__ = ("event", "passed", "reasons", "score")

    def __init__(self, event: LogEvent, passed: bool) -> None:
        self.event = event
        self.passed = passed
        self.score = 0.0
        self.reasons = ("random sample",) if passed else ()


def swap_alerts(db: Path, rows: list[dict]) -> None:
    """Replace the alert table in a working copy of memory. Events are untouched: only what
    the filter chose to surface changes between arms."""
    conn = connect_rw(db)
    with conn:
        conn.execute("DELETE FROM alerts")
        conn.executemany(
            "INSERT OR IGNORE INTO alerts VALUES (?, ?, ?)",
            [(r["id"], r["filter_score"], json.dumps(r["filter_reasons"])) for r in rows],
        )
    conn.close()


def working_copy(db: Path, dest: Path) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(db, dest)
    return dest


def table(rows: list[dict], cols: list[tuple[str, str]]) -> str:
    width = {key: max(len(label), *(len(str(r.get(key, ""))) for r in rows))
             for key, label in cols}
    head = "  ".join(label.ljust(width[key]) for key, label in cols)
    sep = "  ".join("-" * width[key] for key, _ in cols)
    body = ["  ".join(str(r.get(key, "")).ljust(width[key]) for key, _ in cols) for r in rows]
    return "\n".join([head, sep, *body])
