"""Run every (scenario, strategy) pair and print the comparison table. This is the headline slide."""

from __future__ import annotations

import json
from pathlib import Path

from aal.sim import SCENARIOS, Simulator
from aal.sim.simulator import STRATEGIES

COLUMNS = [
    "scenario", "strategy", "console_p99_ms", "api_calls", "merged", "triage_calls",
    "campaign_handled_pct", "campaign_p95_s", "loop_handled_pct", "abuse_handled_pct",
    "benign_p95_s",
]
# console_p99_ms has a floor of one tick (SimConfig.dt = 100 ms): 100 means "served next tick".


def run(scenarios=None, strategies=None, out_dir: Path | None = None) -> list[dict]:
    scenarios = scenarios or list(SCENARIOS)
    strategies = strategies or [s for s in STRATEGIES if s != "adaptive-llm"]
    rows, decisions = [], {}
    llm = None
    for name in scenarios:
        scenario = SCENARIOS[name]()
        for strategy in strategies:
            triager = None
            if strategy == "adaptive-llm":
                from aal.triage.llm import LLMTriager

                llm = llm or LLMTriager()
                triager = llm
            result = Simulator(strategy, triager=triager).run(scenario)
            rows.append(result.summary())
            decisions[f"{name}/{strategy}"] = result.decisions
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "summary.json").write_text(json.dumps(rows, indent=2))
        (out_dir / "decisions.json").write_text(json.dumps(decisions, indent=2))
    return rows


def format_table(rows: list[dict]) -> str:
    cols = [c for c in COLUMNS if any(c in r for r in rows)]
    widths = {c: max(len(c), *(len(str(r.get(c, ""))) for r in rows)) for c in cols}
    line = "  ".join(c.ljust(widths[c]) for c in cols)
    sep = "  ".join("-" * widths[c] for c in cols)
    body = ["  ".join(str(r.get(c, "")).ljust(widths[c]) for c in cols) for r in rows]
    return "\n".join([line, sep, *body])
