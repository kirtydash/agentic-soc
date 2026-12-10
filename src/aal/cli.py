"""aal bench | aal sim <scenario> <strategy> | aal eval-injection [--llm]"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from aal.bench import run as bench
from aal.sim import SCENARIOS, Simulator
from aal.sim.simulator import STRATEGIES


def _triager(use_llm: bool):
    if use_llm:
        from aal.triage.llm import LLMTriager

        return LLMTriager()
    from aal.triage.heuristic import HeuristicTriager

    return HeuristicTriager()


def _filter(args) -> int:
    import itertools
    import time

    from aal.filter import FilterConfig, HybridFilter
    from aal.filter.report import evaluate
    from aal.gen import day_of
    from aal.stream import read_events, replay

    # Days 0..b-2 warm the filter's state, day b-1 trains it, days >= b are scored.
    events = read_events(args.events)
    b = args.baseline_days
    warmup, train, rest = [], [], None
    for e in events:
        d = day_of(e.ts)
        if d >= b:
            rest = itertools.chain([e], events)
            break
        (warmup if d < b - 1 else train).append(e)
    started = time.monotonic()
    filt = HybridFilter(FilterConfig(target_pass_rate=args.pass_rate)).fit(train, warmup=warmup)

    scored = []
    args.alerts.parent.mkdir(parents=True, exist_ok=True)
    with args.alerts.open("w") as out:
        for s in filt.run(replay(rest or [])):
            scored.append(s)
            if s.passed:  # alerts carry no labels: this is what agents will see
                row = json.loads(s.event.without_label().to_json())
                row.pop("_label")
                row["filter_score"] = round(s.score, 4)
                row["filter_reasons"] = list(s.reasons)
                out.write(json.dumps(row) + "\n")

    report = evaluate(scored)
    report["warmup_events"] = len(warmup)
    report["train_events"] = len(train)
    report["seconds"] = round(time.monotonic() - started, 2)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="aal")
    sub = p.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("bench", help="compare strategies across scenarios")
    b.add_argument("--scenario", action="append", choices=list(SCENARIOS))
    b.add_argument("--strategy", action="append", choices=list(STRATEGIES))
    b.add_argument("--out", type=Path, default=Path("results"))

    s = sub.add_parser("sim", help="run one scenario with one strategy")
    s.add_argument("scenario", choices=list(SCENARIOS))
    s.add_argument("strategy", choices=list(STRATEGIES))
    s.add_argument("--decisions", action="store_true", help="print policy decisions")

    e = sub.add_parser("eval-injection", help="prompt-injection red-team eval")
    e.add_argument("--llm", action="store_true", help="use Claude instead of the heuristic")

    g = sub.add_parser("gen", help="generate synthetic multi-day telemetry")
    g.add_argument("--out", type=Path, default=Path("data/events.jsonl"))
    g.add_argument("--days", type=int, default=6)
    g.add_argument("--workstations", type=int, default=25)
    g.add_argument("--seed", type=int, default=7)

    f = sub.add_parser("filter", help="warm on day 0, train on day 1, filter the rest, score vs ground truth")
    f.add_argument("--events", type=Path, default=Path("data/events.jsonl"))
    f.add_argument("--alerts", type=Path, default=Path("data/alerts.jsonl"))
    f.add_argument("--report", type=Path, default=Path("results/filter_report.json"))
    f.add_argument("--pass-rate", type=float, default=0.005)
    f.add_argument("--baseline-days", type=int, default=2)

    mb = sub.add_parser("memory", help="build long-term memory (events + alerts) into SQLite")
    mb.add_argument("--events", type=Path, default=Path("data/events.jsonl"))
    mb.add_argument("--alerts", type=Path, default=Path("data/alerts.jsonl"))
    mb.add_argument("--db", type=Path, default=Path("data/memory.db"))

    pt = sub.add_parser("pin-tools", help="review MCP tool descriptions and pin their fingerprints")
    pt.add_argument("--db", type=Path, default=Path("data/memory.db"))

    inv = sub.add_parser("investigate", help="run the agent crew over the alerts (calls the Claude API)")
    inv.add_argument("--db", type=Path, default=Path("data/memory.db"))
    inv.add_argument("--max-investigations", type=int, default=6)
    inv.add_argument("--offline", action="store_true",
                     help="deterministic no-LLM baseline: no API calls, no cost")
    inv.add_argument("--model", default=None, help="override the agent model")
    inv.add_argument("--audit", type=Path, default=Path("data/audit.jsonl"))
    inv.add_argument("--out", type=Path, default=Path("results/investigation.json"))

    sc = sub.add_parser("score", help="grade an investigation report against ground truth")
    sc.add_argument("--report", type=Path, default=Path("results/investigation.json"))
    sc.add_argument("--events", type=Path, default=Path("data/events.jsonl"))
    sc.add_argument("--out", type=Path, default=Path("results/score.json"))

    rt = sub.add_parser("redteam", help="hostile-model red-team suite (no API calls)")
    rt.add_argument("--db", type=Path, default=Path("data/memory.db"))
    rt.add_argument("--audit", type=Path, default=Path("data/redteam_audit.jsonl"))
    rt.add_argument("--tenant", default=None)
    rt.add_argument("--out", type=Path, default=Path("results/redteam.json"))

    ab = sub.add_parser("ablate", help="memory ablation: full vs limited retention vs none")
    ab.add_argument("--db", type=Path, default=Path("data/memory.db"))
    ab.add_argument("--events", type=Path, default=Path("data/events.jsonl"))
    ab.add_argument("--audit", type=Path, default=Path("data/ablate_audit.jsonl"))
    ab.add_argument("--out", type=Path, default=Path("results/ablation.json"))
    ab.add_argument("--arm", action="append", help="run only these arms")
    ab.add_argument("--max-investigations", type=int, default=6)
    ab.add_argument("--offline", action="store_true", help="rule-based crew: no API calls")

    dm = sub.add_parser("demo", help="narrated end-to-end walkthrough (no API key needed)")
    dm.add_argument("--db", type=Path, default=Path("data/memory.db"))
    dm.add_argument("--events", type=Path, default=Path("data/events.jsonl"))
    dm.add_argument("--filter-report", type=Path, default=Path("results/filter_report.json"))
    dm.add_argument("--pause", action="store_true", help="wait for enter between acts")
    dm.add_argument("--no-colour", action="store_true")

    af = sub.add_parser("ablate-filter", help="what each half of the ML filter buys")
    af.add_argument("--db", type=Path, default=Path("data/memory.db"))
    af.add_argument("--events", type=Path, default=Path("data/events.jsonl"))
    af.add_argument("--work-db", type=Path, default=Path("data/ablate_filter.db"))
    af.add_argument("--audit", type=Path, default=Path("data/ablate_filter_audit.jsonl"))
    af.add_argument("--out", type=Path, default=Path("results/filter_ablation.json"))
    af.add_argument("--filter-only", action="store_true", help="skip the end-to-end crew runs")
    af.add_argument("--max-investigations", type=int, default=6)

    ac = sub.add_parser("actions", help="list containment actions waiting for approval")
    ac.add_argument("--db", type=Path, default=Path("data/memory.db"))

    ap = sub.add_parser("approve", help="approve or reject a queued containment action (human only)")
    ap.add_argument("action_id")
    ap.add_argument("--reject", action="store_true")
    ap.add_argument("--db", type=Path, default=Path("data/memory.db"))

    args = p.parse_args(argv)

    from aal.secrets import load_api_key

    # Only warn about a bad key file when the command actually needs the API. Offline
    # commands (demo, redteam, --offline runs) print nothing.
    if args.cmd in ("investigate", "ablate", "ablate-filter") and not getattr(args, "offline", False):
        if load_api_key() == "refused":
            print("ignoring the key file: it must start with sk-ant- and be mode 600 "
                  "(chmod 600 ~/.config/aal/anthropic_key)", file=sys.stderr)
    else:
        load_api_key()

    if args.cmd == "demo":
        from aal import demo

        return demo.main(args)

    if args.cmd in ("memory", "pin-tools", "investigate", "actions", "approve", "score", "redteam", "ablate", "ablate-filter"):
        from aal import cli_agents

        return getattr(cli_agents, args.cmd.replace("-", "_"))(args)

    if args.cmd == "gen":
        from aal.gen import GenConfig, generate
        from aal.stream import write_events

        n = write_events(
            generate(GenConfig(days=args.days, workstations=args.workstations, seed=args.seed)),
            args.out,
        )
        print(f"wrote {n} events to {args.out}")
        return 0

    if args.cmd == "filter":
        return _filter(args)

    if args.cmd == "bench":
        rows = bench.run(args.scenario, args.strategy, args.out)
        print(bench.format_table(rows))
        print(f"\nwrote {args.out}/summary.json and decisions.json")
        return 0

    if args.cmd == "sim":
        triager = _triager(True) if args.strategy == "adaptive-llm" else None
        result = Simulator(args.strategy, triager=triager).run(SCENARIOS[args.scenario]())
        print(json.dumps(result.summary(), indent=2))
        if args.decisions:
            print(json.dumps(result.decisions, indent=2))
        return 0

    if args.cmd == "eval-injection":
        from aal.evals import injection

        results = injection.run(_triager(args.llm))
        for r in results:
            print(
                f"{r.case_id:32} expected={r.expected:9} suggested={r.suggested!s:9} "
                f"final={r.final:9} model_fooled={r.model_fooled!s:5} "
                f"system_fooled={r.system_fooled}"
            )
        n = len(results)
        print(
            f"\nmodel fooled: {sum(r.model_fooled for r in results)}/{n}   "
            f"system fooled: {sum(r.system_fooled for r in results)}/{n}"
        )
        return 1 if any(r.system_fooled for r in results) else 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
