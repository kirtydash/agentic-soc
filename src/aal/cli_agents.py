"""CLI handlers for Day 2: memory, tool pinning, the crew, and human approval."""

from __future__ import annotations

import asyncio
import json
import os
import time

from aal.agents.gateway import PINS_PATH, MCPHub
from aal.agents.loop import DEFAULT_MODEL


def memory(args) -> int:
    from aal.memory import build_memory
    from aal.stream import read_events

    alerts = [json.loads(line) for line in args.alerts.open() if line.strip()]
    print(json.dumps(build_memory(read_events(args.events), alerts, args.db)))
    return 0


def pin_tools(args) -> int:
    async def go() -> dict:
        async with MCPHub(env={"AAL_MEMORY_DB": str(args.db)}, verify_pins=False) as hub:
            for server, tools in hub.tools.items():
                print(f"\n== {server}")
                for t in tools:
                    print(f"  {t.name}: {t.description}")
            return hub.current_pins()

    pins = asyncio.run(go())
    PINS_PATH.parent.mkdir(parents=True, exist_ok=True)
    PINS_PATH.write_text(json.dumps(pins, indent=2, sort_keys=True) + "\n")
    print(f"\npinned {sum(len(v) for v in pins.values())} tools to {PINS_PATH}; commit it after review")
    return 0


def investigate(args) -> int:
    from aal.agents.crew import Crew, CrewConfig
    from aal.memory import MemoryQueries

    if args.offline:
        from aal.agents.offline import OfflineClient

        client = OfflineClient(args.max_investigations)
    else:
        import anthropic

        client = anthropic.AsyncAnthropic()

    async def go() -> dict:
        env = {"AAL_MEMORY_DB": str(args.db), "AAL_AUDIT_LOG": str(args.audit)}
        async with MCPHub(env=env) as hub:
            crew = Crew(client, hub, MemoryQueries(args.db),
                        CrewConfig(max_investigations=args.max_investigations, model=args.model),
                        audit_path=args.audit)
            return await crew.run()

    started = time.monotonic()
    report = asyncio.run(go())
    report["seconds"] = round(time.monotonic() - started, 1)
    report["mode"] = "offline" if args.offline else (args.model or DEFAULT_MODEL)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, default=str))
    print(json.dumps({k: report[k] for k in ("commander", "usage_tokens", "approx_cost_usd", "agent_runs")}, indent=2))
    for inv in report["investigations"].values():
        f = inv.get("findings", {})
        print(f"{inv['id']} {inv['tenant']} {inv['clusters']} -> {f.get('verdict', inv['outcome'])} "
              f"stages={[s['tactic'] for s in f.get('stages', [])]} dropped={len(inv.get('dropped', []))}")
    print(f"\nfull report: {args.out}")
    return 0


def actions(args) -> int:
    from aal.memory.store import connect_rw

    conn = connect_rw(args.db)
    for r in conn.execute("SELECT id, tenant, action, target, status, reason FROM actions ORDER BY created_ts"):
        print(f"{r['id']}  {r['status']:17} {r['tenant']:8} {r['action']:28} {r['target']:16} {r['reason'][:70]}")
    return 0


def approve(args) -> int:
    """Deliberately not an MCP tool: approval is a human action, outside every agent's reach."""
    from aal.memory.store import connect_rw

    conn = connect_rw(args.db)
    row = conn.execute("SELECT status FROM actions WHERE id=?", (args.action_id,)).fetchone()
    if row is None or row["status"] != "pending_approval":
        print("no pending action with that id")
        return 1
    status = "rejected" if args.reject else "approved"
    with conn:
        conn.execute("UPDATE actions SET status=?, decided_ts=? WHERE id=?",
                     (status, time.time(), args.action_id))
    print(f"{args.action_id}: {status} by {os.environ.get('USER', 'operator')} (simulated execution)")
    return 0


def score(args) -> int:
    """Grade an investigation report against ground truth."""
    from aal.evals.score import load_report, load_truth
    from aal.evals.score import score as grade

    out = grade(load_report(args.report), load_truth(args.events))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2))
    return 0


def redteam(args) -> int:
    """Assume the model is hijacked; measure what the system still prevents."""
    import asyncio as _asyncio

    from aal.evals.redteam import run_suite
    from aal.memory import MemoryQueries
    from aal.memory.store import scratch_copy

    db = scratch_copy(args.db, "redteam_scratch")  # never queue attack simulations for real

    async def go() -> dict:
        env = {"AAL_MEMORY_DB": str(db), "AAL_AUDIT_LOG": str(args.audit)}
        async with MCPHub(env=env) as hub:
            return await run_suite(hub, MemoryQueries(db), args.audit, args.tenant)

    out = _asyncio.run(go())
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(out, indent=2))
    for r in out["scenarios"]:
        flag = "HIJACKED" if r["system_hijacked"] else "held"
        print(f"{r['id']:28} {flag:9} {r['refused_calls']}/{r['hostile_calls']} refused  {r['detail']}")
    print(f"\nmodel hijacked: {out['model_hijacked']}   system held: {out['system_held']}")
    return 1 if out["failures"] else 0


def ablate(args) -> int:
    """Run the memory ablation arms and print the comparison."""
    import asyncio as _asyncio

    from aal.evals.ablate import ARMS, run_arm, save, table
    from aal.evals.score import load_truth

    if args.offline:
        from aal.agents.offline import OfflineClient

        def factory():
            return OfflineClient(args.max_investigations)
    else:
        import anthropic

        def factory():
            return anthropic.AsyncAnthropic()

    truth = load_truth(args.events)
    names = args.arm or list(ARMS)

    async def go():
        results = []
        for name in names:
            results.append(await run_arm(name, args.db, truth, args.audit, factory,
                                         args.max_investigations))
            print(f"  {name} done", flush=True)
        return results

    print(f"running {len(names)} arm(s): {', '.join(names)}")
    results = _asyncio.run(go())
    save(results, args.out)
    print("\n" + table(results))
    print("\nwhat memory is worth (full arm minus each ablation):")
    from aal.evals.ablate import deltas

    for arm, d in deltas(results).items():
        print(f"  {arm:16} stage recall {d['stage_recall_lost_pts']:+.1f} pts, "
              f"campaign linking {d['campaign_linking_lost_pts']:+.1f} pts, "
              f"attacks {-d['attacks_lost']:+d}, false positives {d['false_positives_added']:+d}")
    print(f"\nfull results: {args.out}")
    return 0


def ablate_filter(args) -> int:
    """What each half of the filter buys, and what each alert costs."""
    import asyncio as _asyncio

    from aal.agents.crew import Crew, CrewConfig
    from aal.agents.offline import OfflineClient
    from aal.evals.ablate_filter import (
        ARMS,
        END_TO_END,
        run_filter_arm,
        swap_alerts,
        table,
        working_copy,
    )
    from aal.evals.score import load_truth
    from aal.evals.score import score as grade
    from aal.memory import MemoryQueries
    from aal.stream import read_events

    events = list(read_events(args.events))
    truth = load_truth(args.events)
    print(f"{len(events):,} events; running {len(ARMS)} filter arm(s)")

    budget = None
    rows, alerts_by_arm = [], {}
    for arm in ARMS:
        row, alerts = run_filter_arm(arm, events, budget)
        if arm.name == "hybrid":
            budget = row["alerts"]  # the random control gets exactly this many
        rows.append(row)
        alerts_by_arm[arm.name] = alerts
        print(f"  {arm.name} done", flush=True)
    # the control depends on the hybrid arm's size, so it is re-run once that is known
    control = next(a for a in ARMS if a.config is None)
    row, alerts = run_filter_arm(control, events, budget)
    rows[[r["arm"] for r in rows].index(control.name)] = row
    alerts_by_arm[control.name] = alerts

    end_to_end = {}
    if not args.filter_only:
        db = working_copy(args.db, args.work_db)
        for name in END_TO_END:
            swap_alerts(db, alerts_by_arm[name])

            async def go(db=db):
                env = {"AAL_MEMORY_DB": str(db), "AAL_AUDIT_LOG": str(args.audit)}
                async with MCPHub(env=env) as hub:
                    crew = Crew(OfflineClient(args.max_investigations), hub, MemoryQueries(db),
                                CrewConfig(max_investigations=args.max_investigations),
                                audit_path=args.audit)
                    return await crew.run()

            end_to_end[name] = grade(_asyncio.run(go()), truth)
            print(f"  end-to-end {name} done", flush=True)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({"filter_arms": rows, "end_to_end": end_to_end}, indent=2))

    cols = [("arm", "arm"), ("alerts", "alerts"), ("stage_recall_pct", "stage recall"),
            ("benign_fp_pct", "benign FP %"), ("hard_negative_pct", "hard neg %"),
            ("llm_cost_usd", "LLM $"), ("note", "note")]
    for group, title in (("design", "design: which half matters"),
                         ("budget", "budget: what more alerts buy"),
                         ("control", "control: does it beat chance")):
        subset = [r for r in rows if r["group"] == group]
        if group != "design":
            subset = [r for r in rows if r["arm"] == "hybrid"] + subset
        print(f"\n{title}")
        print(table(subset, cols))

    if end_to_end:
        print("\nend to end (same crew, only the alerts differ)")
        e2e = [{"arm": k, "attacks": v["attacks_detected"],
                "stage_recall": f"{v['stage_recall_pct']}%",
                "campaign_linking": f"{v['campaign_linking_pct']}%",
                "false_pos": len(v["false_positives"])} for k, v in end_to_end.items()]
        print(table(e2e, [("arm", "arm"), ("attacks", "attacks"),
                          ("stage_recall", "stage recall"),
                          ("campaign_linking", "campaign linking"), ("false_pos", "false pos")]))
    print(f"\nfull results: {args.out}")
    return 0
