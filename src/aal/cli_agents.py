"""CLI handlers for Day 2: memory, tool pinning, the crew, and human approval."""

from __future__ import annotations

import asyncio
import json
import os
import time

from aal.agents.gateway import PINS_PATH, MCPHub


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
    report["mode"] = "offline" if args.offline else args.model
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

    async def go() -> dict:
        env = {"AAL_MEMORY_DB": str(args.db), "AAL_AUDIT_LOG": str(args.audit)}
        async with MCPHub(env=env) as hub:
            return await run_suite(hub, MemoryQueries(args.db), args.audit, args.tenant)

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
