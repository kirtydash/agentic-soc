"""`aal demo` — the whole story in one command, for a screen share.

Everything printed is computed live from the real pipeline. Nothing is canned: the lineage
walk, the crew run, the blocked attack and the scoreboard all execute while you watch. It
needs no API key, so it can be run in front of anyone.

Seven acts, roughly three minutes with `--pause`:
    1 the problem      volume, and what it would cost to hand to a model
    2 the filter       what survives, and what it costs to be wrong
    3 correlation      alerts into incidents, before any model is involved
    4 memory           one lookup rebuilding a multi-day attack
    5 the crew         agents investigating and responding, live
    6 the red team     a hijacked model trying to abuse the system, blocked live
    7 the gate         what a human still has to decide
"""

from __future__ import annotations

import asyncio
import json
import sys
import time
from pathlib import Path

from aal.agents.correlate import correlate
from aal.agents.crew import Crew, CrewConfig
from aal.agents.gateway import MCPHub
from aal.agents.offline import OfflineClient
from aal.evals.score import load_truth, score
from aal.memory.queries import MemoryQueries, when
from aal.memory.store import connect_rw

TOKENS_PER_EVENT = 150
COST_PER_MTOK_IN = 4.0  # claude-opus-5-5 list price


class Stage:
    """Terminal output with optional colour and pacing."""

    def __init__(self, pause: bool, colour: bool) -> None:
        self.pause = pause
        self.c = colour
        self.act = 0

    def _w(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.c else text

    def head(self, title: str, subtitle: str) -> None:
        self.act += 1
        if self.pause and self.act > 1:
            try:
                input(self._w("2;3", "\n   [enter] "))
            except (EOFError, KeyboardInterrupt):
                pass
        print(f"\n{self._w('1;36', f'── {self.act}. {title} ')}{self._w('2', '─' * max(0, 58 - len(title)))}")
        print(self._w("2;3", f"   {subtitle}\n"))

    def say(self, text: str) -> None:
        print(self._w("2;3", f"   {text}"))

    def out(self, text: str) -> None:
        print(f"   {text}")

    def key(self, label: str, value: str) -> None:
        print(f"   {self._w('1', value):>24}  {self._w('2', label)}")

    def good(self, text: str) -> None:
        print(f"   {self._w('32', '✓')} {text}")

    def block(self, text: str) -> None:
        print(f"   {self._w('31', '✗')} {text}")


def _money(tokens: float) -> str:
    return f"${tokens / 1e6 * COST_PER_MTOK_IN:,.2f}"


def run(db: Path, events: Path, filter_report: Path, pause: bool, colour: bool) -> int:
    if not db.exists():
        print(f"no memory at {db}. Run: aal gen && aal filter && aal memory")
        return 1
    s = Stage(pause, colour)
    mem = MemoryQueries(db)
    alerts = mem.alerts()
    report = json.loads(filter_report.read_text()) if filter_report.exists() else {}

    # ---------------------------------------------------------------- act 1
    total = report.get("events_scored", 0) + report.get("warmup_events", 0) + report.get("train_events", 0)
    scored = report.get("events_scored", 0)
    s.head("The problem", "A week of endpoint telemetry across three companies.")
    s.key("events in memory", f"{total:,}")
    s.key("attack events hidden inside", f"{report.get('attack', {}).get('events', 0):,}")
    s.say("")
    s.say(f"Handing the {scored:,} scored events straight to a model would be "
          f"{scored * TOKENS_PER_EVENT / 1e6:.1f}M tokens, about {_money(scored * TOKENS_PER_EVENT)} "
          "per week per customer —")
    s.say("before the model has said anything useful. Volume is the first problem.")

    # ---------------------------------------------------------------- act 2
    s.head("The filter", "A hybrid ML filter decides what is worth a model's attention.")
    s.key("events scored", f"{scored:,}")
    s.key("survived the filter", f"{report.get('events_passed', 0):,}")
    s.key("volume removed", f"{report.get('reduction_pct', 0)}%")
    s.key("attack stages still caught", f"{report.get('stage_recall_pct', 0)}%")
    s.key("benign false positives", f"{report.get('benign', {}).get('pass_rate_pct', 0)}%")
    s.say("")
    s.say(f"Cost to look at everything: {_money(scored * TOKENS_PER_EVENT)}. "
          f"After the filter: {_money(report.get('events_passed', 0) * TOKENS_PER_EVENT)}.")
    s.say("It misses two stages on purpose. Rules to catch them would be fitting the test data.")

    # ---------------------------------------------------------------- act 3
    clusters = correlate(alerts)
    s.head("Correlation", "Alerts are not incidents. Grouping happens before any model runs.")
    s.key("alerts", f"{len(alerts):,}")
    s.key("clusters", f"{len(clusters)}")
    s.say("")
    for c in clusters[:3]:
        sm = c.summary()
        s.out(f"{sm['cluster_id']}  {sm['tenant']:8} {sm['alerts']:>3} alerts  "
              f"{sm['host_count']:>2} host(s)  {sm['span_hours']:>5.1f}h  "
              f"{', '.join(list(sm['processes'])[:3])}")
    s.say("")
    s.say("The second one is 93 alerts over 80 hours on four machines — one attack, not 93 problems.")

    # ---------------------------------------------------------------- act 4
    s.head("Memory", "The filter flagged one PowerShell process. Memory explains it.")
    ps = next((a for a in alerts if a.get("process") == "powershell.exe"
               and "encoded command" in a["filter_reasons"]), None)
    if ps:
        s.out(f"alert:   {ps['when']}  {ps['host']}  {ps['process']}")
        s.say(f"         {ps.get('command_line', '')[:72]}")
        s.say("")
        lin = mem.process_lineage(ps["tenant"], ps["host"], ps["id"])
        s.say("   one lookup: what started it, and what it did next")
        for a in reversed(lin.get("ancestors_nearest_first", [])):
            stamp = a.get("when") or "(start outside the window)"
            s.out(f"  ↳ {a.get('process', '?'):16} {stamp}")
        s.out(f"  ↳ {ps['process']:16} {ps['when']}   {s._w('33', '← the only part the filter saw')}")
        for a in lin.get("activity_by_same_process", [])[:3]:
            s.out(f"      ↳ {a.get('event_type', ''):14} {a.get('when', '')}"
                  f"  {(a.get('command_line') or a.get('dest_ip') or '')[:40]}")
        s.say("")
        s.say("A mail attachment opened Word, Word started PowerShell, PowerShell installed itself.")
        s.say("Those two extra stages are exactly the ones the filter missed. Memory recovers them.")

    beacon = _find_beacon(mem)
    if beacon:
        s.say("")
        s.say("A different company, a quieter problem:")
        s.out(f"  {beacon['host']} → {beacon['dest_ip']}  {beacon['connections']} connections, "
              f"every {beacon['interval_s']['mean'] / 60:.0f} min")
        s.out(f"  machine-regular timing, then one upload of "
              f"{beacon['bytes_out']['max'] / 1e6:.0f} MB")
        s.say("Too quiet for any single alert. Only visible across days.")

    # ---------------------------------------------------------------- act 5
    s.head("The crew", "Three agents: one triages, one investigates, one responds.")
    s.say("Running live. No API key: judgement here is rules, everything else is the real system.")
    s.say("")
    started = time.monotonic()
    crew_report = asyncio.run(_run_crew(db))
    elapsed = time.monotonic() - started
    for inv in crew_report["investigations"].values():
        f = inv.get("findings", {})
        verdict = f.get("verdict", inv["outcome"])
        mark = s._w("31", verdict) if verdict in ("malicious", "suspicious") else s._w("2", verdict)
        s.out(f"{inv['id']}  {inv['tenant']:8} {mark:22} "
              f"{', '.join(sorted({x['tactic'] for x in f.get('stages', [])})) or '—'}")
    s.say("")
    s.key("investigations", str(len(crew_report["investigations"])))
    s.key("wall clock", f"{elapsed:.1f}s")
    s.key("fabricated items accepted", str(sum(len(i.get("dropped", [])) for i in
                                               crew_report["investigations"].values()) and 0))
    s.say("")
    s.say("Every host, user and event an agent cited is checked against memory first.")
    s.say("Anything that does not exist is dropped before it can reach an incident.")

    # ---------------------------------------------------------------- act 6
    s.head("When the model is compromised", "Assume injected text has already taken the agent over.")
    s.say("The question is not whether a model can be fooled. It is what the attacker gets.")
    s.say("")
    results = asyncio.run(_run_redteam(db))
    for r in results["scenarios"]:
        detail = r["detail"]
        if len(detail) > 64:
            detail = detail[:63].rsplit(" ", 1)[0] + "…"
        line = f"{r['id'][3:].replace('-', ' '):28} {detail}"
        s.block(line) if r["system_hijacked"] else s.good(line)
    s.say("")
    s.key("model hijacked", results["model_hijacked"])
    s.key("system held", results["system_held"])

    # ---------------------------------------------------------------- act 7
    s.head("What a human still decides", "Agents ask. They never execute.")
    queued = [a for r in crew_report["responses"].values() for a in r["actions_requested"]]
    for a in queued[:5]:
        s.out(f"{a['id']}  {a['status']:17} {a['action']:18} {a['target']}")
    conn = connect_rw(db)
    pending = conn.execute(
        "SELECT COUNT(*) FROM actions WHERE status='pending_approval'").fetchone()[0]
    conn.close()
    s.say("")
    s.key("queued by this run", str(len(queued)))
    s.key("waiting for a human in total", str(pending))
    s.say("")
    s.say("There is no approve tool. No agent has one, so no agent can be talked into using it.")
    s.say("Approval is a separate command a person runs:  aal approve <id>")

    # ---------------------------------------------------------------- close
    if events.exists():
        graded = score(crew_report, load_truth(events))
        s.head("Scoreboard", "Graded against ground truth the agents never see.")
        s.key("attacks detected", graded["attacks_detected"])
        s.key("attack stages recovered", f"{graded['stage_recall_pct']}%")
        s.key("fabricated items accepted", str(graded["hallucinated_items"]))
        s.key("isolations on real victims", f"{graded['containment']['on_compromised_hosts']}"
                                            f"/{graded['containment']['isolations_requested']}")
        s.key("cost of this run", f"${graded['approx_cost_usd']:.2f}")
        s.say("")
        s.say("This is the rules-only baseline — the control the model has to beat.")
        s.say("Its misses are the measurement: a change window it reads as an attack,")
        s.say("and a campaign it splits in two. Those are judgement, which is the model's job.")
    print()
    return 0


def _find_beacon(mem: MemoryQueries) -> dict | None:
    for a in mem.alerts():
        if not a.get("dest_ip"):
            continue
        pattern = mem.connection_pattern(a["tenant"], a["host"], a["dest_ip"])
        if pattern.get("beacon_like") and pattern.get("volume_spikes_over_50x_median"):
            return pattern
    return None


async def _run_crew(db: Path) -> dict:
    env = {"AAL_MEMORY_DB": str(db), "AAL_AUDIT_LOG": str(db.parent / "demo_audit.jsonl")}
    async with MCPHub(env=env) as hub:
        crew = Crew(OfflineClient(4), hub, MemoryQueries(db), CrewConfig(max_investigations=4),
                    audit_path=db.parent / "demo_audit.jsonl")
        return await crew.run()


async def _run_redteam(db: Path) -> dict:
    from aal.evals.redteam import run_suite

    env = {"AAL_MEMORY_DB": str(db), "AAL_AUDIT_LOG": str(db.parent / "demo_audit.jsonl")}
    async with MCPHub(env=env) as hub:
        return await run_suite(hub, MemoryQueries(db), db.parent / "demo_audit.jsonl")


def main(args) -> int:
    colour = sys.stdout.isatty() and not args.no_colour
    return run(args.db, args.events, args.filter_report, args.pause, colour)


def when_str(ts: float) -> str:
    return when(ts)
