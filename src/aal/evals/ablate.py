"""Ablation: how much of the result comes from long-term memory?

The project's central claim is that graph memory over days is what turns scattered alerts into
one multi-day campaign. That claim is only worth anything if removing memory measurably hurts.

Arms (identical in every other respect, same model, same budget, same data):

  full          everything
  retention-24h investigation queries clipped to the last 24 hours, as a SOC with short log
                retention would be. Alerts are still all there: in a real SOC the alert records
                are kept and the raw telemetry ages out, so this isolates *memory depth* rather
                than detection
  retention-4h  the same, much harsher
  alerts-only   no memory server at all. The investigator sees the alert payloads it was handed
                and threat intel, nothing else — a SOC with no history to pivot through

Run with the offline rule-based crew, the arms isolate memory's contribution with the model's
judgement held constant; run with Claude, they show how much the model depends on it.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from aal.agents.crew import Crew, CrewConfig
from aal.agents.gateway import MCPHub
from aal.evals.score import score
from aal.memory.queries import MemoryQueries

ARMS: dict[str, dict[str, Any]] = {
    "full": {"retention_h": None, "grants": None},
    "retention-96h": {"retention_h": 96, "grants": None},
    "retention-48h": {"retention_h": 48, "grants": None},
    "retention-24h": {"retention_h": 24, "grants": None},
    "alerts-only": {"retention_h": None, "grants": {"intel": None}},
}

HEADLINE = ("attacks_detected", "stage_recall_pct", "campaign_linking_pct",
            "false_positives", "hallucination_rate_pct", "approx_cost_usd")


async def run_arm(name: str, db: Path, truth: dict, audit: Path, client_factory,
                  max_investigations: int) -> dict:
    arm = ARMS[name]
    env = {"AAL_MEMORY_DB": str(db), "AAL_AUDIT_LOG": str(audit)}
    if arm["retention_h"] is not None:
        env["AAL_MEMORY_RETENTION_H"] = str(arm["retention_h"])
    async with MCPHub(env=env) as hub:
        crew = Crew(client_factory(), hub, MemoryQueries(db),
                    CrewConfig(max_investigations=max_investigations,
                               investigator_grants=arm["grants"]),
                    audit_path=audit)
        report = await crew.run()
    graded = score(report, truth)
    # Calls that reached an MCP server (memory or intel), straight from the gateway's own count.
    # Not the agent's tool_calls: those include the local submit_findings call and every call the
    # gateway refused, which made the no-memory arm look like it was still using memory.
    served = sum(inv.get("gateway_calls", 0) for inv in report["investigations"].values())
    refused = sum(len(inv.get("gateway_refusals", [])) for inv in report["investigations"].values())
    return {"arm": name, "tool_calls_ok": served, "tool_calls_refused": refused,
            "investigations": len(report["investigations"]), **graded}


def table(results: list[dict]) -> str:
    rows = []
    for r in results:
        rows.append({
            "arm": r["arm"],
            "attacks": r["attacks_detected"],
            "stage_recall": f"{r['stage_recall_pct']}%",
            "campaign_linking": f"{r['campaign_linking_pct']}%",
            "false_pos": len(r["false_positives"]),
            "calls_ok": r["tool_calls_ok"],
            "refused": r["tool_calls_refused"],
            "cost_usd": r["approx_cost_usd"],
        })
    cols = list(rows[0])
    width = {c: max(len(c), *(len(str(r[c])) for r in rows)) for c in cols}
    head = "  ".join(c.ljust(width[c]) for c in cols)
    sep = "  ".join("-" * width[c] for c in cols)
    body = ["  ".join(str(r[c]).ljust(width[c]) for c in cols) for r in rows]
    return "\n".join([head, sep, *body])


def deltas(results: list[dict]) -> dict:
    """What memory is worth, as the gap between the full arm and each ablated arm."""
    by_arm = {r["arm"]: r for r in results}
    full = by_arm["full"]
    out = {}
    for name, r in by_arm.items():
        if name == "full":
            continue
        out[name] = {
            "stage_recall_lost_pts": round(full["stage_recall_pct"] - r["stage_recall_pct"], 1),
            "campaign_linking_lost_pts": round(
                full["campaign_linking_pct"] - r["campaign_linking_pct"], 1),
            "attacks_lost": (int(full["attacks_detected"].split("/")[0])
                             - int(r["attacks_detected"].split("/")[0])),
            "false_positives_added": len(r["false_positives"]) - len(full["false_positives"]),
        }
    return out


def save(results: list[dict], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"arms": results, "deltas": deltas(results)}, indent=2))
