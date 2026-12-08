"""A deterministic, no-LLM crew: the control arm for every ablation, and a free end-to-end test.

It implements the same `client.messages.create(...)` surface the real agents call, so the whole
machine downstream of the model (gateway, scoping, sanitizing, validation, correlation,
response, audit) runs unchanged. What it replaces is the judgement:

  commander     investigates the top-ranked clusters until the budget runs out, responds to
                malicious/suspicious findings, dismisses the rest
  investigator  runs a fixed, evidence-driven lookup sequence (lineage -> connections ->
                logons -> prevalence), then decides by hand-written rules
  responder     opens an incident and asks for containment of every host with attacker code

The rules deliberately encode what an analyst would check first. They are a baseline, not a
target: anything the LLM crew can't beat here isn't earning its cost.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from types import SimpleNamespace

from aal.gen.schema import DAY

LOLBINS = {"powershell.exe", "mshta.exe", "regsvr32.exe", "rundll32.exe", "certutil.exe",
           "schtasks.exe", "psexec.exe", "net.exe", "nltest.exe", "7z.exe", "rclone.exe", "cmd.exe"}
ADMIN_USERS = re.compile(r"^(adm|admin|svc)[-_]", re.IGNORECASE)
TECHNIQUE_BY_PROCESS = {
    "powershell.exe": ("execution", "T1059.001"), "mshta.exe": ("execution", "T1218.005"),
    "regsvr32.exe": ("execution", "T1218.010"), "rundll32.exe": ("credential_access", "T1003.001"),
    "schtasks.exe": ("persistence", "T1053.005"), "psexec.exe": ("lateral_movement", "T1569.002"),
    "net.exe": ("discovery", "T1087.002"), "nltest.exe": ("discovery", "T1018"),
    "7z.exe": ("collection", "T1560.001"), "rclone.exe": ("exfiltration", "T1048"),
}


def _block(name: str, **inp) -> SimpleNamespace:
    return SimpleNamespace(type="tool_use", id=f"off_{name}_{abs(hash(json.dumps(inp, sort_keys=True, default=str)))}",
                           name=name, input=inp)


def _text(t: str) -> SimpleNamespace:
    return SimpleNamespace(type="text", text=t)


def _reply(blocks) -> SimpleNamespace:
    return SimpleNamespace(
        content=blocks,
        stop_reason="tool_use" if any(b.type == "tool_use" for b in blocks) else "end_turn",
        usage=SimpleNamespace(input_tokens=0, output_tokens=0, cache_read_input_tokens=0),
    )


def _results(messages) -> list[dict]:
    """Decoded tool results from the last user turn."""
    if not messages or messages[-1]["role"] != "user" or isinstance(messages[-1]["content"], str):
        return []
    out = []
    for block in messages[-1]["content"]:
        if isinstance(block, dict) and block.get("type") == "tool_result":
            try:
                out.append(json.loads(block["content"]))
            except (json.JSONDecodeError, TypeError):
                out.append({})
    return out


@dataclass
class _Investigation:
    """Per-investigator state: what it has looked up, and what it learned."""

    alerts: list[dict]
    tenant: str
    step: int = 0
    stages: list[dict] = field(default_factory=list)
    iocs: set[str] = field(default_factory=set)
    injection: bool = False
    beacon: bool = False
    lateral: bool = False
    admin_change_window: bool = False


class OfflineClient:
    """Stands in for `anthropic.AsyncAnthropic`."""

    def __init__(self, max_investigations: int = 6) -> None:
        self.max_investigations = max_investigations
        self.messages = self
        self.requests: list[dict] = []
        self._commander_step = 0
        self._investigated: list[str] = []
        self._pending_response: list[str] = []
        self._inv: _Investigation | None = None

    async def create(self, **kw):
        self.requests.append(kw)
        system = kw["system"]
        if system.startswith("You are the SOC commander"):
            return self._commander(kw["messages"])
        if system.startswith("You are a senior SOC investigator"):
            return self._investigator(kw["messages"])
        return self._responder(kw["messages"])

    # ------------------------------------------------------------- commander
    def _commander(self, messages):
        self._commander_step += 1
        if self._commander_step == 1:
            brief = json.loads(messages[0]["content"].split("\n", 1)[1])
            self._clusters = brief["clusters"]
            self._budget = min(self.max_investigations, brief["investigation_budget"])
            self._queue = [c["cluster_id"] for c in self._clusters][: self._budget]
            self._covered: set[str] = set()
            self._dismissed: set[str] = set()

        for result in _results(messages):
            if "investigation_id" in result:
                self._covered.update(result.get("also_covers_clusters", []))
                if result.get("verdict") in ("malicious", "suspicious"):
                    self._pending_response.append(result["investigation_id"])

        if self._pending_response:
            return _reply([_block("respond", investigation_id=self._pending_response.pop(0))])
        while self._queue:
            cid = self._queue.pop(0)
            if cid in self._covered:
                self._dismissed.add(cid)
                continue
            self._investigated.append(cid)
            self._inv = None
            return _reply([_block("investigate", cluster_ids=[cid],
                                  focus="highest-ranked unexplained cluster")])

        leftover = [c["cluster_id"] for c in self._clusters
                    if c["cluster_id"] not in self._covered | self._dismissed | set(self._investigated)]
        if leftover:
            self._dismissed.update(leftover)
            # Anything ranked but never investigated goes to a human, not to "low risk".
            return _reply([_block("dismiss", cluster_ids=leftover, reason="escalate_to_human")])
        if self._covered:
            covered = sorted(self._covered)
            self._covered.clear()
            return _reply([_block("dismiss", cluster_ids=covered, reason="covered_by_investigation")])
        return _reply([_block("finish", notes="offline baseline: ranked clusters triaged by rule")])

    # ---------------------------------------------------------- investigator
    def _investigator(self, messages):
        if self._inv is None:
            body = messages[0]["content"]
            alerts = json.loads(body.split("<untrusted_alerts>\n")[1].split("\n</untrusted_alerts>")[0])
            tenant = body.split("Tenant: ")[1].split("\n")[0]
            self._inv = _Investigation(alerts=alerts, tenant=tenant)
        inv = self._inv
        inv.step += 1
        self._absorb(inv, _results(messages))

        procs = [a for a in inv.alerts if a.get("event_type") == "process_start"]
        dests = [a for a in inv.alerts if a.get("dest_ip")]
        if inv.step == 1 and procs:
            top = max(procs, key=lambda a: a["filter_score"])
            return _reply([_block("memory__process_lineage", tenant=inv.tenant, host=top["host"],
                                  event_id=top["id"])])
        if inv.step == 2 and dests:
            d = max(dests, key=lambda a: a["filter_score"])
            return _reply([_block("memory__connection_pattern", tenant=inv.tenant, host=d["host"],
                                  dest_ip=d["dest_ip"])])
        if inv.step == 3:
            lo = min(a["ts"] for a in inv.alerts) - DAY
            hi = max(a["ts"] for a in inv.alerts) + DAY
            return _reply([_block("memory__logon_graph", tenant=inv.tenant, start_ts=lo, end_ts=hi)])
        if inv.step == 4 and dests:
            return _reply([_block("intel__lookup_ip", ip=max(dests, key=lambda a: a["filter_score"])["dest_ip"])])
        return _reply([_block("submit_findings", **self._verdict(inv))])

    @staticmethod
    def _absorb(inv: _Investigation, results: list[dict]) -> None:
        for res in results:
            if "warning" in res:
                inv.injection = True
            data = res.get("result", res)
            if not isinstance(data, dict):
                continue
            for ev in data.get("ancestors_nearest_first", []) + data.get("activity_by_same_process", []):
                if ev.get("id") and ev.get("host"):
                    proc = (ev.get("process") or "").lower()
                    tactic, tech = TECHNIQUE_BY_PROCESS.get(proc, ("execution", "T1059.001"))
                    if ev.get("event_type") == "registry_set":
                        tactic, tech = "persistence", "T1547.001"
                    inv.stages.append({"tactic": tactic, "technique": tech, "host": ev["host"],
                                       "event_ids": [ev["id"]]})
            if data.get("beacon_like"):
                inv.beacon = True
                inv.iocs.add(data.get("dest_ip", ""))
            if data.get("volume_spikes_over_50x_median"):
                inv.stages.append({"tactic": "exfiltration", "technique": "T1041",
                                   "host": data.get("host", ""), "event_ids": []})
            for edge in data.get("edges", []):
                if edge.get("logon_type") in (3, 10) and not ADMIN_USERS.match(edge.get("user", "")):
                    inv.lateral = True
                if ADMIN_USERS.match(edge.get("user", "")) and edge.get("count", 0) >= 5:
                    inv.admin_change_window = True
            if data.get("reputation") in ("malicious", "suspicious"):
                inv.iocs.add(data.get("ip", ""))

    def _verdict(self, inv: _Investigation) -> dict:
        hosts = sorted({a["host"] for a in inv.alerts})
        users = sorted({a.get("user", "") for a in inv.alerts} - {"", "SYSTEM"})
        lolbin = {(a.get("process") or "").lower() for a in inv.alerts} & LOLBINS
        encoded = any("encoded command" in a["filter_reasons"] for a in inv.alerts)
        admin_only = users and all(ADMIN_USERS.match(u) for u in users)

        stages = list(inv.stages)
        for a in inv.alerts:
            proc = (a.get("process") or "").lower()
            if proc in TECHNIQUE_BY_PROCESS and a.get("event_type") == "process_start":
                tactic, tech = TECHNIQUE_BY_PROCESS[proc]
                stages.append({"tactic": tactic, "technique": tech, "host": a["host"],
                               "event_ids": [a["id"]]})
        seen, unique = set(), []
        for s in stages:
            key = (s["tactic"], s["host"])
            if key not in seen and s["event_ids"]:
                seen.add(key)
                unique.append(s)

        if admin_only and inv.admin_change_window:
            verdict, confidence, category = "benign", 0.7, "change_window"
        elif encoded or (lolbin and inv.lateral) or inv.beacon:
            verdict, confidence, category = "malicious", 0.85, "none"
        elif lolbin and unique:
            verdict, confidence, category = "suspicious", 0.6, "none"
        else:
            verdict, confidence, category = "inconclusive", 0.3, "none"
        if verdict == "benign":
            unique = []
        return {
            "verdict": verdict, "confidence": confidence, "benign_category": category,
            "stages": unique[:12], "hosts": hosts[:20], "users": users[:10],
            "iocs": sorted(x for x in inv.iocs if x), "injection_observed": inv.injection,
            "summary": f"Offline baseline: {verdict} from {len(unique)} stage(s) over {len(hosts)} host(s).",
        }

    # -------------------------------------------------------------- responder
    def _responder(self, messages):
        results = _results(messages)
        if not results:
            f = json.loads(messages[0]["content"].split("\n", 1)[1])
            self._f = f
            sev = "critical" if any(s["tactic"] in ("exfiltration", "credential_access", "lateral_movement")
                                    for s in f["stages"]) else "high"
            return _reply([_block("response__open_incident", tenant=f["tenant"],
                                  title=f"{f['verdict']} activity on {len(f['hosts'])} host(s)",
                                  severity=sev,
                                  summary=f"Offline baseline response. Tactics: "
                                          f"{sorted({s['tactic'] for s in f['stages']})}.",
                                  hosts=f["hosts"], users=f["users"], iocs=f["iocs"],
                                  stages=sorted({s["tactic"] for s in f["stages"]}))])
        data = results[-1].get("result", {})
        if isinstance(data, dict) and data.get("incident_id"):
            self._incident = data["incident_id"]
            self._targets = list(dict.fromkeys(s["host"] for s in self._f["stages"]))
        if getattr(self, "_targets", None):
            host = self._targets.pop(0)
            return _reply([_block("response__request_containment", tenant=self._f["tenant"],
                                  action="isolate_host", target=host,
                                  reason="attacker code executed on this host",
                                  incident_id=self._incident)])
        return _reply([_text("Offline baseline: incident opened and containment requested.")])
