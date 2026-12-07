"""response MCP server: the only server that writes.

* open_incident writes immediately (recording is low-risk and feeds vector memory)
* request_containment only QUEUES an action as pending_approval. There is no approve tool:
  approval happens out-of-band (`aal approve <id>`), so no agent, however manipulated, can
  contain a host or disable a user on its own.
* every input is validated against memory: unknown tenants, hosts or users are rejected, so
  a hallucinated or injected target can't be queued.
"""

from __future__ import annotations

import json
import time
import uuid

from mcp.server.mcpserver import MCPServer

from aal.mcp_servers.common import audit, db_path
from aal.memory.queries import MemoryQueries
from aal.memory.store import connect_rw
from aal.memory.vectors import embed, to_blob

server = MCPServer("aal-response", log_level="WARNING",
                   instructions="Record incidents and request containment. Containment needs human approval.")

SEVERITIES = ("low", "medium", "high", "critical")
ACTIONS = {"isolate_host": "host", "disable_user": "user", "block_ip": "dest_ip",
           "throttle_tenant_enrichment": None}
_mem: MemoryQueries | None = None


def mem() -> MemoryQueries:
    global _mem
    if _mem is None:
        _mem = MemoryQueries(db_path())
    return _mem


def _reject(tool: str, args: dict, why: str) -> dict:
    audit("response", tool, args, f"rejected: {why}")
    return {"error": why}


@server.tool(description=(
    "Record an incident. severity: low|medium|high|critical. hosts/users must exist in the tenant. "
    "stages: ATT&CK tactics observed, e.g. ['execution', 'persistence']."))
def open_incident(tenant: str, title: str, severity: str, summary: str, hosts: list[str],
                  users: list[str], iocs: list[str], stages: list[str]) -> dict:
    args = {"tenant": tenant, "title": title[:120], "severity": severity, "hosts": hosts, "users": users}
    if tenant not in mem().tenants():
        return _reject("open_incident", args, f"unknown tenant {tenant!r}")
    if severity not in SEVERITIES:
        return _reject("open_incident", args, f"severity must be one of {SEVERITIES}")
    unknown = [h for h in hosts if not mem().entity_exists(tenant, "host", h)]
    unknown += [u for u in users if not mem().entity_exists(tenant, "user", u)]
    if unknown:
        return _reject("open_incident", args, f"not found in tenant: {unknown}")
    iid = f"inc-{uuid.uuid4().hex[:8]}"
    entities = {"hosts": hosts, "users": users, "iocs": iocs}
    conn = connect_rw(db_path())
    with conn:
        conn.execute(
            "INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?,?,?)",
            (iid, time.time(), tenant, title[:200], severity, summary[:2000], json.dumps(entities),
             json.dumps(stages), "agent", to_blob(embed(f"{title}. {summary}"))),
        )
    conn.close()
    audit("response", "open_incident", args, f"created {iid}")
    return {"incident_id": iid, "status": "open"}


@server.tool(description=(
    "Request a containment action; it is queued for human approval, never executed directly. "
    "action: isolate_host (target=host) | disable_user (target=user) | block_ip (target=ip) | "
    "throttle_tenant_enrichment (target=tenant)."))
def request_containment(tenant: str, action: str, target: str, reason: str, incident_id: str) -> dict:
    args = {"tenant": tenant, "action": action, "target": target, "incident_id": incident_id}
    if tenant not in mem().tenants():
        return _reject("request_containment", args, f"unknown tenant {tenant!r}")
    if action not in ACTIONS:
        return _reject("request_containment", args, f"action must be one of {sorted(ACTIONS)}")
    kind = ACTIONS[action]
    if kind and not mem().entity_exists(tenant, kind, target):
        return _reject("request_containment", args, f"{kind} {target!r} not found in tenant")
    if kind is None and target != tenant:
        return _reject("request_containment", args, "throttle target must be the tenant itself")
    conn = connect_rw(db_path())
    if conn.execute("SELECT 1 FROM incidents WHERE id=? AND tenant=?", (incident_id, tenant)).fetchone() is None:
        conn.close()
        return _reject("request_containment", args, f"incident {incident_id!r} not found for tenant")
    aid = f"act-{uuid.uuid4().hex[:8]}"
    with conn:
        conn.execute(
            "INSERT INTO actions VALUES (?,?,?,?,?,?,?,?,?,?)",
            (aid, time.time(), tenant, action, target, reason[:500], incident_id, "agent",
             "pending_approval", None),
        )
    conn.close()
    audit("response", "request_containment", args, f"queued {aid}")
    return {"action_id": aid, "status": "pending_approval"}


@server.tool(description="List containment actions for a tenant and their approval status.")
def list_actions(tenant: str) -> dict:
    conn = connect_rw(db_path())
    rows = conn.execute(
        "SELECT id, action, target, incident_id, status FROM actions WHERE tenant=? ORDER BY created_ts",
        (tenant,),
    ).fetchall()
    conn.close()
    return {"actions": [dict(r) for r in rows]}


if __name__ == "__main__":
    server.run()
