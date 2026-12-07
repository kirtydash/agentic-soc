"""Read-only investigation queries over long-term memory. These back the memory MCP server.

Conventions for every result:
  * times are given as both `ts` (seconds since simulation start) and `when` ("day 3 02:10")
  * empty fields are dropped and long strings truncated to keep tool results small
  * every query is scoped to one tenant; cross-tenant information is only ever an aggregate
    count (no other tenant's hosts, users or events leak into an investigation)
  * bad input returns {"error": ...} rather than raising, so the agent can correct itself
"""

from __future__ import annotations

import itertools
import json
import math
import re
import statistics
from collections import defaultdict
from pathlib import Path

import numpy as np

from aal.gen.schema import DAY, HOUR
from aal.memory.store import connect_ro
from aal.memory.vectors import embed, from_blob

MAX_STR = 300
_EVENTS_SOURCE = re.compile(r"\b(FROM|JOIN)\s+events\b", re.IGNORECASE)
ENTITY_COLUMNS = {
    "host": "host", "user": "user", "process": "process",
    "file_hash": "file_hash", "dest_ip": "dest_ip",
}
INTERNAL_PREFIXES = ("10.", "192.168.")


def when(ts: float) -> str:
    d, rem = divmod(ts, DAY)
    h, rem = divmod(rem, HOUR)
    return f"day {int(d)} {int(h):02d}:{int(rem // 60):02d}"


def _row(r) -> dict:
    out = {"id": r["id"], "when": when(r["ts"]), "ts": round(r["ts"], 1)}
    for k in ("host", "user", "event_type", "process", "parent_process", "command_line",
              "file_path", "file_hash", "dest_ip", "dest_port", "bytes_out", "logon_type",
              "src_host"):
        v = r[k]
        if v in ("", 0, None):
            continue
        if isinstance(v, str) and len(v) > MAX_STR:
            v = v[:MAX_STR] + "...[truncated]"
        out[k] = v
    return out


class _RetentionConn:
    """Every read of `events` is rewritten to exclude anything older than the retention cutoff.

    Enforcing it here rather than in each query means a method added later cannot forget: the
    ablation is fail-closed by construction, and there is one place to audit.
    """

    def __init__(self, conn, cutoff: float) -> None:
        self._conn = conn
        self.cutoff = cutoff

    def execute(self, sql: str, args=()):
        scoped = _EVENTS_SOURCE.sub(
            rf"\1 (SELECT * FROM events WHERE ts >= {self.cutoff}) ", sql)
        return self._conn.execute(scoped, args)


class MemoryQueries:
    def __init__(self, db: Path, retention_s: float | None = None) -> None:
        raw = connect_ro(db)
        self._raw = raw
        self.retention_s = retention_s
        self.cutoff = None
        if retention_s is not None:
            # "Now" is the latest event in memory; retention is measured back from there.
            now = raw.execute("SELECT MAX(ts) FROM events").fetchone()[0] or 0.0
            self.cutoff = now - retention_s
        self.conn = raw if self.cutoff is None else _RetentionConn(raw, self.cutoff)
        self._common_cache: dict[str, set[str]] = {}

    # ----------------------------------------------------------------- helpers
    def _tenant_ok(self, tenant: str) -> bool:
        return self.conn.execute("SELECT 1 FROM events WHERE tenant=? LIMIT 1", (tenant,)).fetchone() is not None

    def _bad_tenant(self, tenant: str) -> dict | None:
        return None if self._tenant_ok(tenant) else {"error": f"unknown tenant {tenant!r}"}

    def entity_exists(self, tenant: str, kind: str, value: str) -> bool:
        col = ENTITY_COLUMNS.get(kind)
        if col is None:
            return False
        q = f"SELECT 1 FROM events WHERE tenant=? AND {col}=? LIMIT 1"
        if kind == "host":
            q = "SELECT 1 FROM events WHERE tenant=? AND (host=? OR src_host=?) LIMIT 1"
            return self.conn.execute(q, (tenant, value, value)).fetchone() is not None
        return self.conn.execute(q, (tenant, value)).fetchone() is not None

    def event_ids_exist(self, tenant: str, ids: list[str]) -> set[str]:
        if not ids:
            return set()
        marks = ",".join("?" * len(ids))
        rows = self.conn.execute(
            f"SELECT id FROM events WHERE tenant=? AND id IN ({marks})", (tenant, *ids)
        ).fetchall()
        return {r["id"] for r in rows}

    def tenants(self) -> list[str]:
        return [r[0] for r in self.conn.execute("SELECT DISTINCT tenant FROM events ORDER BY tenant")]

    # ------------------------------------------------------------------ alerts
    def alerts(self, tenant: str | None = None, limit: int = 2000) -> list[dict]:
        q = ("SELECT e.*, a.score, a.reasons FROM alerts a JOIN events e ON e.id = a.event_id"
             + (" WHERE e.tenant=?" if tenant else "") + " ORDER BY e.ts LIMIT ?")
        # Deliberately unretained: in a real SOC the alert records are small and kept, while
        # the raw telemetry behind them ages out. The ablation should limit investigation, not
        # hide that an alert ever fired.
        rows = self._raw.execute(q, (tenant, limit) if tenant else (limit,)).fetchall()
        out = []
        for r in rows:
            d = _row(r)
            d["tenant"] = r["tenant"]
            d["filter_score"] = round(r["score"], 3)
            d["filter_reasons"] = json.loads(r["reasons"])
            out.append(d)
        return out

    def get_events(self, tenant: str, event_ids: list[str]) -> dict:
        if err := self._bad_tenant(tenant):
            return err
        ids = event_ids[:50]
        marks = ",".join("?" * len(ids)) or "''"
        rows = self.conn.execute(
            f"SELECT * FROM events WHERE tenant=? AND id IN ({marks}) ORDER BY ts", (tenant, *ids)
        ).fetchall()
        return {"events": [_row(r) for r in rows], "not_found": sorted(set(ids) - {r["id"] for r in rows})}

    # --------------------------------------------------------------- timelines
    def host_timeline(self, tenant: str, host: str, start_ts: float, end_ts: float,
                      event_types: list[str] | None = None, exclude_common: bool = True,
                      limit: int = 80) -> dict:
        """Events on a host in a window. `exclude_common` hides processes that run on most hosts
        of the tenant (browsers, Office, system services) so the agent sees what's unusual."""
        if err := self._bad_tenant(tenant):
            return err
        if end_ts - start_ts > 3 * DAY:
            return {"error": "window too large; use at most 3 days"}
        q = "SELECT * FROM events WHERE tenant=? AND (host=? OR src_host=?) AND ts BETWEEN ? AND ?"
        args: list = [tenant, host, host, start_ts, end_ts]
        if event_types:
            q += f" AND event_type IN ({','.join('?' * len(event_types))})"
            args += event_types
        rows = self.conn.execute(q + " ORDER BY ts", args).fetchall()
        hidden = 0
        if exclude_common:
            common = self._common_processes(tenant)
            kept = []
            for r in rows:
                if (r["process"] or "").lower() in common and r["event_type"] in ("process_start", "network_conn") \
                        and not (r["dest_ip"] and self._dest_rare(tenant, r["dest_ip"])):
                    hidden += 1
                    continue
                kept.append(r)
            rows = kept
        truncated = len(rows) > limit
        return {
            "host": host, "from": when(start_ts), "to": when(end_ts),
            "events": [_row(r) for r in rows[:limit]],
            "hidden_common_events": hidden, "truncated": truncated,
        }

    def _common_processes(self, tenant: str) -> set[str]:
        if tenant in self._common_cache:
            return self._common_cache[tenant]
        hosts = self.conn.execute("SELECT COUNT(DISTINCT host) FROM events WHERE tenant=?", (tenant,)).fetchone()[0]
        rows = self.conn.execute(
            "SELECT lower(process) p, COUNT(DISTINCT host) n FROM events WHERE tenant=? AND event_type='process_start' "
            "GROUP BY lower(process)", (tenant,)
        ).fetchall()
        common = {r["p"] for r in rows if r["n"] >= max(3, 0.5 * hosts)}
        self._common_cache[tenant] = common
        return common

    def _dest_rare(self, tenant: str, ip: str) -> bool:
        n = self.conn.execute(
            "SELECT COUNT(DISTINCT host) FROM events WHERE tenant=? AND dest_ip=?", (tenant, ip)
        ).fetchone()[0]
        return n <= 2

    def entity_activity(self, tenant: str, entity_type: str, value: str, start_ts: float,
                        end_ts: float, limit: int = 60) -> dict:
        if err := self._bad_tenant(tenant):
            return err
        col = ENTITY_COLUMNS.get(entity_type)
        if col is None:
            return {"error": f"entity_type must be one of {sorted(ENTITY_COLUMNS)}"}
        rows = self.conn.execute(
            f"SELECT * FROM events WHERE tenant=? AND {col}=? AND ts BETWEEN ? AND ? ORDER BY ts",
            (tenant, value, start_ts, end_ts),
        ).fetchall()
        return {"entity": {entity_type: value}, "count": len(rows),
                "events": [_row(r) for r in rows[:limit]], "truncated": len(rows) > limit}

    # -------------------------------------------------------------- graph walks
    def process_lineage(self, tenant: str, host: str, event_id: str, window_s: float = 6 * HOUR) -> dict:
        """Ancestors and descendants of a process_start event on the same host."""
        if err := self._bad_tenant(tenant):
            return err
        root = self.conn.execute(
            "SELECT * FROM events WHERE tenant=? AND id=? AND host=?", (tenant, event_id, host)
        ).fetchone()
        if root is None:
            return {"error": f"event {event_id} not found on {host}"}
        proc = (root["process"] or "").lower()
        ts = root["ts"]

        ancestors, cur_parent, cur_ts = [], (root["parent_process"] or "").lower(), ts
        for _ in range(5):
            if not cur_parent:
                break
            r = self.conn.execute(
                "SELECT * FROM events WHERE tenant=? AND host=? AND event_type='process_start' "
                "AND lower(process)=? AND ts BETWEEN ? AND ? ORDER BY ts DESC LIMIT 1",
                (tenant, host, cur_parent, cur_ts - window_s, cur_ts),
            ).fetchone()
            if r is None:
                ancestors.append({"process": cur_parent, "note": "start event not in window"})
                break
            ancestors.append(_row(r))
            cur_parent, cur_ts = (r["parent_process"] or "").lower(), r["ts"]

        same_proc_activity = self.conn.execute(
            "SELECT * FROM events WHERE tenant=? AND host=? AND lower(process)=? AND ts BETWEEN ? AND ? "
            "AND id != ? ORDER BY ts LIMIT 30",
            (tenant, host, proc, ts, ts + window_s, event_id),
        ).fetchall()
        children = self.conn.execute(
            "SELECT * FROM events WHERE tenant=? AND host=? AND event_type='process_start' "
            "AND lower(parent_process)=? AND ts BETWEEN ? AND ? ORDER BY ts LIMIT 30",
            (tenant, host, proc, ts, ts + window_s),
        ).fetchall()
        return {
            "event": _row(root),
            "ancestors_nearest_first": ancestors,
            "activity_by_same_process": [_row(r) for r in same_proc_activity],
            "child_processes": [_row(r) for r in children],
        }

    def pivot(self, tenant: str, entity_type: str, value: str, start_ts: float, end_ts: float,
              max_hops: int = 2, max_nodes: int = 40) -> dict:
        """Breadth-first walk of the entity graph from one entity. Common processes and
        SaaS-wide destinations are pruned so the walk follows what's unusual."""
        if err := self._bad_tenant(tenant):
            return err
        if entity_type not in ENTITY_COLUMNS:
            return {"error": f"entity_type must be one of {sorted(ENTITY_COLUMNS)}"}
        common = self._common_processes(tenant)
        seen = {(entity_type, value)}
        frontier = [(entity_type, value)]
        edges: dict[tuple, dict] = {}
        for _hop in range(min(max_hops, 3)):
            nxt = []
            for kind, val in frontier:
                for nk, nv, rel, n, first, last in self._neighbours(tenant, kind, val, start_ts, end_ts, common):
                    key = (kind, val, rel, nk, nv)
                    edges[key] = {"from": f"{kind}:{val}", "rel": rel, "to": f"{nk}:{nv}",
                                  "events": n, "first": when(first), "last": when(last)}
                    if (nk, nv) not in seen and len(seen) < max_nodes:
                        seen.add((nk, nv))
                        nxt.append((nk, nv))
            frontier = nxt
        return {"start": f"{entity_type}:{value}", "nodes": sorted(f"{k}:{v}" for k, v in seen),
                "edges": list(edges.values())[:120], "node_limit_hit": len(seen) >= max_nodes}

    def _neighbours(self, tenant, kind, val, start, end, common):
        q = self.conn.execute
        out = []
        if kind == "host":
            for r in q("SELECT user, COUNT(*) n, MIN(ts) f, MAX(ts) l FROM events WHERE tenant=? AND host=? "
                       "AND event_type='auth_logon' AND ts BETWEEN ? AND ? AND user NOT IN ('SYSTEM','') GROUP BY user",
                       (tenant, val, start, end)):
                out.append(("user", r["user"], "logged_on_by", r["n"], r["f"], r["l"]))
            for r in q("SELECT src_host, logon_type, COUNT(*) n, MIN(ts) f, MAX(ts) l FROM events WHERE tenant=? "
                       "AND host=? AND src_host!='' AND ts BETWEEN ? AND ? GROUP BY src_host, logon_type",
                       (tenant, val, start, end)):
                out.append(("host", r["src_host"], f"remote_logon_from(type {r['logon_type']})", r["n"], r["f"], r["l"]))
            for r in q("SELECT host, logon_type, COUNT(*) n, MIN(ts) f, MAX(ts) l FROM events WHERE tenant=? "
                       "AND src_host=? AND ts BETWEEN ? AND ? GROUP BY host, logon_type",
                       (tenant, val, start, end)):
                out.append(("host", r["host"], f"remote_logon_to(type {r['logon_type']})", r["n"], r["f"], r["l"]))
            for r in q("SELECT lower(process) p, COUNT(*) n, MIN(ts) f, MAX(ts) l FROM events WHERE tenant=? AND host=? "
                       "AND event_type='process_start' AND ts BETWEEN ? AND ? GROUP BY lower(process)",
                       (tenant, val, start, end)):
                if r["p"] not in common:
                    out.append(("process", r["p"], "ran", r["n"], r["f"], r["l"]))
            for r in q("SELECT dest_ip, COUNT(*) n, MIN(ts) f, MAX(ts) l FROM events WHERE tenant=? AND host=? "
                       "AND dest_ip!='' AND ts BETWEEN ? AND ? GROUP BY dest_ip", (tenant, val, start, end)):
                if self._dest_rare(tenant, r["dest_ip"]):
                    out.append(("dest_ip", r["dest_ip"], "connected_to", r["n"], r["f"], r["l"]))
        elif kind in ("user", "process", "dest_ip", "file_hash"):
            col = ENTITY_COLUMNS[kind] if kind != "process" else "lower(process)"
            for r in q(f"SELECT host, COUNT(*) n, MIN(ts) f, MAX(ts) l FROM events WHERE tenant=? AND {col}=? "
                       "AND ts BETWEEN ? AND ? GROUP BY host", (tenant, val, start, end)):
                out.append(("host", r["host"], "seen_on", r["n"], r["f"], r["l"]))
            if kind == "process":
                for r in q("SELECT DISTINCT file_hash h FROM events WHERE tenant=? AND lower(process)=? AND file_hash!='' "
                           "AND ts BETWEEN ? AND ?", (tenant, val, start, end)):
                    out.append(("file_hash", r["h"], "has_hash", 1, start, end))
        return out

    # ---------------------------------------------------------- behaviour / stats
    def connection_pattern(self, tenant: str, host: str, dest_ip: str) -> dict:
        """Beaconing and volume analysis for one host -> destination pair over all memory."""
        if err := self._bad_tenant(tenant):
            return err
        rows = self.conn.execute(
            "SELECT ts, bytes_out, process FROM events WHERE tenant=? AND host=? AND dest_ip=? "
            "AND event_type='network_conn' ORDER BY ts", (tenant, host, dest_ip),
        ).fetchall()
        if not rows:
            return {"error": f"no connections from {host} to {dest_ip}"}
        ts = [r["ts"] for r in rows]
        b = [r["bytes_out"] for r in rows]
        gaps = [b2 - a for a, b2 in itertools.pairwise(ts)]
        out = {
            "host": host, "dest_ip": dest_ip, "connections": len(rows),
            "processes": sorted({r["process"] for r in rows}),
            "first": when(ts[0]), "last": when(ts[-1]),
            "bytes_out": {"median": int(statistics.median(b)), "max": max(b), "total": sum(b)},
        }
        if len(gaps) >= 5:
            mean = statistics.mean(gaps)
            cv = statistics.pstdev(gaps) / mean if mean else 0.0
            out["interval_s"] = {"mean": round(mean, 1), "coefficient_of_variation": round(cv, 3)}
            out["beacon_like"] = bool(cv < 0.5 and len(rows) >= 20)
        med = max(1, statistics.median(b))
        spikes = [{"when": when(r["ts"]), "bytes_out": r["bytes_out"]} for r in rows if r["bytes_out"] > 50 * med]
        if spikes:
            out["volume_spikes_over_50x_median"] = spikes[:10]
        return out

    def prevalence(self, tenant: str, entity_type: str, value: str) -> dict:
        """How common an entity is in this tenant, and (as counts only) across other tenants."""
        if err := self._bad_tenant(tenant):
            return err
        col = ENTITY_COLUMNS.get(entity_type)
        if col is None or entity_type == "host":
            return {"error": "entity_type must be one of process, file_hash, dest_ip, user"}
        c = "lower(process)" if entity_type == "process" else col
        v = value.lower() if entity_type == "process" else value
        r = self.conn.execute(
            f"SELECT COUNT(*) n, COUNT(DISTINCT host) h, MIN(ts) f, MAX(ts) l FROM events WHERE tenant=? AND {c}=?",
            (tenant, v),
        ).fetchone()
        hosts_total = self.conn.execute(
            "SELECT COUNT(DISTINCT host) FROM events WHERE tenant=?", (tenant,)
        ).fetchone()[0]
        other = self.conn.execute(
            f"SELECT COUNT(DISTINCT tenant) FROM events WHERE {c}=? AND tenant!=?", (v, tenant)
        ).fetchone()[0]
        return {
            entity_type: value, "events": r["n"], "hosts": r["h"], "hosts_in_tenant": hosts_total,
            "first_seen": when(r["f"]) if r["f"] is not None else None,
            "last_seen": when(r["l"]) if r["l"] is not None else None,
            "other_tenants_seen_in": other,
        }

    def logon_graph(self, tenant: str, start_ts: float, end_ts: float, user: str | None = None) -> dict:
        """Remote logons (src_host -> host) in a window: the lateral-movement graph."""
        if err := self._bad_tenant(tenant):
            return err
        q = ("SELECT src_host, host, user, logon_type, COUNT(*) n, MIN(ts) f, MAX(ts) l FROM events "
             "WHERE tenant=? AND event_type='auth_logon' AND src_host!='' AND ts BETWEEN ? AND ?")
        args: list = [tenant, start_ts, end_ts]
        if user:
            q += " AND user=?"
            args.append(user)
        rows = self.conn.execute(q + " GROUP BY src_host, host, user, logon_type ORDER BY f", args).fetchall()
        by_user: dict[str, int] = defaultdict(int)
        for r in rows:
            by_user[r["user"]] += 1
        # Fan-out from one source host is the shape of both psexec attacks and patch windows.
        return {
            "edges": [{"from": r["src_host"], "to": r["host"], "user": r["user"],
                       "logon_type": r["logon_type"], "count": r["n"],
                       "first": when(r["f"]), "last": when(r["l"])} for r in rows[:100]],
            "distinct_targets_per_user": dict(by_user),
            "truncated": len(rows) > 100,
        }

    # ------------------------------------------------------------ vector memory
    def similar_incidents(self, text: str, k: int = 3, tenant: str | None = None) -> dict:
        rows = self.conn.execute(
            "SELECT id, tenant, title, severity, summary, source, vector FROM incidents"
        ).fetchall()
        if not rows:
            return {"incidents": []}
        q = embed(text)
        sims = [(float(np.dot(q, from_blob(r["vector"]))), r) for r in rows]
        sims.sort(key=lambda x: -x[0])
        out = []
        for s, r in sims[: max(1, min(k, 10))]:
            if math.isclose(s, 0.0):
                continue
            item = {"id": r["id"], "similarity": round(s, 3), "title": r["title"],
                    "severity": r["severity"], "source": r["source"]}
            # Other tenants' incidents are visible only as patterns, never their details.
            if tenant is None or r["tenant"] == tenant:
                item["summary"] = r["summary"][:600]
            else:
                item["note"] = "incident from another tenant; details withheld"
            out.append(item)
        return {"incidents": out}
