"""Deterministic alert correlation: group filter alerts into clusters before any LLM call.

Links (union-find, per tenant):
  * same host, consecutive alerts at most `host_gap_s` apart
  * an alert whose source host (remote logon) or command line (\\\\host) names another host
    that also has an alert within `link_window_s`

The patch window (psexec to 15 hosts) collapses into one cluster; an attack's foothold and the
servers it moved to collapse into one; unrelated one-off alerts stay singletons. Clusters are
ranked so the Commander sees the most suspicious first.
"""

from __future__ import annotations

import itertools
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field

_UNC = re.compile(r"\\\\([A-Za-z0-9\-_.]+)")


@dataclass
class Cluster:
    id: str
    tenant: str
    alerts: list[dict] = field(default_factory=list)

    @property
    def hosts(self) -> list[str]:
        return sorted({a["host"] for a in self.alerts})

    @property
    def rank(self) -> float:
        top = max(a["filter_score"] for a in self.alerts)
        reasons = {r for a in self.alerts for r in a["filter_reasons"]}
        return round(min(top, 2.0) + 0.15 * math.log1p(len(self.alerts)) + 0.05 * len(reasons), 3)

    def summary(self) -> dict:
        """What the Commander sees. Structured only: no command lines, paths or other free text."""
        reasons = Counter(r for a in self.alerts for r in a["filter_reasons"])
        procs = Counter((a.get("process") or a.get("event_type", ""))[:40] for a in self.alerts)
        ts = [a["ts"] for a in self.alerts]
        return {
            "cluster_id": self.id, "tenant": self.tenant, "hosts": self.hosts[:20],
            "host_count": len(self.hosts), "alerts": len(self.alerts),
            "first": self.alerts[0]["when"], "last": self.alerts[-1]["when"],
            "span_hours": round((max(ts) - min(ts)) / 3600, 1), "rank": self.rank,
            "reasons": dict(reasons.most_common(8)), "processes": dict(procs.most_common(8)),
            "users": sorted({a.get("user", "") for a in self.alerts} - {"", "SYSTEM"})[:10],
        }


def correlate(alerts: list[dict], host_gap_s: float = 6 * 3600, link_window_s: float = 3600) -> list[Cluster]:
    parent = list(range(len(alerts)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(a: int, b: int) -> None:
        parent[find(a)] = find(b)

    by_host: dict[tuple[str, str], list[int]] = defaultdict(list)
    for i, a in enumerate(alerts):
        by_host[(a["tenant"], a["host"])].append(i)
    for idx in by_host.values():
        idx.sort(key=lambda i: alerts[i]["ts"])
        for x, y in itertools.pairwise(idx):
            if alerts[y]["ts"] - alerts[x]["ts"] <= host_gap_s:
                union(x, y)

    for i, a in enumerate(alerts):
        named = set(_UNC.findall(a.get("command_line", "")))
        if a.get("src_host"):
            named.add(a["src_host"])
        for host in named:
            for j in by_host.get((a["tenant"], host), []):
                if abs(alerts[j]["ts"] - a["ts"]) <= link_window_s:
                    union(i, j)

    groups: dict[int, list[int]] = defaultdict(list)
    for i in range(len(alerts)):
        groups[find(i)].append(i)
    clusters = []
    for members in groups.values():
        members.sort(key=lambda i: alerts[i]["ts"])
        first = alerts[members[0]]
        clusters.append(Cluster(id="", tenant=first["tenant"], alerts=[alerts[i] for i in members]))
    clusters.sort(key=lambda c: -c.rank)
    for n, c in enumerate(clusters, 1):
        c.id = f"c{n:03d}"
    return clusters
