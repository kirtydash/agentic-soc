"""Streaming feature extraction. Stateful per tenant; never reads `event.label`.

Features are the cheap signals an analyst would glance at first: is this process / parent-child
pair / destination rare for this tenant, is it new on this host, is the command line long,
high-entropy or encoded, is it a LOLBin, is it off-hours, is it a remote logon from somewhere
new. Counts update online, so something seen often enough stops being rare (realistic drift,
and the reason a slow beacon eventually looks normal to the filter: memory has to catch it).
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict

from aal.gen.schema import LogEvent, hour_of

LOLBINS = frozenset({
    "powershell.exe", "cmd.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe",
    "schtasks.exe", "wmic.exe", "psexec.exe", "bitsadmin.exe", "net.exe", "nltest.exe",
    "7z.exe", "rclone.exe",
})
EVENT_TYPES = ("process_start", "network_conn", "file_write", "auth_logon", "registry_set")
_ENCODED = re.compile(r"-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{40,}", re.IGNORECASE)

FEATURE_NAMES = (
    "proc_rarity", "pair_rarity", "new_proc_on_host", "cmd_entropy", "cmd_len_log",
    "encoded", "lolbin", "dest_rarity", "bytes_out_log", "off_hours", "remote_logon",
    "new_user_on_host", "type_rarity",
)
# Event type is a rarity, not a one-hot: Isolation Forest can't split on a column that is
# constant in training, so a type never seen on day 0 (e.g. registry_set) would be invisible.


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


class _TenantStats:
    def __init__(self) -> None:
        self.proc: Counter[str] = Counter()
        self.pair: Counter[tuple[str, str]] = Counter()
        self.dest: Counter[str] = Counter()
        self.types: Counter[str] = Counter()
        self.host_procs: dict[str, set[str]] = defaultdict(set)
        self.host_users: dict[str, set[str]] = defaultdict(set)
        self.total = 0
        self.net_total = 0


class FeatureExtractor:
    def __init__(self) -> None:
        self._t: dict[str, _TenantStats] = defaultdict(_TenantStats)

    @staticmethod
    def _rarity(count: int, total: int) -> float:
        return -math.log((count + 1) / (total + 2))

    def extract(self, e: LogEvent) -> list[float]:
        s = self._t[e.tenant]
        proc = e.process.lower()
        parent = e.parent_process.lower()
        has_proc = e.event_type == "process_start"
        cmd = e.command_line or e.file_path
        hour = hour_of(e.ts)
        return [
            self._rarity(s.proc[proc], s.total) if has_proc else 0.0,
            self._rarity(s.pair[(parent, proc)], s.total) if has_proc else 0.0,
            float(has_proc and proc not in s.host_procs[e.host]),
            _entropy(cmd),
            math.log1p(len(cmd)),
            float(bool(_ENCODED.search(e.command_line))),
            float(proc in LOLBINS),
            self._rarity(s.dest[e.dest_ip], s.net_total) if e.dest_ip else 0.0,
            math.log1p(e.bytes_out),
            float(hour < 7 or hour >= 20),
            float(e.logon_type in (3, 10) and bool(e.src_host)) * (2.0 if e.logon_type == 10 else 1.0),
            float(e.event_type == "auth_logon" and e.user not in s.host_users[e.host]),
            self._rarity(s.types[e.event_type], s.total),
        ]

    def update(self, e: LogEvent) -> None:
        s = self._t[e.tenant]
        s.total += 1
        s.types[e.event_type] += 1
        if e.event_type == "process_start":
            proc = e.process.lower()
            s.proc[proc] += 1
            s.pair[(e.parent_process.lower(), proc)] += 1
            s.host_procs[e.host].add(proc)
        if e.dest_ip:
            s.dest[e.dest_ip] += 1
            s.net_total += 1
        if e.event_type == "auth_logon":
            s.host_users[e.host].add(e.user)

    def extract_and_update(self, e: LogEvent) -> list[float]:
        x = self.extract(e)
        self.update(e)
        return x
