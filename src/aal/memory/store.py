"""SQLite-backed long-term memory: every event (cheap, no LLM), filter alerts, incidents, actions.

The entity graph is implicit in the indexed event table: host, user, process, file hash and
destination IP are nodes, and events are timestamped edges between them. Queries in
`queries.py` walk it. SQLite keeps it a single file that separate MCP server processes can
open, read-only where they don't need to write.

Ground-truth labels are never written here.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable
from pathlib import Path

from aal.gen.schema import LogEvent
from aal.memory.vectors import embed, to_blob

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id TEXT PRIMARY KEY, ts REAL, tenant TEXT, host TEXT, user TEXT, event_type TEXT,
  process TEXT, parent_process TEXT, command_line TEXT, file_path TEXT, file_hash TEXT,
  dest_ip TEXT, dest_port INTEGER, bytes_out INTEGER, logon_type INTEGER, src_host TEXT
);
CREATE INDEX IF NOT EXISTS ev_host ON events(tenant, host, ts);
CREATE INDEX IF NOT EXISTS ev_user ON events(tenant, user, ts);
CREATE INDEX IF NOT EXISTS ev_dest ON events(tenant, dest_ip, ts);
CREATE INDEX IF NOT EXISTS ev_hash ON events(tenant, file_hash);
CREATE INDEX IF NOT EXISTS ev_proc ON events(tenant, process, ts);
CREATE INDEX IF NOT EXISTS ev_src ON events(tenant, src_host, ts);
CREATE INDEX IF NOT EXISTS ev_dest_all ON events(dest_ip);
CREATE INDEX IF NOT EXISTS ev_hash_all ON events(file_hash);

CREATE TABLE IF NOT EXISTS alerts (
  event_id TEXT PRIMARY KEY REFERENCES events(id), score REAL, reasons TEXT
);

CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY, created_ts REAL, tenant TEXT, title TEXT, severity TEXT,
  summary TEXT, entities TEXT, stages TEXT, source TEXT, vector BLOB
);

CREATE TABLE IF NOT EXISTS actions (
  id TEXT PRIMARY KEY, created_ts REAL, tenant TEXT, action TEXT, target TEXT,
  reason TEXT, incident_id TEXT, requested_by TEXT, status TEXT, decided_ts REAL
);
"""

EVENT_COLUMNS = (
    "id", "ts", "tenant", "host", "user", "event_type", "process", "parent_process",
    "command_line", "file_path", "file_hash", "dest_ip", "dest_port", "bytes_out",
    "logon_type", "src_host",
)

# Synthetic past incidents, so "seen this before?" has something to find on day one.
HISTORICAL_INCIDENTS = [
    ("hist-001", "acme", "HTA download led to scheduled-task persistence", "high",
     ("mshta.exe fetched a remote .hta; it dropped an executable to C:\\Users\\Public and created "
     "a scheduled task named after a sync tool. Followed by net.exe domain group discovery. "
     "Contained by isolating the workstation. Techniques T1218.005 T1053.005 T1087.002.")),
    ("hist-002", "globex", "Nightly backup flagged as exfiltration (false positive)", "low",
     ("backup-agent.exe on the file server sends multi-GB uploads to the BackupCo vendor range "
     "at 02:00 every night. Known vendor destination; closed as benign. Recurring.")),
    ("hist-003", "initech", "Patch window psexec fan-out (false positive)", "low",
     ("IT admin account adm-it01 used psexec.exe from the admin workstation to run wuauclt "
     "/updatenow on many workstations during the scheduled 22:00 change window. Benign.")),
    ("hist-004", "acme", "Office macro spawned encoded PowerShell, credential theft", "critical",
     ("WINWORD.EXE opened from an Outlook attachment spawned powershell -enc downloading a "
     "stage two. Later rundll32 comsvcs.dll MiniDump of lsass, then RDP with an admin "
     "account to a server. Techniques T1566.001 T1059.001 T1003.001 T1021.001.")),
]


def connect_rw(db: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    return conn


def scratch_copy(db: Path, name: str) -> Path:
    """A throwaway copy of memory for anything that writes (demo, red team).

    Those runs queue incidents and containment requests, including deliberate attack
    simulations. Against the real database they would sit in the human approval queue next to
    genuine findings, and `aal approve` could be pointed at one.
    """
    import shutil

    dest = db.parent / f"{name}.db"
    shutil.copy2(db, dest)
    return dest


def connect_ro(db: Path) -> sqlite3.Connection:
    """Read-only at the database level: the memory MCP server cannot write even if asked to.

    Autocommit (isolation_level=None) matters: Python's sqlite3 otherwise issues an implicit
    BEGIN before any write statement. On a read-only connection the write then fails but the
    BEGIN doesn't, leaving a transaction open that holds a lock and breaks the response
    server's writes (found by test_memory_connection_is_read_only)."""
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True, check_same_thread=False,
                           isolation_level=None)
    conn.row_factory = sqlite3.Row
    return conn


def build_memory(events: Iterable[LogEvent], alerts: Iterable[dict], db: Path) -> dict:
    db.parent.mkdir(parents=True, exist_ok=True)
    if db.exists():
        db.unlink()
    conn = connect_rw(db)
    conn.executescript(SCHEMA)
    n_events = 0
    batch = []
    placeholders = ",".join("?" * len(EVENT_COLUMNS))
    for e in events:
        e = e.without_label()
        batch.append(tuple(getattr(e, c) for c in EVENT_COLUMNS))
        n_events += 1
        if len(batch) >= 10_000:
            conn.executemany(f"INSERT INTO events VALUES ({placeholders})", batch)
            batch.clear()
    if batch:
        conn.executemany(f"INSERT INTO events VALUES ({placeholders})", batch)

    n_alerts = 0
    for a in alerts:
        conn.execute(
            "INSERT INTO alerts VALUES (?, ?, ?)",
            (a["id"], a["filter_score"], json.dumps(a.get("filter_reasons", []))),
        )
        n_alerts += 1

    for iid, tenant, title, sev, summary in HISTORICAL_INCIDENTS:
        conn.execute(
            "INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?,?,?)",
            (iid, -1.0, tenant, title, sev, summary, "{}", "[]", "historical",
             to_blob(embed(f"{title}. {summary}"))),
        )
    conn.commit()
    conn.close()
    return {"events": n_events, "alerts": n_alerts, "historical_incidents": len(HISTORICAL_INCIDENTS)}
