from __future__ import annotations

import json
import os
import time
from pathlib import Path


def db_path() -> Path:
    return Path(os.environ.get("AAL_MEMORY_DB", "data/memory.db"))


def retention_s() -> float | None:
    """Ablation knob: how far back investigation queries may see, in hours."""
    hours = os.environ.get("AAL_MEMORY_RETENTION_H")
    return float(hours) * 3600 if hours else None


def audit_path() -> Path:
    return Path(os.environ.get("AAL_AUDIT_LOG", "data/audit.jsonl"))


def audit(server: str, tool: str, args: dict, outcome: str) -> None:
    """Server-side audit line. The gateway writes its own; both exist so a compromised client
    can't hide a write, and a compromised server can't hide a call."""
    path = audit_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as f:
        f.write(json.dumps({"t": time.time(), "side": "server", "server": server, "tool": tool,
                            "args": args, "outcome": outcome}) + "\n")
