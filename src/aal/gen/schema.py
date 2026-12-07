"""Endpoint/auth/network log event, modelled loosely on EDR telemetry.

`label` is ground truth for evaluation only. Anything downstream of the generator (filter,
memory, agents) must work on `without_label()` copies; tests enforce that the filter's
output doesn't change when labels are stripped.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field, replace

DAY = 86_400.0
HOUR = 3_600.0


def day_of(ts: float) -> int:
    return int(ts // DAY)


def hour_of(ts: float) -> float:
    return (ts % DAY) / HOUR


@dataclass(frozen=True)
class Label:
    kind: str  # benign | attack | hard_negative | injection
    attack_id: str | None = None
    stage: str | None = None  # ATT&CK tactic, e.g. "lateral_movement"
    technique: str | None = None  # ATT&CK technique id, e.g. "T1021.001"


@dataclass
class LogEvent:
    ts: float  # seconds since simulation start (day 0 = Monday 00:00)
    tenant: str
    host: str
    user: str
    event_type: str  # process_start | network_conn | file_write | auth_logon | registry_set
    process: str = ""
    parent_process: str = ""
    command_line: str = ""
    file_path: str = ""
    file_hash: str = ""
    dest_ip: str = ""
    dest_port: int = 0
    bytes_out: int = 0
    logon_type: int = 0  # 2 interactive, 3 network, 10 remote interactive (RDP)
    src_host: str = ""
    id: str = ""
    label: Label | None = field(default=None, compare=False)

    def without_label(self) -> LogEvent:
        return replace(self, label=None)

    def to_json(self) -> str:
        d = asdict(self)
        d["_label"] = d.pop("label")
        return json.dumps(d, ensure_ascii=True)

    @classmethod
    def from_json(cls, line: str) -> LogEvent:
        d = json.loads(line)
        raw = d.pop("_label", None)
        return cls(**d, label=Label(**raw) if raw else None)
