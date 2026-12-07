"""Shared domain types. Plain dataclasses for the hot path, pydantic only at the LLM boundary."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class BurstKind(str, Enum):
    CAMPAIGN = "campaign"  # real attack: many related threats across hosts
    LOOP = "loop"  # broken app / retry storm: near-identical payloads, few hosts
    ABUSE = "abuse"  # deliberate flooding: high-entropy noise, often to hide something
    BENIGN = "benign"  # elevated but normal
    UNKNOWN = "unknown"


class ActionType(str, Enum):
    PRIORITIZE = "prioritize"  # raise the tenant's rate multiplier (bounded by a ceiling)
    DEDUPE = "dedupe"  # collapse events by campaign fingerprint before calling the API
    THROTTLE = "throttle"  # lower the tenant's rate multiplier (bounded by a floor)
    ALERT = "alert"  # emit a human-facing alert; never changes limits
    NONE = "none"


@dataclass(frozen=True)
class ThreatEvent:
    tenant_id: str
    ts: float
    host: str
    process: str
    command_line: str
    file_hash: str
    file_name: str
    url: str | None = None
    # Scenario label for scoring only. Never shown to triage.
    ground_truth: BurstKind | None = None


@dataclass(frozen=True)
class BurstSignal:
    """What the detector hands to triage. Aggregates are computed by us, not the model."""

    tenant_id: str
    ts: float
    rate: float
    baseline: float
    zscore: float
    dup_ratio: float
    distinct_hosts: int
    distinct_fingerprints: int
    sample: tuple[ThreatEvent, ...] = field(default=())


@dataclass(frozen=True)
class Verdict:
    kind: BurstKind
    confidence: float
    actions: tuple[ActionType, ...]
    rationale: str = ""
    source: str = "heuristic"  # heuristic | llm | fallback


@dataclass(frozen=True)
class TenantLimits:
    """The only thing the policy engine is allowed to change."""

    rate_multiplier: float = 1.0
    dedupe: bool = False
    priority: bool = False
