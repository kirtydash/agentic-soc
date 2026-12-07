"""Campaign fingerprinting and dedupe: collapse N related threats into one enrichment call.

v0 fingerprint = file hash, else the command line with volatile tokens (numbers, GUIDs,
temp paths) stripped. Day-2 upgrade path: add process-lineage and an embedding-similarity
merge for near-duplicates (see docs/plan.md).
"""

from __future__ import annotations

import re

from aal.models import ThreatEvent

_VOLATILE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\b\d+\b|\\temp\\\S+|/tmp/\S+",
    re.IGNORECASE,
)


def fingerprint(event: ThreatEvent) -> str:
    if event.file_hash:
        return f"h:{event.file_hash}"
    return "c:" + _VOLATILE.sub("#", event.command_line.lower()).strip()


class CampaignDeduper:
    """Remembers which (tenant, fingerprint) pairs were enriched recently.

    A duplicate is attached to the existing campaign instead of costing an API call.
    Expiry is time-based so a long campaign is periodically re-enriched.
    """

    def __init__(self, ttl_s: float = 60.0) -> None:
        self.ttl_s = ttl_s
        self._seen: dict[tuple[str, str], float] = {}

    def is_duplicate(self, event: ThreatEvent) -> bool:
        key = (event.tenant_id, fingerprint(event))
        ts = self._seen.get(key)
        return ts is not None and event.ts - ts < self.ttl_s

    def mark_enriched(self, event: ThreatEvent) -> None:
        self._seen[(event.tenant_id, fingerprint(event))] = event.ts
