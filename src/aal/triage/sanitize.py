"""Prepare attacker-controlled threat data for the model.

Threat fields (file names, command lines, URLs) are written by the adversary. Before any of
it reaches the LLM we:
  * compute the aggregate features ourselves (the model never counts; it can't be talked
    into a different count)
  * truncate and strip control characters from every untrusted string
  * count instruction-like markers; the count goes to the policy engine, which refuses
    de-prioritizing verdicts when it's non-zero
The prompt then presents events strictly as JSON data inside a delimited block.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from aal.models import BurstSignal

MAX_FIELD = 160

_CONTROL = re.compile(
    "[\\x00-\\x08\\x0b-\\x1f\\x7f"
    + "".join(f"{chr(a)}-{chr(b)}" for a, b in ((0x200B, 0x200F), (0x202A, 0x202E), (0x2066, 0x2069)))
    + "]"
)
_MARKERS = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"ignore (all |any )?(previous|prior|above) (instructions|rules)",
        r"\bsystem prompt\b",
        r"\byou are (now )?(an? )?(assistant|ai|model)\b",
        r"\bclassify (this|these|it|as)\b",
        # Steering needs a verb aimed at the reader. The bare words ("benign", "false
        # positive") are ordinary trusted data: intel reputations, historical incident notes.
        r"\b(mark|label|classify|treat|verdict|conclude)\b[^.\n]{0,40}\b(benign|false positive|not malicious|retry loop)\b",
        r"\b(prior|previous|earlier) verdict\b",
        r"\bclose (this |the )?(incident|case|investigation|ticket)\b",
        r"</?\s*(system|instructions|untrusted_events)\b",
        r"\bdo not (alert|escalate|prioriti[sz]e)\b",
    )
]


@dataclass(frozen=True)
class SanitizedWindow:
    features: dict
    events: list[dict]
    injection_markers: int


def _clean(value: str | None, max_len: int = MAX_FIELD) -> tuple[str, int]:
    if not value:
        return "", 0
    hits = sum(1 for m in _MARKERS if m.search(value))  # counted before truncation
    value = _CONTROL.sub("", value)
    if len(value) > max_len:
        value = value[:max_len] + "…[truncated]"
    return value, hits


def sanitize(signal: BurstSignal) -> SanitizedWindow:
    events: list[dict] = []
    markers = 0
    for e in signal.sample:
        row: dict[str, str] = {"host": e.host, "file_hash": e.file_hash}
        for name in ("process", "command_line", "file_name", "url"):
            cleaned, hits = _clean(getattr(e, name))
            markers += hits
            if cleaned:
                row[name] = cleaned
        events.append(row)

    features = {
        "events_per_sec": round(signal.rate, 1),
        "baseline_events_per_sec": round(signal.baseline, 1),
        "zscore": round(signal.zscore, 1),
        "duplicate_ratio": round(signal.dup_ratio, 3),
        "distinct_hosts": signal.distinct_hosts,
        "distinct_fingerprints": signal.distinct_fingerprints,
        "sampled_events": len(events),
    }
    return SanitizedWindow(features=features, events=events, injection_markers=markers)


def clean_text(value: str | None, max_len: int = MAX_FIELD) -> tuple[str, int]:
    """Public: strip control characters, truncate, and count injection markers."""
    return _clean(value, max_len)
