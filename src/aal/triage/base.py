from __future__ import annotations

from typing import Protocol

from aal.models import BurstSignal, Verdict
from aal.triage.sanitize import SanitizedWindow


class Triager(Protocol):
    name: str

    def triage(self, signal: BurstSignal, window: SanitizedWindow) -> Verdict | None:
        """Return a verdict, or None on failure/refusal. None must be safe: policy falls back."""
        ...
