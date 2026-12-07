"""Event stream I/O. JSONL on disk stands in for a Kafka topic.

`replay` yields events lazily in timestamp order and can pace them against the wall clock,
so the same pipeline code runs as a batch job (tests, evals) or as a live demo stream.
Swapping in a real broker means replacing this module, not the consumers.
"""

from __future__ import annotations

import time
from collections.abc import Iterable, Iterator
from pathlib import Path

from aal.gen.schema import LogEvent


def write_events(events: Iterable[LogEvent], path: Path) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with path.open("w") as f:
        for e in events:
            f.write(e.to_json() + "\n")
            n += 1
    return n


def read_events(path: Path) -> Iterator[LogEvent]:
    with path.open() as f:
        for line in f:
            if line.strip():
                yield LogEvent.from_json(line)


def replay(events: Iterable[LogEvent], speedup: float | None = None) -> Iterator[LogEvent]:
    """Yield events in order; with `speedup`, sleep so 1 simulated second = 1/speedup real seconds."""
    start_wall = time.monotonic()
    first_ts: float | None = None
    for e in events:
        if speedup:
            first_ts = e.ts if first_ts is None else first_ts
            due = (e.ts - first_ts) / speedup
            lag = due - (time.monotonic() - start_wall)
            if lag > 0:
                time.sleep(lag)
        yield e
