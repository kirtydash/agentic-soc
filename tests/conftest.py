"""Shared fixtures: one generated world, its memory database, and in-process MCP servers."""

import json
import os
from types import SimpleNamespace

import pytest

from aal.filter import HybridFilter
from aal.gen import GenConfig, day_of, generate
from aal.memory import MemoryQueries, build_memory


# ---------------------------------------------------------------- fixtures
@pytest.fixture(scope="module")
def world(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("world")
    events = generate(GenConfig(workstations=12, seed=11))
    warm = [e for e in events if day_of(e.ts) == 0]
    train = [e for e in events if day_of(e.ts) == 1]
    rest = [e for e in events if day_of(e.ts) >= 2]
    alerts = []
    for s in HybridFilter().fit(train, warm).run(rest):
        if s.passed:
            row = json.loads(s.event.without_label().to_json())
            row.pop("_label")
            row["filter_score"], row["filter_reasons"] = s.score, list(s.reasons)
            alerts.append(row)
    db = tmp / "memory.db"
    build_memory(events, alerts, db)
    return SimpleNamespace(events=events, db=db, tmp=tmp, mem=MemoryQueries(db))


@pytest.fixture(scope="module")
def servers(world):
    """In-process MCP servers pointed at the test world. Module-scoped so module-scoped
    fixtures (like the offline crew run) can use them; the env is restored afterwards."""
    previous = {k: os.environ.get(k) for k in ("AAL_MEMORY_DB", "AAL_AUDIT_LOG")}
    os.environ["AAL_MEMORY_DB"] = str(world.db)
    os.environ["AAL_AUDIT_LOG"] = str(world.tmp / "audit.jsonl")
    from aal.mcp_servers import intel_server, memory_server, response_server

    memory_server._mem = None
    response_server._mem = None
    yield {"memory": memory_server.server, "intel": intel_server.server,
           "response": response_server.server}
    for key, value in previous.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value
