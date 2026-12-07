"""Memory ablation: retention clipping, the no-memory arm, and the shape of the result."""

import asyncio

import pytest

from aal.evals.ablate import ARMS, deltas, run_arm
from aal.evals.score import load_truth
from aal.gen.schema import DAY, HOUR
from aal.memory import MemoryQueries
from aal.stream import write_events


@pytest.fixture(scope="module")
def truth_path(world, tmp_path_factory):
    path = tmp_path_factory.mktemp("ablate") / "events.jsonl"
    write_events(world.events, path)
    return path


class TestRetention:
    def test_clips_investigation_queries_but_keeps_the_alert_feed(self, world):
        full = MemoryQueries(world.db)
        limited = MemoryQueries(world.db, retention_s=4 * HOUR)
        assert len(limited.alerts()) == len(full.alerts()), "alerts outlive raw telemetry"
        tenant = full.tenants()[0]
        old = full.host_timeline(tenant, f"{tenant}-ws-001", 0, 2 * DAY)
        new = limited.host_timeline(tenant, f"{tenant}-ws-001", 0, 2 * DAY)
        assert len(new["events"]) < len(old["events"])

    def test_cutoff_is_measured_back_from_the_newest_event(self, world):
        limited = MemoryQueries(world.db, retention_s=DAY)
        newest = MemoryQueries(world.db).conn.execute("SELECT MAX(ts) FROM events").fetchone()[0]
        assert limited.cutoff == pytest.approx(newest - DAY)

    def test_a_query_added_later_cannot_forget_retention(self, world):
        """Enforcement is at the connection, so any SQL reading events is clipped."""
        limited = MemoryQueries(world.db, retention_s=HOUR)
        rows = limited.conn.execute("SELECT MIN(ts) FROM events").fetchone()
        assert rows[0] >= limited.cutoff


class TestArms:
    def test_alerts_only_arm_has_its_memory_calls_refused(self, truth_path, world):
        async def go():
            return await run_arm("alerts-only", world.db, load_truth(truth_path),
                                 world.tmp / "audit.jsonl",
                                 lambda: __import__("aal.agents.offline", fromlist=["x"]).OfflineClient(2), 2)

        result = asyncio.run(go())
        assert result["memory_calls_refused"] > 0
        assert result["approx_cost_usd"] == 0.0

    def test_removing_memory_never_helps(self, truth_path, world):
        from aal.agents.offline import OfflineClient

        async def go():
            out = []
            for name in ("full", "alerts-only"):
                out.append(await run_arm(name, world.db, load_truth(truth_path),
                                         world.tmp / "audit.jsonl",
                                         lambda: OfflineClient(3), 3))
            return out

        results = asyncio.run(go())
        full, ablated = results[0], results[1]
        assert ablated["stage_recall_pct"] <= full["stage_recall_pct"]
        assert ablated["campaign_linking_pct"] <= full["campaign_linking_pct"]
        d = deltas(results)["alerts-only"]
        assert d["stage_recall_lost_pts"] >= 0

    def test_every_arm_changes_exactly_one_thing(self):
        """Arms must differ from `full` in one dimension, or the comparison means nothing."""
        full = ARMS["full"]
        for name, arm in ARMS.items():
            if name == "full":
                continue
            changed = [k for k in arm if arm[k] != full[k]]
            assert len(changed) == 1, f"{name} changes {changed}"
