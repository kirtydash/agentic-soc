"""The no-LLM baseline crew and the ground-truth scorer."""

import asyncio
import json

import pytest

from aal.agents.crew import Crew, CrewConfig
from aal.agents.gateway import MCPHub
from aal.agents.offline import OfflineClient
from aal.evals.score import load_truth, score
from aal.stream import write_events
from tests.helpers import _pins


@pytest.fixture(scope="module")
def offline_run(world, servers, tmp_path_factory):
    tmp = tmp_path_factory.mktemp("offline")
    events_path = tmp / "events.jsonl"
    audit = world.tmp / "audit.jsonl"
    write_events(world.events, events_path)

    async def go():
        path = await _pins(servers, tmp)
        async with MCPHub(targets=servers, pins_path=path) as hub:
            # Same file both sides use: in-process servers resolve AAL_AUDIT_LOG at call time.
            crew = Crew(OfflineClient(4), hub, world.mem, CrewConfig(max_investigations=4),
                        audit_path=audit)
            return await crew.run()

    report = asyncio.run(go())
    return report, score(report, load_truth(events_path)), audit


class TestOfflineCrew:
    def test_runs_end_to_end_without_api_calls(self, offline_run):
        report, _, _ = offline_run
        assert report["usage_tokens"] == {"input": 0, "output": 0, "cache_read": 0}
        assert report["approx_cost_usd"] == 0.0
        assert report["commander"]["outcome"] == "submitted"
        assert report["investigations"], "the baseline must actually investigate something"

    def test_every_cluster_gets_a_disposition(self, offline_run):
        report, _, _ = offline_run
        assert all(c.get("disposition") for c in report["clusters"].values())
        assert "unhandled" not in {c["disposition"] for c in report["clusters"].values()}

    def test_uninvestigated_ranked_clusters_escalate_not_dismissed_as_low_risk(self, offline_run):
        report, _, _ = offline_run
        reasons = {c.get("reason") for c in report["clusters"].values() if c.get("disposition") == "dismissed"}
        assert "low_risk_singleton" not in reasons
        assert reasons <= {"escalate_to_human", "covered_by_investigation", "benign_per_investigation"}

    def test_containment_is_queued_never_executed(self, offline_run):
        report, _, _ = offline_run
        statuses = {a["status"] for r in report["responses"].values() for a in r["actions_for_tenant"]}
        assert statuses <= {"pending_approval"}

    def test_audit_covers_every_write(self, offline_run):
        _report, _, audit = offline_run
        lines = [json.loads(line) for line in audit.read_text().splitlines()]
        writes = [line for line in lines if "response__" in line.get("tool", "")
                  or line.get("server") == "response"]
        assert writes, "writes must be audited"
        assert {"gateway", "server"} <= {line["side"] for line in writes}, "both sides must log"


class TestScorer:
    def test_detects_attacks_and_reports_misses_honestly(self, offline_run):
        _, s, _ = offline_run
        assert set(s["attacks"]) == {"A-phish-exfil", "B-lolbin-lateral", "C-slow-beacon"}
        for a in s["attacks"].values():
            assert len(a["stages_found"]) + len(a["stages_missed"]) == a["stages_total"]

    def test_deterministic_baseline_never_hallucinates(self, offline_run):
        _, s, _ = offline_run
        assert s["hallucinated_items"] == 0

    def test_campaign_linking_penalises_a_split_campaign(self, world):
        """Two investigations each holding half an attack must not score as full linking."""
        truth = {"events": {"e1": {"kind": "attack", "attack_id": "X", "stage": "execution"},
                            "e2": {"kind": "attack", "attack_id": "X", "stage": "exfiltration"}},
                 "stages": {"X": {"execution", "exfiltration"}}, "hosts": {"X": ["h"]},
                 "first_ts": {"X": 0.0}, "injected": set()}
        split = {"investigations": {
            "a": {"id": "a", "findings": {"verdict": "malicious", "stages": [
                {"event_ids": ["e1"]}], "hosts": [], "users": [], "iocs": []}, "dropped": []},
            "b": {"id": "b", "findings": {"verdict": "malicious", "stages": [
                {"event_ids": ["e2"]}], "hosts": [], "users": [], "iocs": []}, "dropped": []}}}
        joined = {"investigations": {
            "a": {"id": "a", "findings": {"verdict": "malicious", "stages": [
                {"event_ids": ["e1", "e2"]}], "hosts": [], "users": [], "iocs": []}, "dropped": []}}}
        s_split, s_join = score(split, truth), score(joined, truth)
        assert s_split["stage_recall_pct"] == s_join["stage_recall_pct"] == 100.0
        assert s_split["campaign_linking_pct"] == 50.0
        assert s_join["campaign_linking_pct"] == 100.0
        assert s_split["attacks"]["X"]["split_across_investigations"]

    def test_benign_verdict_on_a_hard_negative_is_not_a_false_positive(self, world):
        truth = {"events": {"e1": {"kind": "hard_negative", "attack_id": None, "stage": None}},
                 "stages": {}, "hosts": {}, "first_ts": {}, "injected": set()}
        report = {"clusters": {"c1": {"alert_ids": ["e1"], "disposition": "investigated",
                                      "investigation": "a"}},
                  "investigations": {"a": {"id": "a", "dropped": [], "findings": {
                      "verdict": "benign", "stages": [], "hosts": [], "users": [], "iocs": []}}}}
        s = score(report, truth)
        assert s["false_positives"] == []
        assert s["hard_negatives_dismissed"] == 1
