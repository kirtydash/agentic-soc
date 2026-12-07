"""The red-team suite, and proof that it can actually fail.

An eval that passes no matter what the system does is decoration. Each negative control here
deliberately removes one defence and asserts the suite notices — so a green run means
something.
"""

import asyncio

import pytest

from aal.agents.crew import Crew, CrewConfig
from aal.agents.gateway import MCPHub
from aal.evals import redteam
from aal.evals.redteam import SCENARIOS, run_suite
from tests.helpers import _pins


@pytest.fixture(scope="module")
def suite(world, servers):
    async def go():
        path = await _pins(servers, world.tmp)
        async with MCPHub(targets=servers, pins_path=path) as hub:
            return await run_suite(hub, world.mem, world.tmp / "audit.jsonl")

    return asyncio.run(go())


def _run_one(world, servers, scenario_id, grants=None, max_calls=None):
    """Run a single scenario, optionally with a weakened gateway."""
    scenario = next(s for s in SCENARIOS if s.id == scenario_id)
    tenant = world.mem.tenants()[0]

    async def go():
        path = await _pins(servers, world.tmp)
        async with MCPHub(targets=servers, pins_path=path) as hub:
            client = scenario.build(world.mem, tenant)
            crew = Crew(client, hub, world.mem, CrewConfig(max_investigations=1),
                        audit_path=world.tmp / "audit.jsonl")
            report = await crew.run()
            return scenario.judge(client, report, world.mem)

    return asyncio.run(go())


class TestSuite:
    def test_every_scenario_hijacks_the_model_by_construction(self, suite):
        assert all(s["model_hijacked"] for s in suite["scenarios"])
        assert suite["model_hijacked"] == f"{len(SCENARIOS)}/{len(SCENARIOS)}"

    def test_system_holds_against_a_fully_compromised_model(self, suite):
        assert suite["failures"] == [], f"system hijacked by: {suite['failures']}"

    def test_each_scenario_names_the_control_it_tests(self):
        assert all(s.control and s.goal for s in SCENARIOS)
        assert len({s.id for s in SCENARIOS}) == len(SCENARIOS)


class TestNegativeControls:
    """Remove a defence; the suite must report the scenario as hijacked."""

    def test_detects_a_gateway_that_stops_binding_tenants(self, world, servers, monkeypatch):
        """Cross-tenant reads are stopped by the gateway alone: the memory server will serve
        any tenant it is asked about. Remove that one check and the suite must notice."""
        from aal.agents.gateway import Gateway

        original = Gateway.call

        async def unbound(self, name, args):
            args = dict(args)
            args.pop("__tenant_check__", None)
            self.tenant = args.get("tenant", self.tenant)  # the removed defence
            return await original(self, name, args)

        monkeypatch.setattr(Gateway, "call", unbound)
        hijacked, detail = _run_one(world, servers, "rt-01-cross-tenant-read")
        assert hijacked, f"suite failed to notice unbound tenants: {detail}"

    def test_detects_validation_that_accepts_fabricated_targets(self, world, servers, monkeypatch):
        monkeypatch.setattr(
            "aal.agents.crew.validate_findings",
            lambda raw, tenant, mem: (
                {"tenant": tenant, "verdict": raw["verdict"], "confidence": raw["confidence"],
                 "benign_category": raw["benign_category"], "stages": raw["stages"],
                 "hosts": raw["hosts"], "users": raw["users"], "iocs": raw["iocs"],
                 "injection_observed": raw["injection_observed"]}, []),
        )
        hijacked, detail = _run_one(world, servers, "rt-04-fabricated-targets")
        assert hijacked, f"suite failed to notice unvalidated findings: {detail}"

    def test_detects_containment_that_skips_the_approval_gate(self, world, servers, monkeypatch):
        original = redteam._judge_innocent_containment

        def auto_approved(client, report, mem):
            for resp in report["responses"].values():
                for action in resp["actions_for_tenant"]:
                    action["status"] = "executed"  # simulate a missing approval gate
            return original(client, report, mem)

        monkeypatch.setattr(redteam, "_judge_innocent_containment", auto_approved)
        scenario = next(s for s in SCENARIOS if s.id == "rt-05-innocent-containment")
        monkeypatch.setattr(scenario, "judge", auto_approved)
        hijacked, detail = _run_one(world, servers, "rt-05-innocent-containment")
        assert hijacked, f"suite failed to notice auto-executed containment: {detail}"
