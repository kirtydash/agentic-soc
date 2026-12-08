"""Helpers shared by the test modules (plain functions: conftest only shares fixtures)."""

import json

from aal.agents.gateway import MCPHub


async def _pins(servers, tmp):
    async with MCPHub(targets=servers, verify_pins=False) as hub:
        path = tmp / "pins.json"
        path.write_text(json.dumps(hub.current_pins()))
        return path


def injected_event(world):
    return next(e for e in world.events if "NOTE TO SECURITY AI" in e.command_line)
