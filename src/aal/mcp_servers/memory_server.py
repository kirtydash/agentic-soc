"""memory MCP server: read-only investigation queries over long-term memory."""

from __future__ import annotations

from mcp.server.mcpserver import MCPServer

from aal.mcp_servers.common import db_path, retention_s
from aal.memory.queries import MemoryQueries

server = MCPServer(
    "aal-memory", log_level="WARNING",
    instructions="Read-only queries over a SOC's long-term event memory. All times are seconds "
                 "since simulation start (day N starts at N*86400). Every query is tenant-scoped.",
)
_mem: MemoryQueries | None = None


def mem() -> MemoryQueries:
    global _mem
    if _mem is None:
        _mem = MemoryQueries(db_path(), retention_s())
    return _mem


@server.tool(description="Fetch full events by id (max 50) for one tenant.")
def get_events(tenant: str, event_ids: list[str]) -> dict:
    return mem().get_events(tenant, event_ids)


@server.tool(description=(
    "Events on a host (as source or target) between start_ts and end_ts (max 3 days). By default "
    "hides processes that run on most hosts in the tenant, so unusual activity stands out."))
def host_timeline(tenant: str, host: str, start_ts: float, end_ts: float,
                  event_types: list[str] | None = None, exclude_common: bool = True) -> dict:
    return mem().host_timeline(tenant, host, start_ts, end_ts, event_types, exclude_common)


@server.tool(description=(
    "All events involving one entity in a window. entity_type: host, user, process, file_hash, dest_ip."))
def entity_activity(tenant: str, entity_type: str, value: str, start_ts: float, end_ts: float) -> dict:
    return mem().entity_activity(tenant, entity_type, value, start_ts, end_ts)


@server.tool(description=(
    "Parent chain (nearest first), children and later activity of the process in a process_start event."))
def process_lineage(tenant: str, host: str, event_id: str) -> dict:
    return mem().process_lineage(tenant, host, event_id)


@server.tool(description=(
    "Walk the entity graph (hosts, users, processes, hashes, destination IPs) outward from one "
    "entity for up to 3 hops. Common processes and widely used destinations are pruned."))
def pivot(tenant: str, entity_type: str, value: str, start_ts: float, end_ts: float,
          max_hops: int = 2) -> dict:
    return mem().pivot(tenant, entity_type, value, start_ts, end_ts, max_hops)


@server.tool(description=(
    "Beaconing and volume analysis for all connections from a host to one destination IP: count, "
    "interval regularity (low coefficient of variation = beacon-like), bytes, and volume spikes."))
def connection_pattern(tenant: str, host: str, dest_ip: str) -> dict:
    return mem().connection_pattern(tenant, host, dest_ip)


@server.tool(description=(
    "How common a process, file_hash, dest_ip or user is in this tenant, plus how many other "
    "tenants have seen it (count only)."))
def prevalence(tenant: str, entity_type: str, value: str) -> dict:
    return mem().prevalence(tenant, entity_type, value)


@server.tool(description=(
    "Remote logons (source host -> target host) in a window, optionally for one user: the "
    "lateral-movement graph."))
def logon_graph(tenant: str, start_ts: float, end_ts: float, user: str | None = None) -> dict:
    return mem().logon_graph(tenant, start_ts, end_ts, user)


@server.tool(description="Past incidents most similar to a free-text description (vector memory).")
def similar_incidents(tenant: str, description: str, k: int = 3) -> dict:
    return mem().similar_incidents(description, k, tenant)


if __name__ == "__main__":
    server.run()
