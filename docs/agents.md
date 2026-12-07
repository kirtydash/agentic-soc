# Agent tier: memory, MCP servers, gateway and crew

```
alerts (671) ──► correlate (deterministic) ──► 125 clusters, ranked
                                                    │ structured summaries only
                                                    ▼
                                              ┌───────────┐
                                              │ Commander │  local tools: investigate / respond / dismiss / finish
                                              └─────┬─────┘  no MCP access, never sees attacker text
                              investigate(cluster)  │  respond(investigation)
                     ┌──────────────────────────────┴──────────────────────────┐
                     ▼                                                          ▼
              ┌──────────────┐  validated findings, free text stripped  ┌───────────┐
              │ Investigator │ ───────────────────────────────────────► │ Responder │
              └──────┬───────┘                                          └─────┬─────┘
          memory + intel (read)                                     response (write)
                     │                    MCP gateway                         │
                     │  scope · tenant binding · call budget · pins ·         │
                     │  sanitizing · audit                                    │
          ┌──────────┴──────────┐                                    ┌────────┴────────┐
          ▼                     ▼                                    ▼                 ▼
   memory-mcp (ro DB)     intel-mcp (no data)                 response-mcp     human: aal approve
   graph + vector         reputation, ATT&CK                  incidents,       (not an MCP tool)
                                                              pending actions
```

## Why three MCP servers, and why these three

| Server | Privilege | Why it's a separate process |
|---|---|---|
| memory | SQLite opened `mode=ro`, autocommit | The shared memory every investigator reads. Can't write even if an agent is manipulated into trying |
| intel | No data access at all | Stands in for an external third party. It's the server you'd expect to be compromised; the poisoned-provider test targets it |
| response | Writes only incidents and actions | The one server that changes anything. Containment is queued, never executed |

The rest is plain code: the filter, correlation and validation. MCP is used where a trust
boundary actually exists.

## Defences, and where each one is

| Threat | Defence | Code |
|---|---|---|
| Injected instructions in logs reach an agent that can act | Investigator (reads attacker text) has no write tools; Responder (writes) gets findings with all free text stripped | `crew.structured_only` |
| Commander steered by attacker text | Commander sees cluster summaries with counts, names and enums only; no command lines | `Cluster.summary` |
| Agent calls a tool it shouldn't | Per-agent grants enforced on every call, not just by hiding tools from the list | `Gateway.call` |
| Cross-tenant data access | Gateway binds each agent to one tenant; queries are tenant-scoped; cross-tenant facts are counts only | `Gateway.call`, `MemoryQueries` |
| Tool poisoning (server rewrites its own descriptions) | Tool fingerprints pinned in `config/tool_pins.json`; a changed server is refused entirely | `MCPHub._check_pins` |
| Hallucinated or injected targets | Every cited event id, host, user and IOC is checked against memory; unknown items are dropped and counted. The response server re-validates targets itself | `validate_findings`, `response_server` |
| Agent self-approving containment | No approve tool exists; approval is `aal approve <id>` by a human | `cli_agents.approve` |
| Benign verdict hiding an attack | Only malicious or suspicious findings can mark other clusters as covered | `covered_clusters` |
| One tenant's incident starves others | Per-tenant token budget on the shared token-bucket limiter | `budget.TenantTokenBudget` |
| Runaway agent | Step cap, tool-call cap and token budget; explicit outcomes | `loop.Agent` |
| Model refusal | Explicit `refusal` outcome, escalated to a human instead of retried on another model | `loop.Agent` |
| Audit evasion | Gateway and response server both write audit lines | `gateway._audit`, `common.audit` |

## What memory recovers that the filter missed

| Missed by the filter | How the Investigator finds it |
|---|---|
| A: `initial_access` (Word opened from Outlook) | `process_lineage` on the detected PowerShell: ancestors `winword.exe ← outlook.exe` |
| A: `persistence` | the same lineage call shows the `registry_set` by that PowerShell |
| C: `exfiltration` (52 MB over the beacon) | `connection_pattern`: beacon-like (CV 0.18 over 512 connections) with a volume spike on day 5 |
| A: fragments on different days and hosts | `pivot` and `logon_graph` link the workstation, the stolen admin account and the file server |

## Bugs found while building this (interview material)

1. **A refused MCP server hung the whole run.** When pin verification failed inside
   `MCPHub.__aenter__`, `__aexit__` never ran, so the already-launched stdio subprocess was
   never closed. A poisoned server would have hung the pipeline rather than failing closed.
   Fixed by closing the exit stack on any failure during entry. Caught by the stdio poison test.
2. **A read-only connection broke the writer.** Python's `sqlite3` issues an implicit `BEGIN`
   before write statements. On a `mode=ro` connection the write fails but the `BEGIN` succeeds,
   leaving a transaction open that holds a lock, and the response server's next write fails with
   `disk I/O error`. Fixed with autocommit on read-only connections. Caught because the
   "memory is read-only" test ran before the end-to-end test.

## Running it

```bash
.venv/bin/aal memory                         # events + alerts -> data/memory.db
.venv/bin/aal pin-tools                      # review tool descriptions, pin fingerprints
.venv/bin/aal investigate --max-investigations 6   # calls the Claude API (costs money)
.venv/bin/aal actions                        # containment waiting for a human
.venv/bin/aal approve act-1234abcd           # or --reject
```

The model defaults to `claude-opus-5-5`. Override it with `AAL_AGENT_MODEL`.
