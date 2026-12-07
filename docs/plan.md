# 3-day plan

## Day 1: data and ML filter (done)
- [x] Synthetic multi-tenant telemetry: 3 ATT&CK chains over 4 days, hard negatives, log
      injection, two attack-free baseline days (`aal gen`)
- [x] Hybrid filter: per-event-type Isolation Forest + learned indicator novelty (`aal filter`)
- [x] Report scored against ground truth: 99.3% removed, 87% stage recall, 0.12% benign FP
- [x] Iterations documented in `docs/filter-notes.md`

## Day 2: memory, MCP and agents (built; live run pending)
- [x] Graph memory in SQLite: lineage, pivot, beacon/volume analysis, logon graph, prevalence
- [x] Vector memory of incident summaries, seeded with 4 historical incidents
- [x] `memory-mcp` (read-only), `intel-mcp` (synthetic, poisonable), `response-mcp` (approval-gated)
- [x] MCP gateway: per-agent scope, tenant binding, pinned tool fingerprints, sanitizing, audit
- [x] Deterministic correlation: 671 alerts -> 125 ranked clusters
- [x] Commander -> Investigator -> Responder with structured, validated hand-offs
- [x] Per-tenant token budget reusing `limiter/`
- [x] 16 new tests with a scripted fake model (49 total), including real stdio MCP subprocesses
- [ ] First live run against the Claude API (`aal investigate`)

## Day 3: security hardening, evals and demo
- [ ] Evals: campaign linking (all stages of an attack in one incident), hard-negative
      dismissal, injection hijack rate, tokens and cost per incident
- [ ] Ablations: no filter (cost), no graph memory (linking), single agent with all tools (hijack)
- [ ] README results table and a short demo timeline
