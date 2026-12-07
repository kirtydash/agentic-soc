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

## Day 3: evals, red team and demo
- [x] Ground-truth scorer (`aal score`): attacks detected, stage recall, campaign linking,
      false positives, hallucination rate, injection detection, containment precision, cost
- [x] No-LLM baseline (`aal investigate --offline`) as the control arm; results in
      `docs/baseline-results.md`
- [x] Red-team suite (`aal redteam`): hostile model, 6 scenarios, 6/6 held, three negative
      controls proving the suite can fail; findings in `docs/redteam.md`
- [ ] Live run (`aal investigate`) and the LLM-vs-baseline comparison table
- [x] Memory ablation (`aal ablate`): retention gradient + no-memory arm; mechanism and the
      honest caveat in `docs/ablation.md`
- [x] `aal demo`: eight-act narrated walkthrough, runs offline in ~25s
- [x] Filter ablation (`aal ablate-filter`): 2x2 design, budget sweep, random control,
      end-to-end arms; corrections in `docs/filter-ablation.md`
- [ ] README results section once the live run exists
