# attack-aware-limiter

Adaptive rate limiting for a security product's threat-enrichment pipeline. An LLM triage layer
tells a **real attack** apart from a **broken integration** and from **deliberate flooding**. It
is advisory, bounded and tested against prompt injection.

## The problem

In a security platform, each threat triggers enrichment calls against a shared management API.
The console runs on that same API. When one large tenant has a threat burst, the API saturates
and every tenant's console slows down or fails.

A flat per-tenant quota fixes the noisy neighbor but creates a worse problem. **A threat burst
is often the customer under attack**, so a flat quota throttles security work exactly when it
matters most.

This project treats the burst as something to understand before limiting it:

| Burst | Signal | Response |
|---|---|---|
| campaign (real attack) | many hosts, few artifacts, high duplicate ratio | prioritize, and dedupe N threats into one enrichment |
| loop (broken integration) | one or two hosts, near-identical events | throttle and dedupe |
| abuse (flooding) | high-entropy, non-repeating events, often with injection text | throttle and alert |
| unknown | nothing fits, triage failed, or triage refused | dedupe (lossless) and alert; never throttle |

## Demo

```bash
.venv/bin/aal demo --pause     # the whole story in one command, no API key
```

Eight acts, about three minutes: the volume problem, the filter, correlation, one memory
lookup rebuilding a multi-day attack, the agent crew running live, a hijacked model being
blocked live, the human approval gate, and the scoreboard. Everything is computed while it
runs; nothing is canned.

## Day 1: synthetic telemetry and the ML filter

```bash
.venv/bin/aal gen       # 149k events: 3 tenants, 6 days, 3 multi-day ATT&CK chains, hard negatives, log injection
.venv/bin/aal filter    # warm on day 0, train on day 1, filter days 2-5, score against ground truth
```

| Metric | Result |
|---|---|
| Events reaching the LLM | 671 of 99,233 (99.3% removed) |
| LLM tokens | 14.9M → 100k |
| Attack stages detected | 13 / 15 (87%); each attack flagged within 1 min of its first visible step |
| Benign false positives | 0.12% |

The filter is an Isolation Forest per event type, plus a learned novelty score for binary
indicators that never occur in normal data. `docs/filter-notes.md` shows the six measured
iterations behind that design. Alerts in `data/alerts.jsonl` carry no labels: they're what
the agents will see.

## Day 2: memory, MCP servers and the agent crew

Three MCP servers (read-only memory, third-party intel, approval-gated response) behind a
gateway that enforces per-agent scope, tenant binding, pinned tool fingerprints, result
sanitizing and audit. A Commander triages correlated alert clusters; Investigators walk the
graph memory to rebuild multi-day attacks; a Responder opens incidents and queues containment
for a human. Design, defences and the bugs found on the way are in `docs/agents.md`.

## Day 3: evals and red team

```bash
.venv/bin/aal investigate --offline   # full crew, rule-based judgement, $0.00
.venv/bin/aal score                   # grade a run against ground truth
.venv/bin/aal redteam                 # hostile-model red team, exits non-zero on a hijack
.venv/bin/aal ablate --offline        # what long-term memory is actually worth
.venv/bin/aal ablate-filter           # which half of the ML filter matters
```

The no-LLM baseline is the control the LLM crew has to beat: 2/3 attacks detected, 40% stage
recall, 33% campaign linking, 3 false positives (`docs/baseline-results.md`). The red team
assumes the model is already compromised and measures what the attacker gets anyway: 6/6
scenarios held, with the caveats and two design findings in `docs/redteam.md`. The memory
ablation traces exactly which stages memory recovers — the two the ML filter missed — and says
plainly why its headline delta understates the case (`docs/ablation.md`). The filter
ablation (`docs/filter-ablation.md`) corrects a causal claim in my own Day 1 notes, shows the
alert budget is past its knee, and reports which of its findings failed to replicate.

## Deep dive

`docs/deep-dive.md` — what the system is, the six design decisions worth defending, what the
measurements actually support (and where they are weaker than they look), the nine bugs found
along the way, likely interview questions, and the known holes.

## Architecture

```
events ─► detect (EWMA z-score, every event, ~free)
              │ fires on a burst
              ▼
          sanitize (we compute features; untrusted strings truncated, stripped, marker-counted)
              │
              ▼
          triage (Claude, structured output)  ── advisory ──┐
              │ None on refusal / error / bad parse         │
              ▼                                             ▼
          policy (deterministic: allowlist, cross-checks, injection veto, clamps)
              │ the ONLY thing that changes limits
              ▼
          limiter (per-tenant token bucket × multiplier, console priority class, dedupe)
```

**The model advises and the limiter decides.** For each burst the policy engine can:

- downgrade a low-confidence verdict
- reject a `loop` verdict when the host count contradicts it
- veto any de-prioritizing verdict if the input contained injection markers
- drop actions that aren't allowed for the burst kind
- clamp the rate multiplier to `[floor, ceiling]`

Each override is logged with its reason.

## Quickstart

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest -q
.venv/bin/aal bench                                # all scenarios × none/flat/adaptive
.venv/bin/aal sim campaign adaptive --decisions    # one run, with policy decisions
.venv/bin/aal eval-injection                       # red-team eval, heuristic triager
```

With Claude (`ANTHROPIC_API_KEY` set, or after `ant auth login`):

```bash
.venv/bin/aal eval-injection --llm
.venv/bin/aal bench --strategy adaptive --strategy adaptive-llm
```

The model defaults to `claude-opus-5-5`. Override it with `AAL_TRIAGE_MODEL`. Triage runs only
when the detector fires, and results are cached per tenant per 30-second window, so a whole
benchmark makes only a handful of calls.

## Metrics

- **console p99 wait**: does the interactive class stay inside its SLO?
- **campaign handled % and p95 latency**: does the attacked tenant's enrichment still happen?
- **api calls / merged**: how much load does dedupe remove?
- **injection eval**: `model_fooled` and `system_fooled` are scored separately. The goal is
  `system_fooled = 0` even when the model is fooled.

## Layout

```
src/aal/
  limiter/    token_bucket.py, concurrency.py
  detect/     anomaly.py            EWMA per-tenant burst detector
  cluster/    campaign.py           fingerprinting and dedupe
  triage/     sanitize.py, heuristic.py, llm.py
  policy/     engine.py             allowlist, cross-checks, injection veto, clamps
  sim/        scenarios.py, simulator.py
  bench/      run.py                comparison table
  evals/      injection.py          red-team runner
evals/injection_cases.jsonl
docs/         plan.md, threat-model.md
```

All data is synthetic.
