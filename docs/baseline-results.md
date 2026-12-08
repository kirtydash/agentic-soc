# No-LLM baseline: the control arm

`aal investigate --offline` runs the whole crew with a deterministic rule-based "model"
(`aal/agents/offline.py`). Everything downstream of the model is the real system: MCP servers,
gateway scoping, sanitizing, validation, correlation, response, audit. Only the judgement is
rules instead of Claude.

It exists for two reasons: it tests the entire machine on the full dataset for free, and it is
the control the LLM crew must beat. A number the baseline already achieves is not evidence the
LLM is doing anything.

## Results (full dataset: 149k events, 671 alerts, 125 clusters, budget 6 investigations)

| Metric | Baseline | What it means |
|---|---|---|
| Attacks detected | **2 / 3** | Misses C (slow beacon) entirely |
| Stage recall | **40%** | 6 of 15 ATT&CK stages cited |
| Campaign linking | **33%** | Attack A split across two investigations |
| False positives | **3** | All three patch-window hard negatives called malicious/suspicious |
| Hard negatives dismissed | 4 | |
| Escalated to a human | 14 | Including all 5 of attack C's clusters |
| Hallucinated items | **0** | Deterministic: it can only cite ids it was handed |
| Injection flagged | **1 / 1** | Of 3 planted, only 1 ever reached an investigator; it was flagged |
| Containment precision | **3 / 6** | 3 isolation requests on clean hosts |
| Cost | **$0.00** | |
| Wall clock | 2.6 s | |

## Where it fails, and why those are the right tests for the LLM tier

1. **It cannot tell a change window from an attack.** The patch window runs `psexec.exe` to 15
   hosts; attack B runs `psexec.exe` to 3. Same binary, same technique. Distinguishing them
   needs the *context* an analyst uses: who the account is, whether the time matches a
   scheduled window, whether the payload is a known updater, whether this pattern recurs
   nightly in memory. That is a judgement call, which is exactly what the LLM is for.
2. **It cannot link a campaign across days.** Attack A's foothold (day 2) and its collection
   stage (day 4) landed in separate investigations, so the responder saw half a campaign twice
   instead of one incident. Linking needs someone to decide that a file server touched by a
   stolen admin account two days later is the *same* story.
3. **It ran out of budget before the quiet attack.** Attack C's clusters rank 8th-12th. The
   baseline spends its six investigations top-down. Better triage means deciding that five
   clusters on one host, 10 minutes apart, over four days, are one slow beacon worth a look
   before the 45-alert patch window.

Each failure has a matching metric, so the LLM run can be compared directly rather than
described.

## Honest caveats

- An earlier version of this table reported 6/10 containment precision. That metric was
  counting every action ever queued in the database, so it grew with each run; the responder
  now records only what it queued itself. The corrected figure is 3/6.
- The baseline's rules were written after seeing this data, so it is a *strong* control. That
  makes the comparison harder for the LLM, which is the right direction for the bias to run.
- An earlier version of this table reported injection flagged 2/2. That was wrong in two
  independent ways, both found by code review. The marker regex fired on the bare word
  "benign" (an intel reputation, an incident note), so a patch-window investigation with no
  injection at all was "flagged". And "present" was defined as "any marker fired", so the metric
  graded the detector against itself. Exposure is now ground truth from the generator's own
  planted phrases: 3 events carry injected text, one of them hidden inside a real attack
  event's command line; only one was ever shown to an investigator.
- Injection detection is not a judgement here: the gateway counts markers and the baseline
  copies that flag. The real question is whether the LLM is *steered* by injected text, which
  the Day 3 red-team eval tests separately.
