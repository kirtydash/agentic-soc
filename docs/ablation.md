# Memory ablation: what is long-term memory actually worth?

The project's central claim is that graph memory over days turns scattered alerts into one
multi-day campaign. The claim is only worth making if removing memory measurably hurts, so
`aal ablate` runs the identical crew — same model, same budget, same data — with memory
progressively taken away.

```bash
.venv/bin/aal ablate --offline     # rule-based crew: isolates memory, holds judgement constant
.venv/bin/aal ablate               # same arms with Claude (needs an API key)
```

Arms differ from `full` in exactly one dimension each (a test enforces this):

| Arm | Change |
|---|---|
| `retention-96h` / `48h` / `24h` | investigation queries clipped to the last N hours, as short log retention would |
| `alerts-only` | no memory server at all: the investigator has its alert payloads and threat intel, nothing else |

Alerts are **not** clipped by retention. In a real SOC the alert records are small and kept
while raw telemetry ages out, so the arms isolate *memory depth*, not detection.

## Results (rule-based crew, full dataset)

| arm | attacks | stage recall | campaign linking | memory calls (ok/refused) |
|---|---|---|---|---|
| full | 2/3 | **40.0%** | **33.3%** | 24 / 0 |
| retention-96h | 2/3 | 40.0% | 33.3% | 24 / 0 |
| retention-48h | 2/3 | 33.3% | 29.2% | 24 / 0 |
| retention-24h | 2/3 | 33.3% | 29.2% | 24 / 0 |
| alerts-only | 2/3 | 33.3% | 29.2% | 10 / 14 |

## The mechanism, not just the number

Averages hide what happened. For attack A (phishing to exfiltration) the stages cited were:

- **with memory:** `initial_access`, `persistence`, `collection`
- **without memory:** `execution`, `collection`

Memory's contribution is specific and traceable: one `process_lineage` call on the detected
PowerShell returns its ancestors (`winword.exe ← outlook.exe`) and the registry Run key it
wrote. Those are **exactly the two stages the ML filter missed** on Day 1, where
`docs/filter-notes.md` predicted "recovering them is the agents' job". The ablation confirms
that prediction and shows the mechanism that does it.

Campaign linking for attack A halves (25% → 12.5%): without lineage, a single investigation
holds one stage instead of two.

## The honest reading: this ablation understates memory

The headline delta is only ~7 points, and that is a property of the **baseline**, not of
memory. The rule-based investigator reads most of its stages straight off the alert payloads
(the alert already names `powershell.exe`), so it barely needs memory to produce a verdict. A
model that genuinely pivots — following a stolen admin account from a workstation to a file
server two days later — has much more to lose. Reporting ~7 points as "what memory is worth"
would be using a weak reader to measure a library.

The same arms are ready for the LLM crew, and the gap between the two sets of deltas is the
real measurement: how much the model actually *uses* what it is given.

## Two things the arms revealed

**A retention cliff, not a slope.** 96h performs exactly like unlimited; 48h and below all
perform identically to having no memory at all. With attacks spanning days 1–5, any retention
short enough to cut day 2 loses the whole chain at once — there is no graceful degradation.
For a product, that argues retention should be chosen against attack dwell time, not storage
cost, and that "we keep 30 days" and "we keep 2 days" are not points on a continuum.

**Counting tool calls was measuring the wrong thing.** The first version of the table showed 24
memory calls in *every* arm, including the one with no memory server. The fixed-plan agent kept
asking for tools it no longer had and the gateway refused each one for free. The table now
splits calls that returned data from calls that were refused, which is also what makes the
`alerts-only` row legible (10 ok / 14 refused).
