# ML filter: what was tried, and what each change measured

Dataset: `aal gen` defaults (3 tenants × 25 workstations, 6 days, 149k events). Day 0 warms
the filter's state, day 1 trains it, and days 2–5 are scored: 99k events, 703 attack events
across 15 ATT&CK stages, and 238 hard negatives. Pass budget: 0.5%.

| # | Change | Stage recall | Benign FP | Events to LLM | Finding |
|---|---|---|---|---|---|
| 1 | One Isolation Forest, event-type one-hot, train on day 0 | 67% | 0.00% | 200 | Looks good, but the registry Run key was invisible: `registry_set` never occurs on day 0, so its one-hot column is constant and the forest never splits on it |
| 2 | Event type as a rarity instead of one-hot | 33% | 0.00% | 187 | Worse. Cold start: in the first hours of day 0 the counters are empty and everything looks rare, so those rows set the threshold |
| 3 | Calibrate the threshold only after 10:00 on day 0 | 73% | 0.07% | 305 | Better, but on a small config benign FPs reached 0.82%: novelty sets (user seen on host) start empty, so "new user" became normal in training |
| 4 | Separate warm-up day (day 0 only updates state; day 1 trains) | 27% | 0.09% | 46 (small config) | Fixed the drift, exposed the real problem: with warm state, *new process on host*, *encoded command* and *LOLBin* are always 0 in training, and Isolation Forest ignores features that don't vary in normal data |
| 5 | Indicator novelty next to the forest: each binary indicator weighted by −log(frequency in training) | 87% | 1.71% | 2,131 | Recall recovered. FPs flooded from ordinary logons: a sparse, near-tied cluster sitting exactly on the single global threshold |
| 6 | **One forest and threshold per event type, strict `>`** | **87%** | **0.12%** | **671** | Final. Logons, processes and network connections get their own baselines |

> **Correction (see `docs/filter-ablation.md`).** The table above reads as a causal story:
> novelty fixed recall, then per-type models fixed the false positives. A later 2×2 ablation
> shows that is not right. Per-type models *alone* also recover recall fully — novelty got the
> credit only because I happened to build it first. The two are substitutes for recall and
> complements for precision. The sequence below is an honest record of how the work went; it
> is not evidence about which idea matters.

## Takeaways (interview talking points)

- **Unsupervised density models can't see what never varies in normal data.** The signals that
  matter most in security are exactly those. Two independent fixes work: score those
  indicators explicitly, or give each event type its own model so the signal is no longer
  drowned. Together they cut alert volume threefold (ablation above).
- **Sequential development misattributes causes.** Build A, then B, and A gets credit for
  whatever both would have achieved. Only a factorial ablation separates them.
- **Cold start is a data problem, not a threshold problem.** Warm the state on history, then
  train.
- **Baseline per entity type.** One global model lets the sparsest event class decide the
  threshold.
- **Nothing is hand-tuned to the synthetic attacks.** Two stages stay missed on purpose
  (`initial_access` of A, `exfiltration` of C). Writing rules for them would be overfitting the
  filter to my own test data. Recovering them is the agents' job: a graph hop from the detected
  PowerShell, and long-term behaviour change on the beaconing host.

## Known limitations

- Hard negatives pass at 77%. That's expected: they *look* malicious, and dismissing them with
  context (admin user, change window, known backup destination) is the agent tier's job.
- The forged-log and file-name injection events don't pass the filter themselves. Agents will
  still meet them when they pull a host's history from memory, which is the realistic path for
  log injection.
- Rarity counters update online, so a long beacon gradually looks normal to the filter.
  Periodicity detection belongs in memory, not in a per-event scorer.
