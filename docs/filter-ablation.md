# Filter ablation: which half matters, and what each alert buys

```bash
.venv/bin/aal ablate-filter                 # filter-level arms + three end-to-end runs
.venv/bin/aal ablate-filter --filter-only   # skip the crew runs
```

The filter has two ideas: **one model per event type**, and **scoring binary indicators by
their surprise in normal data**. `docs/filter-notes.md` tells the story of arriving at both.
This ablation asks which of them is actually doing the work, whether buying more alerts buys
anything, and whether the whole thing beats picking events at random.

## Design: a 2×2 over the two ideas

| per-type models | indicator novelty | alerts | stage recall | benign FP | LLM $ |
|---|---|---|---|---|---|
| ✗ | ✗ | 2,235 | **13.3%** | 2.22% | $1.34 |
| ✗ | ✓ | 2,131 | 86.7% | 1.71% | $1.28 |
| ✓ | ✗ | 989 | 86.7% | 0.22% | $0.59 |
| ✓ | ✓ | **671** | **86.7%** | **0.12%** | **$0.40** |

**This corrects a claim in my own notes.** `docs/filter-notes.md` records indicator novelty as
the fix that took stage recall from broken to 87%, because that is the order I built things
in — novelty came before per-type models, so it got the credit. The 2×2 shows the two are
**substitutes for recall**: either one alone recovers it fully, and only the variant with
neither is broken.

Sequential development attributes a result to whatever you happened to try first. Only the
factorial comparison separates them, and it took building the ablation to notice.

**What does not replicate.** The table above also makes hybrid look strictly the most precise.
Re-running the same 2×2 on a smaller generated dataset (12 workstations instead of 25) flips
that ordering: novelty-alone gives 568 alerts at 0.09% false positives against hybrid's 731 at
0.38%. Recall is identical across all three working variants on both datasets. So the
defensible claim is narrow — *either idea rescues recall, and any of them beats the variant
with neither by a wide margin* — and "which combination is most precise" is within the noise of
how the data was generated. A test (`test_precision_ordering_is_not_asserted`) records this so
the stronger claim is not quietly reintroduced.

## Budget: what more alerts buy

| arm | alerts | stage recall | benign FP | hard negatives surfaced | LLM $ |
|---|---|---|---|---|---|
| 0.1% pass rate | 487 | **86.7%** | 0.02% | 76.9% | $0.29 |
| 0.5% (default) | 671 | 86.7% | 0.12% | 77.3% | $0.40 |
| 2% | 1,610 | 86.7% | 0.81% | 98.7% | $0.97 |

Recall is **flat** across a twentyfold range of budget. Quadrupling the alert count buys no
extra attack coverage and nearly seven times the false positives; the extra alerts are almost
entirely the decoys (hard negatives surfaced climbs to 98.7%). The default 0.5% is past the
knee, and 0.1% would be the better default on this data.

That is the useful shape to know for a real deployment: the alert budget is not a
recall/cost trade-off here, it is a precision/cost trade-off. Spending more makes the
analyst's day worse, not the detection better.

## Control: does it beat chance?

| arm | alerts | stage recall | end-to-end attacks detected |
|---|---|---|---|
| hybrid | 671 | **86.7%** | 2/3 |
| random sample, same size | 671 | **6.7%** | **0/3** |

At an identical budget, chance finds 6.7% of attack stages and the crew detects nothing at
all. Worth stating plainly: without this arm, "99.3% volume reduction" is a number any
`head -671` can produce.

## End to end: the filter was not the bottleneck

Same crew, same budget, only the alerts differ:

| alerts from | attacks detected | stage recall | campaign linking |
|---|---|---|---|
| hybrid (671) | 2/3 | 40.0% | 33.3% |
| forest-only (989) | **3/3** | 40.0% | 40.3% |
| random (671) | 0/3 | 0.0% | 0.0% |

The tighter, cleaner filter detected **fewer** attacks. It is tempting to read that as
"forest-only is better". It is not what happened.

At filter level both arms surface **exactly the same attack stages** — attack C's beacon
events pass in both. What differs is downstream: with the hybrid filter's alerts, attack A got
split across two investigations, and the six-investigation budget ran out before the commander
reached attack C. With forest-only's alerts the clusters ranked differently, A took one
investigation, and C got looked at.

So the thing that decided whether a real attack was found was **triage budget allocation, not
filter quality**. Tuning the filter further would have been optimising a stage that was
already good enough. That is only visible end to end: every filter-level metric says the two
arms are equivalent.

## Caveats

- The precision ordering in the 2×2 does not survive a change of dataset size (above). Only
  the recall finding and the gap to the broken variant replicate.
- One dataset, one seed, one budget. The end-to-end difference rests on cluster ranking, which
  is the least robust part of this comparison — treat "3/3 vs 2/3" as *the budget binds*, not
  as a filter recommendation.
- The rule-based crew is the reader here. A model that triages better would likely reach
  attack C under either filter, which would close the gap.
- Hard negatives surfaced is reported, not optimised. The decoys are *supposed* to look
  suspicious; dismissing them with context is the agent tier's job, not the filter's.
