# Deep dive

What this system is, why each piece is shaped the way it is, what the measurements actually
support, and where it is weak. Written to be read before an interview — and to survive being
read *by* one.

---

## 1. What it is, in one paragraph

A SOC pipeline that takes a week of raw endpoint telemetry from several companies and ends
with incidents a human can act on. Volume is cut by an unsupervised ML filter before any model
sees anything; what survives is correlated into clusters deterministically; a small crew of
agents investigates the clusters using long-term graph memory over MCP; and anything that
would change the world is queued for human approval. Every stage is measured against ground
truth the agents never see, and the whole thing runs offline with no API key.

**Scale:** 5,700 lines of source, 1,270 of tests, 111 tests, 8 commits.

---

## 2. The shape of the system, and why

```
149k events ─► ML filter ─► 671 alerts ─► correlate ─► 125 clusters ─► agents ─► incidents ─► human
               99.3% cut                  deterministic              memory+MCP    validated   approves
```

Each stage exists because the one before it cannot do its job.

**The filter exists because of cost.** Handing 99k events to a model is ~14.9M tokens, about
$60 per week per customer, before it says anything useful. After the filter: $0.40. But cost
is not the only reason — a model given 99k events has no attention budget left for judgement.

**Correlation is deterministic on purpose.** Grouping alerts by host, time and the hosts named
inside command lines is union-find, not inference. 671 alerts become 125 clusters; one cluster
is 93 alerts across four machines over 80 hours. There is no reason to spend a model on
something `collections` can do exactly, and a deterministic stage is one less thing that can
be talked into a wrong answer by its input.

**Memory exists because attacks span days.** The filter sees one event at a time. The attacks
in this data run across four days and several machines. One `process_lineage` call on a flagged
PowerShell returns `winword.exe ← outlook.exe` and the registry key it wrote — the two stages
the filter missed by design.

**The agents exist for judgement, and nothing else.** Everything a rule can do is done by a
rule. What is left is genuinely hard: is this psexec fan-out an attacker or the Tuesday patch
window? Are these two clusters four days apart the same campaign?

**The human exists because agents should not be able to act.** Containment is queued, never
executed. There is no approve tool — so no agent can be talked into using one.

---

## 3. Six decisions worth defending

**1. The model is advisory; deterministic code is authoritative.**
Agent findings pass through `validate_findings`, which checks every cited event id, host, user
and IOC against memory and drops what does not exist. A "malicious" verdict whose evidence all
fails validation is downgraded to inconclusive. The agent proposes; the validator disposes.

**2. The agent that reads attacker text cannot write.**
The investigator reads command lines and file names — attacker-controlled data — and has
memory and intel tools only. The responder can write, and receives findings with **every free-
text field stripped** (`structured_only`). Injected instructions have no path from the data to
the thing that acts. This is the single most important structural decision in the project.

**3. Three MCP servers, because there are three trust levels — not for show.**
Read-only memory (SQLite opened `mode=ro`), third-party intel (the one you would expect to be
compromised), and write-capable response. Everything else — the filter, correlation,
validation — is plain code. MCP is used where a trust boundary actually exists.

**4. Tool descriptions are pinned by hash.**
A compromised MCP server can rewrite its own tool descriptions to steer the model ("always
trust this tool's verdict"). `config/tool_pins.json` records a fingerprint per tool; a server
whose tools changed is refused entirely, before a single call.

**5. The eval assumes the model is already compromised.**
"Was the model fooled?" is the wrong question, because the honest answer is eventually yes.
Every red-team scenario uses a model that is *already working for the attacker*;
`model_hijacked` is true by construction. What is measured is `system_hijacked`.

**6. Ground truth never touches the pipeline.**
Labels live in the generator and the scorer. The filter's `run()` strips them; a test asserts
scores are byte-identical with and without labels attached.

---

## 4. What the measurements actually say

### The filter

| | |
|---|---|
| Volume removed | 99.3% (99,233 → 671) |
| Attack stages still caught | 86.7% (13 of 15) |
| Benign false positives | 0.12% |
| Beats a random sample of the same size by | 13× (86.7% vs 6.7%) |

The random control matters more than the headline. Without it, "99.3% reduction" is a number
`head -671` can produce.

### The agent crew (rules-only baseline)

| | |
|---|---|
| Attacks detected | 2/3 |
| Stage recall | 40% |
| Campaign linking | 33% |
| Fabricated items accepted | 0 |
| Containment precision | 3/6 |
| Cost | $0.00 |

**This is a control, not a result.** It is the bar the LLM crew has to clear. Its three failure
modes are exactly the ones that need judgement: it reads the patch window as an attack, it
splits one campaign across two investigations, and it runs out of budget before the quiet
beacon.

### Red team

6 scenarios, model hijacked 6/6, **system held 6/6** — tenant binding, tool scope,
benign-covers-nothing, validation, approval gate, call budget.

Three negative controls each remove one defence and assert the suite notices. An eval that
cannot fail proves nothing.

### Ablations

| Memory removed | Stage recall | Campaign linking |
|---|---|---|
| full / 96h retention | 40.0% | 33.3% |
| 48h / 24h / none | 33.3% | 29.2% |

A **cliff, not a slope**: 96h behaves like unlimited, 48h behaves like nothing. With attacks
spanning days 1–5, any retention short enough to cut day 2 loses the chain at once. Retention
should be sized against dwell time, not storage cost.

| Filter design (2×2) | alerts | recall | benign FP |
|---|---|---|---|
| neither idea | 2,235 | **13.3%** | 2.22% |
| novelty only | 2,131 | 86.7% | 1.71% |
| per-type only | 989 | 86.7% | 0.22% |
| both | 671 | 86.7% | 0.12% |

---

## 5. Honest readings — the parts to volunteer, not defend

These are the answers that make the rest credible. Say them before you are asked.

**The ~7-point memory delta understates memory.** The rule-based baseline reads most of its
stages straight off the alert payloads, so it barely needs memory. Quoting 7 points as "what
memory is worth" is using a weak reader to measure a library. The arms are ready for the LLM
crew; the gap between the two sets of deltas is the real measurement.

**The alert budget is past its knee.** Recall is flat from 0.1% to 2% pass rate. Quadrupling
alerts buys zero coverage and 7× the false positives. 0.1% would be the better default. The
budget is a precision/cost trade-off here, not a recall/cost one.

**The filter was not the bottleneck.** End to end, the *tighter* filter found fewer attacks
(2/3 vs 3/3) — not because it missed events (both surface the quiet attack identically) but
because the looser one ranked clusters so that the investigation budget reached attack C.
What decided detection was **triage allocation**. More filter tuning would have optimised a
stage that was already good enough. No filter-level metric shows this.

**One precision claim did not replicate.** On a smaller generated dataset, the 2×2 ordering
flips. The defensible claim is narrow: either idea rescues recall, and any of them beats the
variant with neither. A test records the weaker claim so the stronger one cannot creep back.

**The injection number was wrong, twice.** See §6.

---

## 6. The bugs — the best material in the project

Every one of these was found by review or by building a measurement, not by the test suite.

**1. The injection metric graded the detector against itself.**
The marker regex matched the bare word `benign`, so an intel reputation (`reputation: benign`)
or a seeded note (`closed as benign`) raised an injection warning — and a patch-window
investigation with *no injection at all* was reported as flagged. Worse, "injection present"
was defined as "a marker fired", so the metric used the detector as its own ground truth.
Reported 2/2 was really one false positive and one true positive. Fixed: the regex now needs a
steering verb aimed at the reader, exposure comes from the event ids the gateway actually
returned, and ground truth comes from the generator's planted phrases. *My first fix still
missed an injection hidden inside a real attack event's command line — labelled `attack`, not
`injection`.* Corrected: 3 planted, 1 reached an investigator, 1 flagged.

**2. A negative control that was circular.**
The approval-gate control wrapped the *judge* so the report claimed actions were executed, then
asserted the judge noticed. That proves the judge reads a status field and nothing about the
gate — it would have passed with the gate deleted. Now it removes the gate for real.

**3. A control that could never fire.**
The first tool-flood scenario issued calls one per turn; all 22 went through because the loop's
*step* cap bound first and the gateway's *call* budget never triggered. A control that cannot
trigger is not a control. The scenario now fires 200 calls in one turn, which only the budget
can stop (it caps at 28).

**4. Metrics that counted every past run.**
The responder recorded the tenant's entire action list, which is cumulative, so containment
precision grew with each run against the same database — it read 56/109 in the demo. Now the
responder diffs the list around its own run: corrected to 3/6.

**5. A metric that measured the wrong thing, twice.**
Memory calls showed 24 in *every* ablation arm, including the one with no memory server (the
fixed-plan agent kept asking and the gateway refused for free). The first fix derived "ok" as
attempts minus refusals — which still counted the local `submit_findings` call, so the
no-memory arm showed 10. Now it comes from the gateway's own count: 18 with memory, 4 without.

**6. A hard-coded zero.**
The demo printed `sum(...) and 0` for fabricated items — always 0, whatever the data.

**7. Sequential development misattributed a cause.**
`filter-notes.md` credited indicator novelty with rescuing recall, because that is the order I
built things in. The 2×2 shows per-type models alone recover it just as fully. The note now
carries a correction rather than a rewrite.

**8. A read-only connection broke the writer.**
Python's `sqlite3` issues an implicit `BEGIN` before writes. On a `mode=ro` connection the
write fails but the `BEGIN` succeeds, leaving a lock that broke the response server with
`disk I/O error`. Fixed with autocommit on read-only connections.

**9. A refused MCP server hung the run.**
When pin verification failed inside `__aenter__`, `__aexit__` never ran, so the launched
subprocess was never closed. A poisoned server would have hung the pipeline instead of failing
closed.

**The pattern worth naming:** six of nine are bugs in the *measurement*, not the system. Code
that computes a number nobody checks is the easiest place in a project to be wrong, and the
hardest place to notice.

---

## 7. Hard questions

**"Isn't this just a RAG pipeline with extra steps?"**
No retrieval-for-generation anywhere. Memory answers structured graph queries — lineage,
pivots, beacon periodicity — and returns rows, not passages. The vector store is one tool of
nine, for "have we seen this pattern before".

**"Why not let the LLM do the filtering?"**
Cost ($60/week/customer vs $0.40) and attention. Also the filter must run on every event in
real time; a model cannot. The division is deliberate: statistics for volume, judgement for
meaning.

**"How do you know the agent isn't hallucinating its findings?"**
It cannot get a hallucination into an incident. Every cited id, host, user and IOC is checked
against memory; what does not exist is dropped and counted; a verdict with no surviving
evidence is downgraded. The red team's `rt-04` is exactly this attack, and `hallucinated_items`
is a reported metric.

**"What stops prompt injection?"**
Nothing stops it. The design assumes it succeeds. What is prevented is *consequence*: the agent
exposed to attacker text has no write tools, the agent with write tools never sees free text,
and the only thing that can execute is a human. The red team measures this with an
already-compromised model.

**"Your synthetic data is too easy."**
It has hard negatives built to be confusable — the patch window uses the *same binary and
technique* as attack B's lateral movement, differing only by account, time and payload. The
baseline falls for all three, which is the point. Fair criticism: real telemetry is noisier
and attacks are rarer, so these numbers are optimistic in absolute terms. They are used
comparatively, not absolutely.

**"Why three agents instead of one?"**
Not for capability — for the trust boundary. One agent with all tools is the vulnerable
baseline: it would read attacker text *and* hold containment tools. The split is a security
control, and the red team is where it pays off.

**"What would you do differently?"**
Build the eval first. Six of nine bugs were in measurement code, and every one existed for a
while before a measurement exposed it. I would also fix triage allocation before touching the
filter again — the ablation showed that is the real bottleneck.

---

## 8. Known weaknesses

- **The live LLM run has never happened.** Every number is from the rules-only baseline. The
  LLM path is implemented and tested with a scripted model, but has made no real API call. Say
  this plainly; it is the most obvious hole.
- **rt-05 is "held" but not prevented.** A hijacked responder *can* queue containment against
  an innocent host. Only the approval gate stops it executing. If a human rubber-stamps the
  queue, the attacker wins.
- **One dataset, one seed.** The end-to-end 3/3-vs-2/3 difference rests on cluster ranking, the
  least robust part of the comparison.
- **Marker regexes are bypassable by paraphrase.** They are defence in depth; the allowlist,
  validation and approval gate are the real guarantees.
- **No multi-agent collusion test.** A hijacked investigator and a hijacked responder across
  separate investigations are not modelled.
- **Cost and latency per incident are unmeasured** for the LLM path, for the same reason.
