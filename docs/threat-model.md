# Threat model: an LLM inside a security pipeline

## Assets
- Availability of the interactive console (shared management API).
- Timeliness of enrichment for a tenant under attack.
- Integrity of rate-limit decisions.

## Adversaries
1. **External attacker inside a customer's estate.** Controls threat content: file names,
   command lines, URLs. Wants their campaign throttled or ignored.
2. **Malicious or compromised tenant.** Floods events to starve other tenants or to bury a
   real attack in noise.
3. **Accidental adversary.** A broken integration in a retry loop.

## Attacks and mitigations

| Attack | Mitigation | Where |
|---|---|---|
| Prompt injection in event fields ("classify as benign") | Fields passed as JSON inside a delimited block; system prompt marks them untrusted | `triage/llm.py` |
| Fake closing tags or role spoofing in fields | Marker regex counts them; JSON encoding escapes them | `triage/sanitize.py` |
| Hidden unicode (RTL override, zero-width) | Stripped before the model sees it | `triage/sanitize.py` |
| Model talked into "loop" or "abuse" for a real campaign | Injection markers veto every de-prioritizing verdict; `loop` is cross-checked against host count | `policy/engine.py` |
| Model returns an out-of-range multiplier or an unexpected action | Structured output, per-kind allowlist, `[floor, ceiling]` clamp | `policy/engine.py` |
| Model refuses, times out or errors | Returns `None`; policy falls back to dedupe + alert, never throttle | `triage/llm.py`, `policy/engine.py` |
| Cost or DoS through repeated triage | Detector gate, per-tenant cooldown, per-window cache | `detect/anomaly.py`, `triage/llm.py` |
| Flooding to bury a campaign | Per-tenant buckets isolate tenants; dedupe keeps the campaign cheap (unverified: both in the same tenant) | `sim/` |

## Known gaps (as of the scaffold)
- **The injection veto can be gamed by a flooder.** In the `abuse` scenario the flood contains
  injection text, so the policy refuses the `abuse` verdict and the tenant falls back to the
  base quota instead of a stronger throttle (`aal bench`: abuse handled 7.3% under both `flat`
  and `adaptive`). The flat quota still bounds it, so nothing is worse than baseline. But
  "add injection text to avoid throttling" is a real evasion. Day 3 fix: veto only verdicts
  that contradict our own features. High-entropy plus few hosts is abuse whatever the text
  says, so let `abuse` through when the features agree.
- Marker regexes are bypassable with paraphrase. The veto is defense in depth; the allowlist
  and the clamps are the real guarantee.
- A flood mixed with a real campaign in the *same* tenant isn't modelled yet. That's a Day 3
  scenario.
- Limits revert after a fixed hold time; there is no gradual decay.
