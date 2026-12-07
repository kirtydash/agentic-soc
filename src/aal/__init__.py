"""Attack-aware adaptive rate limiter.

Layering (outermost authority last):
    detect   -> cheap per-tenant anomaly signals on every event
    triage   -> LLM (or heuristic) classifies a fired burst; advisory only
    policy   -> deterministic allowlist + clamps; the only thing that changes limits
    limiter  -> token buckets, concurrency caps, console priority class
"""

__version__ = "0.1.0"
