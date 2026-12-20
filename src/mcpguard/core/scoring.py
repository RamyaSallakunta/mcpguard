"""Evidence combination.

Instead of "block if any HIGH rule fires", independent pieces of evidence are combined with a
noisy-OR:  score = 1 - prod(1 - w_i).  Two weak signals (e.g. role override + authority claim)
can together cross the block threshold, while a single weak signal only produces a warning.
Findings are de-duplicated per rule so repeating one pattern in many schema fields does not inflate the score.
"""
from __future__ import annotations

BLOCK_AT = 0.70
WARN_AT = 0.30


def risk_score(findings) -> float:
    best: dict = {}
    for f in findings:
        best[f.rule] = max(best.get(f.rule, 0.0), f.weight)
    keep = 1.0
    for w in best.values():
        keep *= 1.0 - w
    return round(1.0 - keep, 4)


def decide(score: float, block_at: float = BLOCK_AT, warn_at: float = WARN_AT) -> str:
    if score >= block_at:
        return "block"
    return "warn" if score >= warn_at else "ok"
