"""The approved AIBV prioritisation heuristic. DO NOT CHANGE without approval.

    P(t) = G(t) / [ C(t) * (1 + N(t)) ]

G(t): diagnostic gain  - number of unordered pairs of remaining hypotheses that test t is
                         guaranteed to tell apart (disjoint predicted outcome sets).
C(t): estimated execution cost, strictly positive (normalised measurements, see cost.py).
N(t): previous attempts of t in the SAME diagnostic context (see context.py).

This is an experimental heuristic, not a proven result.
"""

from __future__ import annotations

import math

FORMULA = "P(t) = G(t) / [C(t) * (1 + N(t))]"


def priority(gain: float, cost: float, attempts: int) -> float:
    if not math.isfinite(gain) or gain < 0:
        raise ValueError(f"G(t) must be finite and >= 0, got {gain!r}")
    if not math.isfinite(cost) or cost <= 0:
        raise ValueError(f"C(t) must be finite and strictly positive, got {cost!r}")
    if not isinstance(attempts, int) or isinstance(attempts, bool) or attempts < 0:
        raise ValueError(f"N(t) must be an integer >= 0, got {attempts!r}")
    return gain / (cost * (1 + attempts))
