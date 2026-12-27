"""Learn the diagnostic rule matrix from labelled evidence instead of writing its cells by hand (AIBV v2, experimental).

Input: observations (truth label, test id, outcome) taken from `exhaustive` runs, which execute every applicable test once.
Rule: cell(test, cause) = the set of outcomes OBSERVED at least `min_count` times for findings whose ground-truth label is that
cause. If a (test, cause) pair was never observed, the hand-written cell is kept (fallback), and the result says so.

Honest limits: the cells describe the benchmark sites they were learned from. An outcome never seen in training is treated as
impossible for that cause, so an unfamiliar outcome produces a contradiction and the engine answers `uncertain` (the safe side).
Learn on one split, evaluate on another; never evaluate on the data the cells were learned from.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable

from app.research.aibv.matrix import BASE_MATRIX
from app.research.aibv.model import Cause

TRUTH_TO_CAUSE = {
    "confirmed_defect": Cause.DEFECT,
    "agent_mistake": Cause.AGENT_MISTAKE,
    "environment_failure": Cause.ENV_FAILURE,
    "expected_behavior": Cause.EXPECTED,
}


def fit_cells(
    observations: Iterable[tuple[str, str, str]], min_count: int = 1
) -> tuple[dict[str, dict[Cause, frozenset[str]]], dict]:
    """Return (cells, report). `observations` = (truth_label, test_id, outcome); labels without a cause (e.g. uncertain) are skipped."""
    counts: Counter[tuple[str, Cause, str]] = Counter()
    for truth, test, outcome in observations:
        cause = TRUTH_TO_CAUSE.get(truth)
        if cause is not None and test in BASE_MATRIX:
            counts[(test, cause, outcome)] += 1
    cells: dict[str, dict[Cause, frozenset[str]]] = {}
    report: dict = {"min_count": min_count, "fallback_to_hand_written": [], "changed_vs_hand_written": []}
    for test, base in BASE_MATRIX.items():
        cells[test] = {}
        for cause, hand in base.items():
            seen = frozenset(
                o for (t, c, o), n in counts.items() if t == test and c == cause and n >= min_count
            )
            if not seen:
                cells[test][cause] = hand
                report["fallback_to_hand_written"].append(f"{test}/{cause.value}")
                continue
            cells[test][cause] = seen
            if seen != hand:
                report["changed_vs_hand_written"].append(
                    {"cell": f"{test}/{cause.value}", "hand": sorted(hand), "learned": sorted(seen)}
                )
    return cells, report
