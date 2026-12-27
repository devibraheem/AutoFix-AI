"""Diagnostic rule matrix: predicted observable outcomes per (test, cause).

Each cell is the SET of outcomes the test may produce if that cause holds. Overlapping cells mean the
test cannot guarantee to separate those causes. A composite hypothesis predicts the UNION of its causes'
cells. Cells are modelling assumptions documented in docs/aibv-specification.md; they are not measured.

Gain (the G in the approved formula) counts only pairs whose predicted outcome sets are DISJOINT, i.e.
distinguishable no matter which outcome occurs. Overlap is never assumed to be resolved.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from itertools import combinations

from .model import Cause

D, A, E, X = Cause.DEFECT, Cause.AGENT_MISTAKE, Cause.ENV_FAILURE, Cause.EXPECTED
fs = frozenset

BASE_MATRIX: dict[str, dict[Cause, frozenset[str]]] = {
    # Re-reads the scan's own stored network log. Agent mistakes may still leave a valid record
    # (e.g. a wrongly built URL), so A overlaps everything -> never guaranteed to separate anything.
    "network_inspection": {
        D: fs({"supported"}),
        A: fs({"supported", "unsupported", "policy_blocked"}),
        E: fs({"supported"}),
        X: fs({"supported"}),
    },
    "console_inspection": {
        D: fs({"supported"}),
        A: fs({"supported", "unsupported"}),
        E: fs({"supported"}),
        X: fs({"supported"}),
    },
    "action_trace_verification": {
        D: fs({"trace_valid"}),
        A: fs({"trace_valid", "trace_fault_found"}),
        E: fs({"trace_valid"}),
        X: fs({"trace_valid"}),
    },
    # Only applicable when the user declared an expectation covering the observation.
    "expected_behavior_check": {
        D: fs({"violates_spec"}),
        A: fs({"violates_spec", "allowed_by_spec"}),
        E: fs({"violates_spec"}),
        X: fs({"allowed_by_spec"}),
    },
    # Fresh browser, claim re-derived (not the agent's clicks); control re-located independently.
    "independent_replay": {
        D: fs({"reproduced", "intermittent"}),
        A: fs({"not_reproduced", "trigger_missing"}),
        E: fs({"not_reproduced", "intermittent", "replay_infra_failure"}),
        X: fs({"reproduced"}),
    },
    # Cookie-less direct HTTP fetch of the failing resource (or clean-context reload for runtime errors).
    "clean_session_retest": {
        D: fs({"persists"}),
        A: fs({"persists", "absent"}),
        E: fs({"absent", "unreachable"}),
        X: fs({"persists"}),
    },
    # Live probes of the origin. A transient failure may already have recovered, so E includes healthy.
    "environment_health_check": {
        D: fs({"healthy"}),
        A: fs({"healthy"}),
        E: fs({"healthy", "degraded", "down"}),
        X: fs({"healthy"}),
    },
}

TEST_IDS = tuple(sorted(BASE_MATRIX))


def predicted(
    test_id: str, hypothesis: Iterable[Cause], feasible: frozenset[str], cells: Mapping | None = None
) -> frozenset[str]:
    """Outcomes `test_id` may produce under `hypothesis`, restricted to what the test can produce for this
    finding (`feasible`). If the restriction would leave nothing, the hypothesis makes no testable prediction
    and is treated as unconstrained (conservative: it can never be eliminated by this test)."""
    cells = (cells or BASE_MATRIX)[test_id]
    union: set[str] = set()
    for c in hypothesis:
        union |= cells[c]
    out = frozenset(union) & feasible
    return out if out else feasible


def distinguishable_pairs(
    test_id: str, hypotheses: list[frozenset], feasible: frozenset[str], cells: Mapping | None = None
) -> list[tuple[frozenset, frozenset]]:
    """Pairs guaranteed distinguishable (disjoint predictions). Deterministic order."""
    pairs = []
    for h1, h2 in combinations(hypotheses, 2):
        if not (predicted(test_id, h1, feasible, cells) & predicted(test_id, h2, feasible, cells)):
            pairs.append((h1, h2))
    return pairs


def gain(
    test_id: str, hypotheses: list[frozenset], feasible: frozenset[str], cells: Mapping | None = None
) -> int:
    """G(t): number of remaining hypothesis pairs the test is guaranteed to tell apart."""
    return len(distinguishable_pairs(test_id, hypotheses, feasible, cells))


def partial_gain(
    test_id: str, hypotheses: list[frozenset], feasible: frozenset[str], cells: Mapping | None = None
) -> int:
    """Pairs whose predictions merely DIFFER (some outcome could separate them). Logged for research and used
    only by the `possible` ablation mode; NOT the approved G."""
    return sum(
        1
        for h1, h2 in combinations(hypotheses, 2)
        if predicted(test_id, h1, feasible, cells) != predicted(test_id, h2, feasible, cells)
    )


def expected_gain(
    test_id: str, hypotheses: list[frozenset], feasible: frozenset[str], cells: Mapping | None = None
) -> float:
    """EXPERIMENTAL variant of G (not the approved one): for every pair of remaining hypotheses the Jaccard distance
    of their predicted outcome sets, i.e. the chance that one outcome drawn uniformly from the union separates them.
    A guaranteed pair (disjoint sets) contributes 1, an identical pair 0, an overlapping pair a fraction.
    Assumes every outcome in the union is equally likely a priori (a stated assumption, not measured)."""
    total = 0.0
    for h1, h2 in combinations(hypotheses, 2):
        p1, p2 = predicted(test_id, h1, feasible, cells), predicted(test_id, h2, feasible, cells)
        union = p1 | p2
        total += 1.0 - len(p1 & p2) / len(union) if union else 0.0
    return total


def consistent(
    hypotheses: Iterable[frozenset],
    observations: Mapping[str, tuple[str, frozenset[str]]],
    cells: Mapping | None = None,
) -> list[frozenset]:
    """Hypotheses that can explain every observation. `observations[test] = (outcome, feasible_set)`."""
    return [
        h
        for h in hypotheses
        if all(out in predicted(t, h, feas, cells) for t, (out, feas) in observations.items())
    ]
