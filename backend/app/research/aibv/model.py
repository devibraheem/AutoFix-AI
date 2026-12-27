"""Fault model: causes, hypotheses (sets of simultaneous causes) and decisions.

Causes are OPERATIONAL, defined by what independent diagnostics can observe:
  DEFECT          - the failing behaviour persists when re-observed independently of the original agent.
  AGENT_MISTAKE   - the observation is an artefact of the agent: unsupported claim, invalid/unsafe action,
                    stale state, or a control that does not exist.
  ENV_FAILURE     - the failure is transient or infrastructure-level: it vanishes, flickers, or the origin
                    is unavailable when re-observed.
  EXPECTED        - the application behaves as designed under a declared (or presumed) expectation.

A hypothesis is a non-empty SET of causes holding simultaneously ("multiple simultaneous causes").
DEFECT and EXPECTED are mutually exclusive.
"""

from __future__ import annotations

from enum import Enum
from itertools import combinations


class Cause(str, Enum):
    DEFECT = "defect"
    AGENT_MISTAKE = "agent_mistake"
    ENV_FAILURE = "environment_failure"
    EXPECTED = "expected_behavior"


class Decision(str, Enum):
    CONFIRMED_DEFECT = "confirmed_defect"
    AGENT_MISTAKE = "agent_mistake"
    ENVIRONMENT_FAILURE = "environment_failure"
    EXPECTED_BEHAVIOR = "expected_behavior"
    UNCERTAIN = "uncertain"


Hypothesis = frozenset  # frozenset[Cause]

# Priority used ONLY to name the primary decision when several causes are common to every remaining
# hypothesis (e.g. {agent_mistake, environment_failure}); the others are reported as secondary causes.
CAUSE_PRIORITY = (Cause.DEFECT, Cause.AGENT_MISTAKE, Cause.ENV_FAILURE, Cause.EXPECTED)
CAUSE_TO_DECISION = {
    Cause.DEFECT: Decision.CONFIRMED_DEFECT,
    Cause.AGENT_MISTAKE: Decision.AGENT_MISTAKE,
    Cause.ENV_FAILURE: Decision.ENVIRONMENT_FAILURE,
    Cause.EXPECTED: Decision.EXPECTED_BEHAVIOR,
}


def hypothesis_label(h: frozenset) -> str:
    return "+".join(c.value for c in sorted(h, key=lambda c: CAUSE_PRIORITY.index(c)))


def all_hypotheses(universe: frozenset) -> list[frozenset]:
    """Every valid non-empty subset of `universe` (D and X never together), in a deterministic order."""
    ordered = [c for c in CAUSE_PRIORITY if c in universe]
    out: list[frozenset] = []
    for k in range(1, len(ordered) + 1):
        for combo in combinations(ordered, k):
            h = frozenset(combo)
            if Cause.DEFECT in h and Cause.EXPECTED in h:
                continue
            out.append(h)
    return out


def minimal(hyps: list[frozenset]) -> list[frozenset]:
    """Most parsimonious consistent hypotheses: those with the fewest simultaneous causes. Composite
    (multi-cause) hypotheses therefore appear only when no smaller hypothesis explains the evidence."""
    if not hyps:
        return []
    k = min(len(h) for h in hyps)
    return [h for h in hyps if len(h) == k]
