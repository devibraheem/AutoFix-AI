"""Baseline B6: expected-information-gain test selection (see docs/aibv-baselines.md for the specification).

Only the SELECTION rule differs from AIBV. Everything else is the same engine: same hypotheses and rule matrix
(for stopping and for the final decision), same measured costs, same real tools, same confirmation phase and
repair gate. So a difference in results isolates "what test to run next".

Belief b(c) is kept over the SINGLETON causes that are still possible (uniform prior, a stated assumption).
Likelihood p(o | t, c):
  * uniform     - 1/|cell| over the outcomes the rule matrix allows for cause c (needs no data)
  * calibrated  - Laplace-smoothed frequencies counted on the DEV split only (see run_aibv_phase9.py)
Selection:  argmax_t IG(t) / C(t),  IG(t) = H(b) - sum_o p(o | t, b) H(b | o, t)   (Shannon entropy, bits).
Each test is run at most once. Tests with IG = 0 are never chosen; no informative test -> stop.

Deliberate simplifications (reported in the paper): the final decision still comes from the engine's
consistency rule, not from a posterior threshold; composite (multi-cause) hypotheses are not in the belief.
"""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Mapping

from app.research.aibv import matrix
from app.research.aibv.cost import CostModel
from app.research.aibv.engine import AIBVEngine, Candidate, EngineConfig, ValidationResult
from app.research.aibv.model import Cause
from app.research.aibv.tools import DiagnosticTool
from app.research.aibv.types import ToolResult, ValidationContext

EPS = 1e-9


def entropy(p: Mapping[Cause, float]) -> float:
    return -sum(v * math.log2(v) for v in p.values() if v > 0)


class Likelihood:
    """p(o | t, c) over the outcomes `feasible` for one finding."""

    def __init__(
        self, counts: Mapping[tuple[str, Cause, str], int] | None = None, alpha: float = 1.0
    ) -> None:
        self.counts = dict(counts or {})
        self.alpha = alpha
        self.calibrated = counts is not None
        self.totals: dict[tuple[str, Cause], int] = defaultdict(int)
        for (t, c, _o), n in self.counts.items():
            self.totals[(t, c)] += n

    def p(self, test_id: str, cause: Cause, outcome: str, feasible: frozenset[str]) -> float:
        if outcome not in feasible:
            return 0.0
        if self.calibrated:
            return (self.counts.get((test_id, cause, outcome), 0) + self.alpha) / (
                self.totals[(test_id, cause)] + self.alpha * len(feasible)
            )
        cell = matrix.predicted(test_id, [cause], feasible)
        return 1.0 / len(cell) if outcome in cell else 0.0


class InfoGainStrategy:
    stop_when_resolved = True

    def __init__(self, name: str) -> None:
        self.name = name

    def select(self, cands: list[Candidate], executed: list[str]) -> Candidate | None:
        useful = [c for c in cands if c.gain > 0 and c.attempts == 0]
        if not useful:
            return None
        return min(useful, key=lambda c: (-round(c.priority, 12), c.cost, c.test_id))


class InfoGainEngine(AIBVEngine):
    def __init__(
        self,
        tools: Mapping[str, DiagnosticTool],
        cost_model: CostModel,
        config: EngineConfig | None = None,
        likelihood: Likelihood | None = None,
        name: str = "infogain_uniform",
        outcome_cache: dict | None = None,
    ) -> None:
        super().__init__(tools, cost_model, config, InfoGainStrategy(name), outcome_cache=outcome_cache)
        self.lik = likelihood or Likelihood()
        self._obs: dict[str, list[tuple[str, str]]] = {}
        self._feasible: dict[str, frozenset[str]] = {}

    async def validate(self, ctx: ValidationContext) -> ValidationResult:
        self._obs[ctx.finding.finding_id] = []
        return await super().validate(ctx)

    async def _run_test(self, ctx: ValidationContext, tid: str) -> ToolResult:
        res = await super()._run_test(ctx, tid)
        self._obs.setdefault(ctx.finding.finding_id, []).append((tid, res.outcome))
        return res

    def _posterior(self, ctx: ValidationContext, feasible: dict[str, frozenset[str]]) -> dict[Cause, float]:
        universe, _ = self.initial_universe(ctx)
        post = {c: 1.0 / len(universe) for c in universe}
        for tid, outcome in self._obs.get(ctx.finding.finding_id, []):
            for c in post:
                post[c] *= self.lik.p(tid, c, outcome, feasible[tid])
        z = sum(post.values())
        if z <= 0:  # nothing explains the observations: no belief to act on
            return {}
        return {c: v / z for c, v in post.items()}

    def expected_gain(
        self, test_id: str, post: Mapping[Cause, float], feasible: dict[str, frozenset[str]]
    ) -> float:
        h0 = entropy(post)
        expected_after = 0.0
        for o in feasible[test_id]:
            joint = {c: post[c] * self.lik.p(test_id, c, o, feasible[test_id]) for c in post}
            po = sum(joint.values())
            if po <= 0:
                continue
            expected_after += po * entropy({c: v / po for c, v in joint.items()})
        return max(0.0, h0 - expected_after)

    def _candidates(
        self, ctx: ValidationContext, R: list[frozenset], feasible: dict[str, frozenset[str]]
    ) -> list[Candidate]:
        post = self._posterior(ctx, feasible)
        out: list[Candidate] = []
        fid = ctx.finding.finding_id
        for tid in sorted(feasible):
            n = self.attempts.attempts(fid, tid)
            if n >= self.config.max_attempts_per_test:
                continue
            ig = self.expected_gain(tid, post, feasible) if post else 0.0
            c = self.costs.cost(tid)
            flag = (
                1 if ig > EPS else 0
            )  # integer "informative" flag; the real value is in `priority` = IG / C
            out.append(Candidate(tid, flag, flag, c, n, ig / c if flag else 0.0))
        return out
