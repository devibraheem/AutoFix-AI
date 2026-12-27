"""AIBV engine: hypothesis tracking, test selection (strategy), evidence update, decision, research trace.

Loop (see docs/aibv-specification.md for pseudocode):
  1. initialise hypotheses (singleton causes; EXPECTED excluded only under a recorded presumption)
  2. R = minimal hypotheses consistent with all outcomes so far (composites appear only when needed)
  3. stop if resolved / no informative test / budget / contradiction
  4. compute G, C, N, P(t) for each admissible test and let the strategy choose (AIBV: highest P)
  5. execute the chosen real diagnostic, record outcome, update hypotheses, repeat
  6. decide; for AIBV, a confirmation phase may DOWNGRADE (never upgrade) a defect decision.
"""

from __future__ import annotations

import random
import time
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, field
from typing import Any, Literal, Protocol

from app.research.aibv import matrix
from app.research.aibv.context import AttemptTracker
from app.research.aibv.cost import CostModel
from app.research.aibv.formula import FORMULA, priority
from app.research.aibv.model import (
    CAUSE_PRIORITY,
    CAUSE_TO_DECISION,
    Cause,
    Decision,
    all_hypotheses,
    hypothesis_label,
    minimal,
)
from app.research.aibv.tools import DiagnosticTool
from app.research.aibv.types import ToolResult, ValidationContext, path_of
from app.schemas import FindingCategory

FIXED_ORDER = (
    "network_inspection",
    "console_inspection",
    "action_trace_verification",
    "expected_behavior_check",
    "independent_replay",
    "clean_session_retest",
    "environment_health_check",
)
CONFIRMATION_TESTS = (
    "independent_replay",
    "clean_session_retest",
    "environment_health_check",
    "network_inspection",
)
# Kinds where the site's own links/resources/scripts/APIs failing is presumed unintended unless the user
# declared otherwise ("universal invariants"). 401/403 and API 4xx are NOT presumed.
REPAIRABLE_KINDS = {"http_error", "api_error", "resource_error", "js_exception"}
OUT_OF_SCOPE_CATEGORIES = {FindingCategory.UX, FindingCategory.SECURITY}


@dataclass
class EngineConfig:
    max_tests: int = 6
    max_cost: float | None = None
    max_attempts_per_test: int = 2
    gain_mode: Literal["guaranteed", "possible", "expected"] = (
        "guaranteed"  # only "guaranteed" is the approved spec
    )
    require_confirmation: bool = True
    # EXPERIMENTAL (Phase 9b, off by default): when no test has positive gain but several hypotheses remain, run ONE last
    # not-yet-run test that could still separate some of them (the cheapest) before reporting `uncertain`.
    final_cheap_test: bool = False
    # EXPERIMENTAL (AIBV v2, off by default): tests that only re-read stored data or declared expectations are deterministic,
    # so running one a second time cannot give new information and is never offered again.
    deterministic_once: bool = False


@dataclass
class Candidate:
    test_id: str
    gain: int
    partial_gain: int
    cost: float
    attempts: int
    priority: float


@dataclass
class TraceStep:
    index: int
    phase: str  # selection | confirmation
    hypotheses_before: list[str]
    candidates: list[dict[str, Any]]
    selected: str
    gain: int
    cost: float
    attempts_before: int
    priority: float
    outcome: str
    aggregated_outcome: str
    hypotheses_after: list[str]
    duration_seconds: float
    details: dict[str, Any]
    contradiction: bool = False


@dataclass
class ValidationResult:
    finding_id: str
    strategy: str
    decision: Decision
    secondary_causes: list[str]
    remaining_hypotheses: list[str]
    repair_eligible: bool
    repair_blockers: list[str]
    evidence_level: str  # ordinal evidence sufficiency, NOT a probability
    stop_reason: str
    assumptions: list[str]
    trace: list[TraceStep]
    tests_executed: int
    total_cost: float
    total_seconds: float
    formula: str = FORMULA
    cost_source: str = ""
    config: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["decision"] = self.decision.value
        return d


class Strategy(Protocol):
    name: str
    stop_when_resolved: bool

    def select(self, cands: list[Candidate], executed: list[str]) -> Candidate | None: ...


class AIBVStrategy:
    """Highest P(t) = G / (C (1+N)) among tests with G > 0. Deterministic tie-break: P, then G, then lower C,
    then test id."""

    stop_when_resolved = True

    def __init__(self, gain_mode: str = "guaranteed") -> None:
        self.name = "aibv" if gain_mode == "guaranteed" else "aibv_possible_gain"
        self.gain_mode = gain_mode

    def select(self, cands: list[Candidate], executed: list[str]) -> Candidate | None:
        useful = [c for c in cands if (c.gain if self.gain_mode == "guaranteed" else c.partial_gain) > 0]
        if not useful:
            return None
        return min(useful, key=lambda c: (-round(c.priority, 12), -c.gain, c.cost, c.test_id))


# Tests whose answer cannot change between two runs on the same finding: they read the scan's stored logs/history or the
# user's declared expectations. (The live tests re-observe the site and CAN change.)
DETERMINISTIC_TESTS = frozenset(
    {"network_inspection", "console_inspection", "action_trace_verification", "expected_behavior_check"}
)


class AIBVExpectedGainStrategy:
    """EXPERIMENTAL variant: same P(t) = G / (C (1+N)) form, but G is the expected (Jaccard) gain of matrix.expected_gain."""

    stop_when_resolved = True
    gain_mode = "expected"

    def __init__(self, name: str = "aibv_expected_gain") -> None:
        self.name = name

    def select(self, cands: list[Candidate], executed: list[str]) -> Candidate | None:
        useful = [c for c in cands if c.priority > 0]
        if not useful:
            return None
        return min(useful, key=lambda c: (-round(c.priority, 12), c.cost, c.test_id))


class FixedOrderStrategy:
    name = "fixed_order"
    stop_when_resolved = True

    def select(self, cands: list[Candidate], executed: list[str]) -> Candidate | None:
        by_id = {c.test_id: c for c in cands if c.attempts == 0}
        for t in FIXED_ORDER:
            if t in by_id:
                return by_id[t]
        return None


class RandomStrategy:
    name = "random"
    stop_when_resolved = True

    def __init__(self, seed: int) -> None:
        self.seed = seed
        self.rng = random.Random(seed)

    def select(self, cands: list[Candidate], executed: list[str]) -> Candidate | None:
        pool = sorted((c for c in cands if c.attempts == 0), key=lambda c: c.test_id)
        return self.rng.choice(pool) if pool else None


class ExhaustiveStrategy:
    name = "exhaustive"
    stop_when_resolved = False  # runs every applicable test once

    def select(self, cands: list[Candidate], executed: list[str]) -> Candidate | None:
        by_id = {c.test_id: c for c in cands if c.attempts == 0}
        for t in FIXED_ORDER:
            if t in by_id:
                return by_id[t]
        return None


def decide(R: list[frozenset], contradiction: bool) -> tuple[Decision, list[Cause], str]:
    """Decision from the minimal consistent hypotheses. Common-cause rule: the causes present in EVERY remaining
    hypothesis are established; if none, the state stays UNCERTAIN."""
    if contradiction or not R:
        return Decision.UNCERTAIN, [], "contradictory evidence: no hypothesis explains all outcomes"
    common = frozenset.intersection(*R)
    if not common:
        return (
            Decision.UNCERTAIN,
            [],
            "remaining hypotheses disagree: " + " | ".join(hypothesis_label(h) for h in R),
        )
    ordered = [c for c in CAUSE_PRIORITY if c in common]
    primary = ordered[0]
    secondary = [c for c in CAUSE_PRIORITY if c in set().union(*R) and c != primary]
    return CAUSE_TO_DECISION[primary], secondary, f"common cause(s): {', '.join(c.value for c in ordered)}"


class AIBVEngine:
    def __init__(
        self,
        tools: Mapping[str, DiagnosticTool],
        cost_model: CostModel,
        config: EngineConfig | None = None,
        strategy: Strategy | None = None,
        attempts: AttemptTracker | None = None,
        outcome_cache: dict[tuple[str, str, int], ToolResult] | None = None,
        cells: Mapping | None = None,
    ) -> None:
        self.tools = dict(tools)
        self.costs = cost_model
        self.config = config or EngineConfig()
        self.strategy = strategy or AIBVStrategy(self.config.gain_mode)
        self.attempts = attempts or AttemptTracker()
        self.cache = outcome_cache
        self.cells = (
            cells  # None = the hand-written BASE_MATRIX (approved); otherwise cells learned from data (v2)
        )

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def out_of_scope_reason(ctx: ValidationContext) -> str | None:
        f = ctx.finding
        if f.category in OUT_OF_SCOPE_CATEGORIES or f.source_agent.value in ("a2_hci", "a3_security"):
            return "UX recommendations and passive security alerts are never auto-classified as confirmed functional bugs"
        return None

    @staticmethod
    def initial_universe(ctx: ValidationContext) -> tuple[frozenset[Cause], list[str]]:
        sig, kind = ctx.signature, ctx.kind
        assumptions: list[str] = []
        status = sig.get("status") or 0
        declared = bool(ctx.expectations.statuses_for(path_of(sig.get("resource_url") or "")))
        presumed = (
            kind in ("js_exception", "resource_error", "nav_failure", "request_failed", "assertion_failed")
            or (kind == "http_error" and status not in (401, 403))
            or (kind == "api_error" and status >= 500)
        )
        universe = frozenset(Cause)
        if kind == "assertion_failed":
            assumptions.append("EXPECTED excluded: a user-declared assertion was violated")
            universe = universe - {Cause.EXPECTED}
        elif presumed and not declared:
            assumptions.append(
                f"EXPECTED excluded by presumption: a failing '{kind}' on the site's own page/resource is assumed "
                "unintended unless an expectation is declared (generic web-functional oracle)"
            )
            universe = universe - {Cause.EXPECTED}
        return universe, assumptions

    def _candidates(
        self, ctx: ValidationContext, R: list[frozenset], feasible: dict[str, frozenset[str]]
    ) -> list[Candidate]:
        out: list[Candidate] = []
        fid = ctx.finding.finding_id
        for tid in sorted(feasible):
            n = self.attempts.attempts(fid, tid)
            if n >= self.config.max_attempts_per_test:
                continue
            if self.config.deterministic_once and tid in DETERMINISTIC_TESTS and n >= 1:
                continue
            g = matrix.gain(tid, R, feasible[tid], self.cells)
            pg = matrix.partial_gain(tid, R, feasible[tid], self.cells)
            c = self.costs.cost(tid)
            mode = getattr(self.strategy, "gain_mode", "guaranteed")
            gain_used = (
                pg
                if mode == "possible"
                else matrix.expected_gain(tid, R, feasible[tid], self.cells)
                if mode == "expected"
                else g
            )
            out.append(Candidate(tid, g, pg, c, n, priority(gain_used, c, n)))
        return out

    async def _run_test(self, ctx: ValidationContext, tid: str) -> ToolResult:
        n = self.attempts.attempts(ctx.finding.finding_id, tid)
        key = (ctx.finding.finding_id, tid, n)
        if self.cache is not None and key in self.cache:
            return self.cache[key]
        t0 = time.monotonic()
        res = await self.tools[tid].run(ctx)
        res.duration = res.duration or (time.monotonic() - t0)
        if self.cache is not None:
            self.cache[key] = res
        return res

    # ------------------------------------------------------------------ main
    async def validate(self, ctx: ValidationContext) -> ValidationResult:
        f = ctx.finding
        cfg = self.config
        base: dict[str, Any] = dict(
            finding_id=f.finding_id,
            strategy=self.strategy.name,
            cost_source=self.costs.source,
            config={**asdict(cfg), "strategy": self.strategy.name},
            formula=FORMULA,
        )
        oos = self.out_of_scope_reason(ctx)
        if oos:
            return ValidationResult(
                decision=Decision.UNCERTAIN,
                secondary_causes=[],
                remaining_hypotheses=[],
                repair_eligible=False,
                repair_blockers=[oos],
                evidence_level="none",
                stop_reason="out_of_scope_category",
                assumptions=[],
                trace=[],
                tests_executed=0,
                total_cost=0.0,
                total_seconds=0.0,
                **base,
            )

        universe, assumptions = self.initial_universe(ctx)
        hyps = all_hypotheses(universe)
        feasible = {tid: fz for tid, t in self.tools.items() if (fz := t.feasible(ctx)) is not None}
        history: dict[str, list[str]] = {}
        trace: list[TraceStep] = []
        contradiction = False
        stop_reason = ""
        total_cost = total_seconds = 0.0

        def observations() -> dict[str, tuple[str, frozenset[str]]]:
            obs: dict[str, tuple[str, frozenset[str]]] = {}
            for tid, outs in history.items():
                agg = outs[0] if len(set(outs)) == 1 else "intermittent"
                obs[tid] = (agg, feasible[tid])
            return obs

        def current() -> list[frozenset]:
            return minimal(matrix.consistent(hyps, observations(), self.cells))

        async def step(tid: str, phase: str, R: list[frozenset], cands: list[Candidate]) -> bool:
            nonlocal total_cost, total_seconds, contradiction
            fid = f.finding_id
            n_before = self.attempts.attempts(fid, tid)
            cand = next((c for c in cands if c.test_id == tid), None)
            cost = cand.cost if cand else self.costs.cost(tid)
            res = await self._run_test(ctx, tid)
            if res.outcome not in feasible[tid]:
                raise RuntimeError(f"tool {tid} returned outcome {res.outcome!r} outside its feasible set")
            self.attempts.record(fid, tid)
            history.setdefault(tid, []).append(res.outcome)
            outs = history[tid]
            agg = outs[0] if len(set(outs)) == 1 else "intermittent"
            if agg == "intermittent" and "intermittent" not in feasible[tid]:
                contradiction = True
            R_after = current()
            if not R_after:
                contradiction = True
            total_cost += cost
            total_seconds += res.duration
            trace.append(
                TraceStep(
                    index=len(trace) + 1,
                    phase=phase,
                    hypotheses_before=[hypothesis_label(h) for h in R],
                    candidates=[
                        {
                            "test": c.test_id,
                            "G": c.gain,
                            "G_partial_logged": c.partial_gain,
                            "C": round(c.cost, 4),
                            "N": c.attempts,
                            "P": round(c.priority, 6),
                        }
                        for c in cands
                    ],
                    selected=tid,
                    gain=cand.gain if cand else 0,
                    cost=round(cost, 4),
                    attempts_before=n_before,
                    priority=round(cand.priority, 6) if cand else 0.0,
                    outcome=res.outcome,
                    aggregated_outcome=agg,
                    hypotheses_after=[hypothesis_label(h) for h in R_after],
                    duration_seconds=round(res.duration, 3),
                    details=res.details,
                    contradiction=contradiction,
                )
            )
            return True

        # ---- selection phase
        final_used = False
        while True:
            R = current()
            if not R:
                stop_reason = "contradictory_evidence"
                break
            if len(R) == 1 and self.strategy.stop_when_resolved:
                stop_reason = "resolved_single_hypothesis"
                break
            if contradiction:
                stop_reason = "contradictory_evidence"
                break
            if len(trace) >= cfg.max_tests:
                stop_reason = "budget_max_tests"
                break
            if cfg.max_cost is not None and total_cost >= cfg.max_cost:
                stop_reason = "budget_max_cost"
                break
            cands = self._candidates(ctx, R, feasible)
            chosen = self.strategy.select(cands, [t.selected for t in trace])
            if chosen is None and cfg.final_cheap_test and not final_used and len(R) > 1:
                pool = [c for c in cands if c.attempts == 0 and c.partial_gain > 0]
                if pool:
                    chosen = min(pool, key=lambda c: (c.cost, c.test_id))
                    final_used = True
            if chosen is None:
                stop_reason = (
                    "no_informative_test" if self.strategy.stop_when_resolved else "all_tests_executed"
                )
                break
            await step(chosen.test_id, "selection", R, cands)

        R = current()
        decision, secondary, why = decide(R, contradiction)

        # ---- confirmation phase (AIBV sufficiency policy): may only downgrade a defect decision
        confirmed_ok = False
        blockers: list[str] = []
        if decision == Decision.CONFIRMED_DEFECT and cfg.require_confirmation:
            for tid in CONFIRMATION_TESTS:
                if (
                    tid in feasible
                    and tid not in history
                    and len(trace) < cfg.max_tests + len(CONFIRMATION_TESTS)
                ):
                    await step(tid, "confirmation", R, self._candidates(ctx, R, feasible))
            R = current()
            decision, secondary, why = decide(R, contradiction)
            h = history
            confirmed_ok = (
                decision == Decision.CONFIRMED_DEFECT
                and h.get("independent_replay") == ["reproduced"]
                and h.get("environment_health_check", ["healthy"]) == ["healthy"]
                and ("clean_session_retest" not in feasible or h.get("clean_session_retest") == ["persists"])
                and ("network_inspection" not in feasible or h.get("network_inspection") == ["supported"])
            )
            if not confirmed_ok:
                blockers.append("confirmation phase did not corroborate the defect")

        if contradiction:
            stop_reason = "contradictory_evidence"
        # ---- repair eligibility (the only place it is ever granted)
        if f.category not in (FindingCategory.FUNCTIONAL, FindingCategory.RUNTIME_ERROR):
            blockers.append("category is not a functional/runtime defect")
        if ctx.kind not in REPAIRABLE_KINDS:
            blockers.append(f"kind '{ctx.kind}' is not auto-repairable")
        if decision != Decision.CONFIRMED_DEFECT:
            blockers.append(f"decision is {decision.value}")
        if R != [frozenset({Cause.DEFECT})]:
            blockers.append(
                "remaining hypothesis is not exactly {defect}: " + " | ".join(hypothesis_label(h) for h in R)
            )
        if cfg.require_confirmation and not confirmed_ok:
            blockers.append("sufficiency (replay + retest + health) not established")
        eligible = not blockers
        if decision == Decision.UNCERTAIN:
            level = "none"
        elif eligible:
            level = "sufficient"
        elif len(R) == 1:
            level = "single_hypothesis"
        else:
            level = "partial"
        return ValidationResult(
            decision=decision,
            secondary_causes=[c.value for c in secondary],
            remaining_hypotheses=[hypothesis_label(h) for h in R],
            repair_eligible=eligible,
            repair_blockers=[] if eligible else blockers,
            evidence_level=level,
            stop_reason=stop_reason + f" ({why})",
            assumptions=assumptions,
            trace=trace,
            tests_executed=len(trace),
            total_cost=round(total_cost, 4),
            total_seconds=round(total_seconds, 3),
            **base,
        )


def summarize_trace(result: ValidationResult) -> Iterable[str]:
    for s in result.trace:
        yield (
            f"#{s.index} [{s.phase}] {s.selected}: G={s.gain} C={s.cost} N={s.attempts_before} P={s.priority} "
            f"-> {s.outcome}; R: {s.hypotheses_before} => {s.hypotheses_after}"
        )
