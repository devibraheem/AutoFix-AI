"""Baselines for comparison with AIBV (strategies live in engine.py).

Implemented here:
  * ReplayOnlyValidator  - one independent replay, outcome mapped directly to a decision (no hypothesis logic,
                           no safeguards: a reproduced failure is declared a repair-eligible defect).
  * DirectLLMValidator   - no model is called unless the caller injects a client (Gemini adapter: llm_direct.py).
Strategy baselines (fixed order, random with seed, exhaustive) are `FixedOrderStrategy`, `RandomStrategy`,
`ExhaustiveStrategy` in engine.py and run through the same engine, so only test selection differs.

The information-gain baseline (B6) is implemented in infogain.py; its specification is docs/aibv-baselines.md.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any, Protocol

from app.research.aibv.engine import REPAIRABLE_KINDS, TraceStep, ValidationResult
from app.research.aibv.formula import FORMULA
from app.research.aibv.model import Decision
from app.research.aibv.tools import IndependentReplay
from app.research.aibv.types import ValidationContext


class LLMNotConfigured(RuntimeError):
    pass


class LLMClient(Protocol):
    def classify(self, finding_json: str) -> dict[str, Any]:
        """Return {"label": <Decision value>, "rationale": str}. Implemented by the caller (e.g. a Gemini adapter)."""
        ...


class DirectLLMValidator:
    """Direct LLM reporting baseline: the model sees only the finding text and answers; no diagnostics run."""

    name = "direct_llm"

    def __init__(
        self, client: LLMClient | None = None, render: Callable[[ValidationContext], str] | None = None
    ) -> None:
        self.client = client
        # what the model is shown; defaults to the whole finding. Benchmarks pass a neutral renderer so that
        # injected claims carry no hint of their origin (ids, titles) that a real finding would not have.
        self.render = render or (lambda ctx: ctx.finding.model_dump_json())

    async def validate(self, ctx: ValidationContext) -> ValidationResult:
        if self.client is None:
            raise LLMNotConfigured("DirectLLMValidator needs an injected LLMClient; none is configured")
        shown = self.render(ctx)
        aclassify = getattr(self.client, "aclassify", None)
        if aclassify is not None:  # async clients (e.g. the Gemini adapter in llm_direct.py)
            raw = await aclassify(shown)
        else:
            raw = self.client.classify(shown)
        try:
            decision = Decision(raw["label"])
        except (KeyError, ValueError) as exc:
            raise ValueError(f"LLM returned an invalid label: {raw!r}") from exc
        eligible = decision == Decision.CONFIRMED_DEFECT and ctx.kind in REPAIRABLE_KINDS
        return ValidationResult(
            finding_id=ctx.finding.finding_id,
            strategy=self.name,
            decision=decision,
            secondary_causes=[],
            remaining_hypotheses=[],
            repair_eligible=eligible,
            repair_blockers=[] if eligible else ["not a defect label"],
            evidence_level="unverified_llm_claim",
            stop_reason="llm_single_shot",
            assumptions=[f"rationale: {str(raw.get('rationale', ''))[:300]}"],
            trace=[],
            tests_executed=0,
            total_cost=0.0,
            total_seconds=0.0,
            formula=FORMULA,
            cost_source="n/a",
            config={"strategy": self.name},
        )


class ReplayOnlyValidator:
    name = "replay_only"
    MAPPING = {
        "reproduced": Decision.CONFIRMED_DEFECT,
        "not_reproduced": Decision.ENVIRONMENT_FAILURE,
        "replay_infra_failure": Decision.ENVIRONMENT_FAILURE,
        "trigger_missing": Decision.AGENT_MISTAKE,
        "intermittent": Decision.UNCERTAIN,
    }

    def __init__(self, cost: float = 1.0, cache: dict | None = None) -> None:
        self.cost = cost
        self.cache = cache

    async def validate(self, ctx: ValidationContext) -> ValidationResult:
        tool = IndependentReplay()
        fz = tool.feasible(ctx)
        fid = ctx.finding.finding_id
        if fz is None:
            return ValidationResult(
                finding_id=fid,
                strategy=self.name,
                decision=Decision.UNCERTAIN,
                secondary_causes=[],
                remaining_hypotheses=[],
                repair_eligible=False,
                repair_blockers=["replay not applicable"],
                evidence_level="none",
                stop_reason="replay_not_applicable",
                assumptions=[],
                trace=[],
                tests_executed=0,
                total_cost=0.0,
                total_seconds=0.0,
                formula=FORMULA,
                cost_source="n/a",
                config={"strategy": self.name},
            )
        key = (fid, "independent_replay", 0)
        res = self.cache[key] if self.cache is not None and key in self.cache else await tool.run(ctx)
        if self.cache is not None:
            self.cache[key] = res
        decision = self.MAPPING[res.outcome]
        eligible = decision == Decision.CONFIRMED_DEFECT and ctx.kind in REPAIRABLE_KINDS
        step = TraceStep(
            index=1,
            phase="selection",
            hypotheses_before=[],
            candidates=[],
            selected="independent_replay",
            gain=0,
            cost=self.cost,
            attempts_before=0,
            priority=0.0,
            outcome=res.outcome,
            aggregated_outcome=res.outcome,
            hypotheses_after=[],
            duration_seconds=round(res.duration, 3),
            details=res.details,
        )
        return ValidationResult(
            finding_id=fid,
            strategy=self.name,
            decision=decision,
            secondary_causes=[],
            remaining_hypotheses=[],
            repair_eligible=eligible,
            repair_blockers=[] if eligible else ["replay did not reproduce / not a repairable kind"],
            evidence_level="single_replay",
            stop_reason="single_replay",
            assumptions=[],
            trace=[step],
            tests_executed=1,
            total_cost=self.cost,
            total_seconds=round(res.duration, 3),
            formula=FORMULA,
            cost_source="n/a",
            config={"strategy": self.name},
        )


def result_json(r: ValidationResult) -> str:
    return json.dumps(r.to_dict(), indent=2, default=str)
