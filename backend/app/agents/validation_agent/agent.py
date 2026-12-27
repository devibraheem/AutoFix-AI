"""ValidationAgent (A5): runs AIBV on suspected findings reported by other agents.

Works without any LLM. Findings are validated independently of the agent that produced them.
"""

from __future__ import annotations

from app.agents.base import BaseAgent, ExecutionBudget
from app.evidence.store import EvidenceStore
from app.research.aibv.cost import CostModel
from app.research.aibv.engine import AIBVEngine, EngineConfig, ValidationResult
from app.research.aibv.matrix import TEST_IDS
from app.research.aibv.model import Decision
from app.research.aibv.tools import default_tools
from app.research.aibv.types import Expectations, ValidationContext
from app.schemas import (
    AgentId,
    AgentResult,
    AgentStatus,
    Finding,
    ScanContext,
    ValidationDecision,
    ValidationStatus,
)
from app.schemas.models import utcnow
from app.security.target_guard import TargetPolicy

DECISION_TO_STATUS = {
    Decision.CONFIRMED_DEFECT: ValidationStatus.CONFIRMED_BUG,
    Decision.AGENT_MISTAKE: ValidationStatus.AGENT_ERROR,
    Decision.ENVIRONMENT_FAILURE: ValidationStatus.ENVIRONMENT_FAILURE,
    Decision.EXPECTED_BEHAVIOR: ValidationStatus.EXPECTED_BEHAVIOR,
    Decision.UNCERTAIN: ValidationStatus.INCONCLUSIVE,
}
EVIDENCE_LEVEL_SCORE = {"sufficient": 1.0, "single_hypothesis": 0.75, "partial": 0.5, "none": 0.0}


def to_validation_decision(f: Finding, r: ValidationResult) -> ValidationDecision:
    """`confidence` is an ordinal evidence-sufficiency score, not a probability."""
    return ValidationDecision(
        finding_id=f.finding_id,
        status=DECISION_TO_STATUS[r.decision],
        confidence=EVIDENCE_LEVEL_SCORE.get(r.evidence_level, 0.0),
        rationale=r.stop_reason,
        test_ids=[s.selected for s in r.trace],
    )


def apply_decision(f: Finding, r: ValidationResult) -> Finding:
    """Return the finding updated with the validation outcome (repair eligibility only from AIBV)."""
    return f.model_copy(
        update={"validation_status": DECISION_TO_STATUS[r.decision], "repair_eligible": r.repair_eligible}
    )


class ValidationAgent(BaseAgent):
    agent_id = AgentId.A5_VALIDATION
    description = "AIBV: separates real bugs from false alarms (LLM-free)"
    allowed_tools = ("playwright", "httpx")
    implemented = True

    def __init__(
        self,
        *,
        findings: list[Finding],
        scan_report: dict,
        store: EvidenceStore,
        policy: TargetPolicy,
        scope_origin: str,
        expectations: Expectations | None = None,
        config: EngineConfig | None = None,
        cost_model: CostModel | None = None,
    ) -> None:
        super().__init__(ExecutionBudget(max_seconds=600, max_steps=50, max_llm_calls=0))
        self.findings, self.report, self.store = findings, scan_report, store
        self.policy, self.scope_origin = policy, scope_origin
        self.expectations = expectations or Expectations()
        self.engine = AIBVEngine(default_tools(), cost_model or CostModel.load(TEST_IDS), config)
        self.results: list[ValidationResult] = []

    async def execute(self, context: ScanContext) -> AgentResult:
        started = utcnow()
        updated: list[Finding] = []
        for f in self.findings:
            ctx = ValidationContext(
                f, self.report, self.store, self.policy, self.scope_origin, self.expectations
            )
            r = await self.engine.validate(ctx)
            self.results.append(r)
            updated.append(apply_decision(f, r))
        return AgentResult(
            agent_id=self.agent_id,
            scan_id=context.scan_id,
            status=AgentStatus.SUCCEEDED,
            findings=updated,
            started_at=started,
            finished_at=utcnow(),
        )
