"""HciAgent (A2): HCI & UX evaluation. Measurable UI defects (deterministic, WCAG-based) and heuristic
recommendations (rules / vision model) are produced and kept separate. See docs/hci-agent.md.

Advisory only: findings are category UX, never auto-confirmed, never repair-eligible by themselves."""

from __future__ import annotations

from collections.abc import Callable

from app.agents.base import BaseAgent, ExecutionBudget
from app.config.settings import Settings
from app.evidence.store import EvidenceStore
from app.hci.models import HciRequest
from app.llm import LLMProvider
from app.schemas import AgentId, AgentResult, AgentStatus, Finding, ScanContext
from app.schemas.models import utcnow
from app.security.target_guard import TargetPolicy


class HciAgent(BaseAgent):
    agent_id = AgentId.A2_HCI
    description = "Evaluates UX/usability (measurable UI checks + Nielsen heuristics, Gemini Vision optional)"
    allowed_tools = ("playwright", "gemini_vision")
    implemented = True

    def __init__(
        self,
        *,
        request: HciRequest | None = None,
        settings: Settings | None = None,
        store: EvidenceStore | None = None,
        policy: TargetPolicy | None = None,
        provider: LLMProvider | None = None,
        is_cancelled: Callable[[], bool] = lambda: False,
    ) -> None:
        super().__init__(
            ExecutionBudget(
                max_seconds=request.max_seconds if request else 240, max_steps=10, max_llm_calls=10
            )
        )
        self.request, self.settings, self.store, self.policy = request, settings, store, policy
        self.provider, self.is_cancelled = provider, is_cancelled
        self.report: dict | None = None

    async def execute(self, context: ScanContext) -> AgentResult:
        if self.request is None or self.settings is None:
            raise RuntimeError("HciAgent needs a request and settings")
        from app.hci.engine import HciEngine  # lazy: avoids a circular import with the orchestrator package

        started = utcnow()
        engine = HciEngine(
            self.settings,
            provider=self.provider,
            store=self.store,
            policy=self.policy,
            is_cancelled=self.is_cancelled,
        )
        self.report = await engine.run(self.request, scan_id=context.scan_id)
        failed = self.report["status"] == "failed"
        return AgentResult(
            agent_id=self.agent_id,
            scan_id=context.scan_id,
            status=AgentStatus.FAILED if failed else AgentStatus.SUCCEEDED,
            findings=[Finding.model_validate(f) for f in self.report["findings"]],
            evidence=engine.store.list(context.scan_id),
            error=self.report.get("error"),
            started_at=started,
            finished_at=utcnow(),
        )
