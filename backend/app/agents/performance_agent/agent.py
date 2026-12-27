"""PerformanceAgent (A4): real Lighthouse lab measurements (repeated, sequential, in a restricted worker) with variability reporting.

Findings are category PERFORMANCE, never auto-repaired, and split into `measured_defect`, `optimization_opportunity` and `uncertain`; lab and field data stay
separate and unavailable metrics are never replaced by made-up values. Android performance is an adapter interface only until Phase 7. See docs/performance-agent.md."""

from __future__ import annotations

from collections.abc import Callable

from app.agents.base import BaseAgent, ExecutionBudget
from app.config.settings import Settings
from app.evidence.store import EvidenceStore
from app.llm import LLMProvider
from app.perf.models import PerfRequest
from app.schemas import AgentId, AgentResult, AgentStatus, Finding, ScanContext
from app.schemas.models import utcnow
from app.security.target_guard import TargetPolicy


class PerformanceAgent(BaseAgent):
    agent_id = AgentId.A4_PERFORMANCE
    description = "Measures web performance with real Lighthouse runs (LCP, CLS, TBT, resources) and reports variability"
    allowed_tools = ("lighthouse", "adb_performance_adapter")
    implemented = True

    def __init__(
        self,
        *,
        request: PerfRequest | None = None,
        settings: Settings | None = None,
        store: EvidenceStore | None = None,
        policy: TargetPolicy | None = None,
        provider: LLMProvider | None = None,
        is_cancelled: Callable[[], bool] = lambda: False,
    ) -> None:
        super().__init__(
            ExecutionBudget(
                max_seconds=request.max_seconds if request else 900, max_steps=10, max_llm_calls=4
            )
        )
        self.request, self.settings, self.store, self.policy = request, settings, store, policy
        self.provider, self.is_cancelled = provider, is_cancelled
        self.report: dict | None = None

    async def execute(self, context: ScanContext) -> AgentResult:
        if self.request is None or self.settings is None:
            raise RuntimeError("PerformanceAgent needs a request and settings")
        from app.perf.engine import PerfEngine  # lazy: avoids a circular import with the orchestrator package

        started = utcnow()
        engine = PerfEngine(
            self.settings,
            provider=self.provider,
            store=self.store,
            policy=self.policy,
            is_cancelled=self.is_cancelled,
        )
        self.report = await engine.run(self.request, scan_id=context.scan_id)
        failed = self.report["status"] in ("failed", "rejected", "unavailable")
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
