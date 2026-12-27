"""FunctionalAgent (A1): explores an authorized website with Playwright and reports suspected defects.

No LLM and no repair in this phase: findings come only from what the browser actually observed.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable

from app.agents.base import BaseAgent, ExecutionBudget
from app.agents.functional_agent.analysis import build_findings
from app.evidence.store import EvidenceStore
from app.schemas import AgentId, AgentResult, AgentStatus, ScanContext
from app.schemas.models import utcnow
from app.schemas.web_scan import WebScanCreate
from app.security.target_guard import TargetPolicy, acheck_url
from app.tools.exploration import ExplorationEngine, ExplorationState


class FunctionalAgent(BaseAgent):
    agent_id = AgentId.A1_FUNCTIONAL
    description = "Explores the app and detects functional bugs (Playwright)"
    allowed_tools = ("playwright",)
    implemented = True

    def __init__(
        self,
        *,
        options: WebScanCreate,
        policy: TargetPolicy,
        store: EvidenceStore,
        is_cancelled: Callable[[], bool] = lambda: False,
        on_progress: Callable[[ExplorationState], None] | None = None,
    ) -> None:
        super().__init__(
            ExecutionBudget(
                max_seconds=options.limits.max_seconds,
                max_steps=max(1, options.limits.max_actions),
                max_llm_calls=0,
            )
        )
        self.options, self.policy, self.store = options, policy, store
        self.is_cancelled, self.on_progress = is_cancelled, on_progress
        self.engine: ExplorationEngine | None = None

    async def execute(self, context: ScanContext) -> AgentResult:
        started = utcnow()
        target = await acheck_url(self.options.target_url, self.policy)  # re-verify at execution time
        self.engine = ExplorationEngine(
            scan_id=context.scan_id,
            target=target,
            policy=self.policy,
            store=self.store,
            limits=self.options.limits,
            scenarios=self.options.scenarios,
            test_account=self.options.test_account,
            allow_mutating_requests=self.options.allow_mutating_requests,
            is_cancelled=self.is_cancelled,
            on_progress=self.on_progress,
        )
        hard_limit = (
            time.monotonic() + self.options.limits.max_seconds + 45
        )  # grace for in-flight browser calls
        run_task = asyncio.ensure_future(self.engine.run())
        forced: str | None = None
        while not run_task.done():
            await asyncio.wait({run_task}, timeout=0.25)
            if run_task.done():
                break
            if self.is_cancelled():
                forced = "cancelled"
            elif time.monotonic() > hard_limit:
                forced = "hard_timeout"
            if forced:
                run_task.cancel()  # engine's finally-blocks close the browser and proxy
                break
        try:
            await run_task
        except asyncio.CancelledError:
            pass
        if forced:
            self.engine.state.stop_reason = forced
            self.engine.state.finished_at = self.engine.state.finished_at or utcnow().isoformat()
        return self.collect(context.scan_id, started)

    def collect(self, scan_id: str, started) -> AgentResult:  # noqa: ANN001
        """Build the result from whatever the engine has recorded so far (also used after a hard timeout)."""
        eng = self.engine
        assert eng is not None
        findings = build_findings(scan_id, eng.collector.observations, eng.environment)
        status = AgentStatus.SUCCEEDED
        return AgentResult(
            agent_id=self.agent_id,
            scan_id=scan_id,
            status=status,
            findings=findings,
            evidence=self.store.list(scan_id),
            started_at=started,
            finished_at=utcnow(),
        )
