"""SecurityAgent (A3): authorized PASSIVE web security assessment (OWASP ZAP passive scanning + native configuration checks).

Findings are category SECURITY, never auto-repaired, and split into `potential_weakness` and `confirmed_issue`
(independently re-observed configuration, not an exploit). Android/MobSF is an adapter interface only until Phase 7.
See docs/security-agent.md."""

from __future__ import annotations

from collections.abc import Callable

from app.agents.base import BaseAgent, ExecutionBudget
from app.appsec.models import SecurityRequest
from app.config.settings import Settings
from app.evidence.store import EvidenceStore
from app.llm import LLMProvider
from app.schemas import AgentId, AgentResult, AgentStatus, Finding, ScanContext
from app.schemas.models import utcnow
from app.security.target_guard import TargetPolicy


class SecurityAgent(BaseAgent):
    agent_id = AgentId.A3_SECURITY
    description = "Authorized passive web security assessment (OWASP ZAP passive rules + native checks, MobSF adapter interface)"
    allowed_tools = ("zap_passive", "mobsf_adapter")
    implemented = True

    def __init__(
        self,
        *,
        request: SecurityRequest | None = None,
        settings: Settings | None = None,
        store: EvidenceStore | None = None,
        policy: TargetPolicy | None = None,
        provider: LLMProvider | None = None,
        is_cancelled: Callable[[], bool] = lambda: False,
    ) -> None:
        super().__init__(
            ExecutionBudget(
                max_seconds=request.max_seconds if request else 300, max_steps=10, max_llm_calls=4
            )
        )
        self.request, self.settings, self.store, self.policy = request, settings, store, policy
        self.provider, self.is_cancelled = provider, is_cancelled
        self.report: dict | None = None

    async def execute(self, context: ScanContext) -> AgentResult:
        if self.request is None or self.settings is None:
            raise RuntimeError("SecurityAgent needs a request and settings")
        from app.appsec.engine import (
            SecurityEngine,  # lazy: avoids a circular import with the orchestrator package
        )

        started = utcnow()
        engine = SecurityEngine(
            self.settings,
            provider=self.provider,
            store=self.store,
            policy=self.policy,
            is_cancelled=self.is_cancelled,
        )
        self.report = await engine.run(self.request, scan_id=context.scan_id)
        failed = self.report["status"] in ("failed", "rejected")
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
