"""Common interface for all seven agents. Phase 1: interfaces only."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import ClassVar, Optional

from pydantic import BaseModel, ConfigDict, Field

from app.schemas import AgentId, AgentResult, AgentStatus, ScanContext


class ExecutionBudget(BaseModel):
    model_config = ConfigDict(frozen=True)
    max_seconds: int = Field(default=300, gt=0)
    max_steps: int = Field(default=50, gt=0)
    max_llm_calls: int = Field(default=20, ge=0)


class BaseAgent(ABC):
    """Interface: agent_id, input (ScanContext), output (AgentResult),
    allowed_tools, budget, error state and status."""

    agent_id: ClassVar[AgentId]
    description: ClassVar[str]
    allowed_tools: ClassVar[tuple[str, ...]] = ()
    implemented: ClassVar[bool] = False

    def __init__(self, budget: Optional[ExecutionBudget] = None) -> None:
        self.budget = budget or ExecutionBudget()
        self.status: AgentStatus = AgentStatus.IDLE if self.implemented else AgentStatus.UNAVAILABLE
        self.error: Optional[str] = None

    async def run(self, context: ScanContext) -> AgentResult:
        if not self.implemented:
            self.error = f"{self.agent_id.value} is not implemented yet"
            return AgentResult(
                agent_id=self.agent_id,
                scan_id=context.scan_id,
                status=AgentStatus.UNAVAILABLE,
                error=self.error,
            )
        self.status = AgentStatus.RUNNING
        try:
            result = await self.execute(context)
            self.status = result.status
            return result
        except Exception as exc:  # error state is recorded, not swallowed
            self.status, self.error = AgentStatus.FAILED, str(exc)
            return AgentResult(
                agent_id=self.agent_id,
                scan_id=context.scan_id,
                status=AgentStatus.FAILED,
                error=self.error,
            )

    @abstractmethod
    async def execute(self, context: ScanContext) -> AgentResult: ...
