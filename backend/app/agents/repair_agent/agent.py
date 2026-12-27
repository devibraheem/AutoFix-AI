"""RepairAgent: Root cause, solutions and code patches. Not implemented yet (unavailable)."""

from app.agents.base import BaseAgent
from app.schemas import AgentId, AgentResult, ScanContext


class RepairAgent(BaseAgent):
    agent_id = AgentId.A6_REPAIR
    description = "Root cause, solutions and code patches"
    allowed_tools = ("gemini", "github")
    implemented = False

    async def execute(self, context: ScanContext) -> AgentResult:  # pragma: no cover
        raise NotImplementedError
