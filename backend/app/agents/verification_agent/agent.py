"""VerificationAgent: Re-tests applied repairs. Not implemented yet (unavailable)."""

from app.agents.base import BaseAgent
from app.schemas import AgentId, AgentResult, ScanContext


class VerificationAgent(BaseAgent):
    agent_id = AgentId.A7_VERIFICATION
    description = "Re-tests applied repairs"
    allowed_tools = ("playwright", "appium", "pytest")
    implemented = False

    async def execute(self, context: ScanContext) -> AgentResult:  # pragma: no cover
        raise NotImplementedError
