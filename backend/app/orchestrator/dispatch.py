"""Typed, allowlisted agent/tool dispatcher. Every agent call is a structured AgentRequest -> AgentResponse.

Only (agent, tool) pairs in ALLOWED_TOOLS exist; arguments are validated by strict Pydantic models; agents that are
not implemented answer `unavailable`. There is no shell, no free-form URL and no raw network tool.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.agents import REGISTRY
from app.orchestrator.models import AgentRequest, AgentResponse
from app.schemas import AgentId


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid")


class VisitLinkArgs(_Args):
    option_id: str = Field(pattern=r"^L\d{1,3}$")


class ClickControlArgs(_Args):
    option_id: str = Field(pattern=r"^C\d{1,3}$")


class ValidateFindingArgs(_Args):
    finding_id: str = Field(min_length=1, max_length=80)


class AssessPagesArgs(_Args):
    max_pages: int = Field(default=3, ge=1, le=6)


class PassiveScanArgs(_Args):
    max_pages: int = Field(default=8, ge=1, le=12)


class MeasurePagesArgs(_Args):
    max_pages: int = Field(default=2, ge=1, le=3)
    runs: int = Field(default=2, ge=1, le=3)


ALLOWED_TOOLS: dict[AgentId, dict[str, type[_Args]]] = {
    AgentId.A2_HCI: {"assess_pages": AssessPagesArgs},
    AgentId.A3_SECURITY: {"passive_scan": PassiveScanArgs},
    AgentId.A4_PERFORMANCE: {"measure_pages": MeasurePagesArgs},
    AgentId.A1_FUNCTIONAL: {"visit_link": VisitLinkArgs, "click_control": ClickControlArgs},
    AgentId.A5_VALIDATION: {"validate_finding": ValidateFindingArgs},
}

Handler = Callable[[Any], Awaitable[dict[str, Any]]]


def implemented_agents() -> set[AgentId]:
    return {a for a, cls in REGISTRY.items() if cls.implemented}


class Dispatcher:
    def __init__(
        self, handlers: dict[tuple[AgentId, str], Handler], available: set[AgentId] | None = None
    ) -> None:
        self.handlers = handlers
        self.available = available if available is not None else implemented_agents()

    async def dispatch(self, req: AgentRequest, timeout: float) -> AgentResponse:
        t0 = time.monotonic()

        def resp(status: str, output: dict | None = None, error: str | None = None) -> AgentResponse:
            return AgentResponse(
                request_id=req.request_id,
                agent_id=req.agent_id,
                status=status,  # type: ignore[arg-type]
                output=output or {},
                error=error,
                duration_seconds=round(time.monotonic() - t0, 3),
            )

        if req.agent_id not in self.available:
            return resp("unavailable", error=f"agent {req.agent_id.value} is not implemented/available")
        tools = ALLOWED_TOOLS.get(req.agent_id, {})
        schema = tools.get(req.tool)
        if schema is None:
            return resp("rejected", error=f"tool '{req.tool}' is not allowlisted for {req.agent_id.value}")
        try:
            args = schema.model_validate(req.args)
        except ValidationError as exc:
            return resp(
                "rejected", error=f"invalid arguments for {req.tool}: {str(exc.errors()[0]['msg'])[:120]}"
            )
        handler = self.handlers.get((req.agent_id, req.tool))
        if handler is None:
            return resp("unavailable", error=f"no handler registered for {req.agent_id.value}.{req.tool}")
        try:
            out = await asyncio.wait_for(handler(args), timeout=timeout)
            return resp("ok", out)
        except TimeoutError:
            return resp("timeout", error=f"{req.tool} exceeded {timeout}s")
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            code = getattr(exc, "code", type(exc).__name__)
            return resp("error", error=f"{code}: {str(exc)[:200]}")
