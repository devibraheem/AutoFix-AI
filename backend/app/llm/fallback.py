"""A provider that moves to the next model when the current one cannot serve requests at all.

Free Gemini keys have a per-day quota PER MODEL, and models get retired (HTTP 404). Retrying the same model is pointless then, so this
wrapper switches to the next model in the list for the rest of the run and remembers that it did (`switches`), so the report can say
which model really answered. It only reacts to "this model is used up / gone"; every other error is passed on to ManagedLLM unchanged.
"""

from __future__ import annotations

from pydantic import BaseModel

from app.llm.errors import LLMPermanent, LLMRateLimited
from app.llm.types import LLMConfig, LLMProvider, LLMRequest, Usage


class FallbackProvider:
    def __init__(self, providers: list[LLMProvider]) -> None:
        if not providers:
            raise ValueError("FallbackProvider needs at least one provider")
        self._providers = providers
        self._i = 0
        self.switches: list[dict[str, str]] = []

    @property
    def name(self) -> str:
        return self._providers[self._i].name

    @property
    def model(self) -> str:
        return self._providers[self._i].model

    @staticmethod
    def _gone(exc: Exception) -> str | None:
        if isinstance(exc, LLMRateLimited):
            return "quota or rate limit used up (HTTP 429)"
        if isinstance(exc, LLMPermanent) and "HTTP 404" in str(exc):
            return "model not available (HTTP 404)"
        return None

    async def generate(
        self, request: LLMRequest, schema: type[BaseModel], config: LLMConfig
    ) -> tuple[str, Usage]:
        while True:
            current = self._providers[self._i]
            try:
                return await current.generate(request, schema, config)
            except (LLMRateLimited, LLMPermanent) as exc:
                why = self._gone(exc)
                if why is None or self._i + 1 >= len(self._providers):
                    raise
                self._i += 1
                self.switches.append({"from": current.model, "to": self.model, "why": why})
