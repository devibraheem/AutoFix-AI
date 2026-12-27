"""Deterministic scripted provider for tests. Not a stand-in for Gemini results: usage is flagged estimated."""

from __future__ import annotations

import inspect
from collections.abc import Callable
from typing import Any

from pydantic import BaseModel

from app.llm.types import LLMConfig, LLMRequest, Usage

Scripted = str | BaseModel | Exception | Callable[[LLMRequest], Any]


class ScriptedProvider:
    name = "mock"

    def __init__(
        self, responses: list[Scripted], model: str = "mock-model", repeat_last: bool = False
    ) -> None:
        self.model = model
        self._responses = list(responses)
        self._repeat_last = repeat_last
        self.requests: list[LLMRequest] = []

    async def generate(
        self, request: LLMRequest, schema: type[BaseModel], config: LLMConfig
    ) -> tuple[str, Usage]:
        self.requests.append(request)
        if not self._responses:
            raise AssertionError("ScriptedProvider ran out of scripted responses")
        item = (
            self._responses[0] if self._repeat_last and len(self._responses) == 1 else self._responses.pop(0)
        )
        if callable(item) and not isinstance(item, (str, BaseModel, Exception)):
            item = item(request)
            if inspect.isawaitable(item):  # lets tests script slow / failing async providers
                item = await item
        if isinstance(item, Exception):
            raise item
        text = item.model_dump_json() if isinstance(item, BaseModel) else str(item)
        p = (len(request.system) + len(request.user)) // 4
        c = len(text) // 4
        return text, Usage(prompt_tokens=p, completion_tokens=c, total_tokens=p + c, estimated=True)
