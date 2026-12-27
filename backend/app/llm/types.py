"""Provider-neutral request/response types for the multimodal LLM interface."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, TypeVar

from pydantic import BaseModel, ConfigDict, Field

T = TypeVar("T", bound=BaseModel)


class LLMImage(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)
    data: bytes
    mime_type: str = "image/png"


class LLMRequest(BaseModel):
    system: str
    user: str
    images: list[LLMImage] = Field(default_factory=list)
    purpose: str = ""
    max_output_tokens: int | None = (
        None  # per-request override of LLMConfig.max_output_tokens (long structured outputs)
    )


class Usage(BaseModel):
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    estimated: bool = False  # True only for mock providers that approximate tokens


class LLMRecord(BaseModel):
    """One provider call (including failed ones). Retries are separate records."""

    timestamp: str
    purpose: str
    provider: str
    model: str
    attempt: int
    ok: bool
    error: str | None = None
    latency_seconds: float
    usage: Usage = Field(default_factory=Usage)


@dataclass(frozen=True)
class LLMConfig:
    model: str = "gemini-2.5-flash"
    temperature: float = 0.2
    max_output_tokens: int = 1024
    request_budget: int = 40
    token_budget: int = 200_000
    timeout_seconds: float = 30.0
    max_retries: int = 2
    max_invalid_retries: int = 1
    backoff_base_seconds: float = 1.0
    backoff_max_seconds: float = 20.0
    send_screenshots: bool = False

    @classmethod
    def from_settings(cls, s) -> LLMConfig:  # noqa: ANN001
        return cls(
            model=s.gemini_model,
            temperature=s.llm_temperature,
            max_output_tokens=s.llm_max_output_tokens,
            request_budget=s.llm_request_budget,
            token_budget=s.llm_token_budget,
            timeout_seconds=s.llm_timeout_seconds,
            max_retries=s.llm_max_retries,
            max_invalid_retries=s.llm_max_invalid_retries,
            send_screenshots=s.llm_send_screenshots,
        )


class LLMProvider(Protocol):
    """A provider performs ONE attempt and returns raw JSON text + usage. Retries, budgets, timeouts and schema
    validation are applied by ManagedLLM so every provider behaves identically."""

    name: str
    model: str

    async def generate(
        self, request: LLMRequest, schema: type[BaseModel], config: LLMConfig
    ) -> tuple[str, Usage]: ...
