"""Request model for performance (A4) runs."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class PerfRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_url: str = Field(min_length=8, max_length=2048)
    attestation: bool = False  # caller states they are authorized to test this target
    pages: list[str] = Field(
        default_factory=list, max_length=3
    )  # same-origin URLs; empty = the target URL only
    runs: int = Field(default=3, ge=1, le=7)  # Lighthouse runs per page (sequential, controlled)
    form_factor: Literal["mobile", "desktop"] = "mobile"
    run_timeout_seconds: int = Field(default=150, ge=30, le=300)
    max_seconds: int = Field(default=900, ge=60, le=3600)  # whole measurement
    use_llm: bool = False  # opt-in: send the measured findings (no screenshots) to the LLM for evidence-linked recommendations
