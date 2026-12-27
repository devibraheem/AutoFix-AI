"""Request model for HCI evaluation runs."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class HciRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_url: str = Field(min_length=8, max_length=2048)
    attestation: bool = False  # caller is authorized to test this target
    pages: list[str] = Field(
        default_factory=list, max_length=10
    )  # same-origin URLs; empty = start page + its links
    max_pages: int = Field(default=4, ge=1, le=10)
    viewports: list[Literal["desktop", "tablet", "mobile"]] = Field(
        default=["desktop", "tablet", "mobile"], min_length=1
    )
    use_vision: bool = False  # run the multimodal heuristic assessment (needs an LLM provider)
    # screenshots can show personal data (text inputs are masked, rendered text is not): explicit opt-in per run
    send_screenshots: bool = False
    max_vision_pages: int = Field(default=2, ge=1, le=5)
    max_seconds: int = Field(default=240, ge=30, le=1800)
