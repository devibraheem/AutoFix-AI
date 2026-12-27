"""Request/response models for the Phase 2 website testing API."""

from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, SecretStr, model_validator

from .common import ScanStatus


class _Base(BaseModel):
    model_config = ConfigDict(extra="forbid")


class TestAccount(_Base):
    """Approved test-account credentials. Held in memory for the scan only; never persisted or logged."""

    __test__ = False  # not a pytest class
    username: SecretStr
    password: SecretStr
    login_url: Optional[str] = None  # defaults to the scan target URL
    username_selector: str = "input[type=email], input[name=username], input[name=email], input[name=user]"
    password_selector: str = "input[type=password]"
    submit_selector: str = "button[type=submit], input[type=submit]"


class ScenarioStep(_Base):
    action: Literal["goto", "click", "fill", "press", "wait"]
    selector: Optional[str] = None
    url: Optional[str] = None
    value: Optional[str] = None  # fill text / key name / wait milliseconds

    @model_validator(mode="after")
    def _needs(self) -> ScenarioStep:
        if self.action == "goto" and not self.url:
            raise ValueError("goto requires url")
        if self.action in ("click", "fill", "press") and not self.selector:
            raise ValueError(f"{self.action} requires selector")
        if self.action in ("fill", "press") and self.value is None:
            raise ValueError(f"{self.action} requires value")
        return self


class Assertion(_Base):
    type: Literal["text_visible", "url_contains", "selector_visible", "selector_absent", "title_contains"]
    value: str
    description: Optional[str] = None


class Scenario(_Base):
    name: str = Field(min_length=1, max_length=120)
    steps: list[ScenarioStep] = Field(default_factory=list, max_length=50)
    assertions: list[Assertion] = Field(default_factory=list, max_length=50)


class ExplorationLimits(_Base):
    max_pages: int = Field(default=15, ge=1, le=100)
    max_actions: int = Field(default=40, ge=0, le=300)
    max_actions_per_page: int = Field(default=8, ge=0, le=50)
    max_seconds: int = Field(default=120, ge=5, le=900)
    nav_timeout_ms: int = Field(default=15000, ge=1000, le=60000)
    max_retries: int = Field(default=1, ge=0, le=3)


class WebScanCreate(_Base):
    target_url: str = Field(min_length=8, max_length=2048)
    attestation: bool = Field(description="Must be true: you are authorized to test this target.")
    project_id: Optional[str] = None
    authorization_id: Optional[str] = None
    expected_behavior: Optional[str] = Field(default=None, max_length=4000)  # informational text
    scenarios: list[Scenario] = Field(default_factory=list, max_length=20)
    test_account: Optional[TestAccount] = None
    limits: ExplorationLimits = Field(default_factory=ExplorationLimits)
    allow_mutating_requests: bool = False  # POST/PUT/PATCH/DELETE only during scenarios if True


class ScanStatusResponse(_Base):
    scan_id: str
    status: ScanStatus
    target_url: str
    created_at: str
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    progress: dict[str, Any] = Field(default_factory=dict)
    stop_reason: Optional[str] = None
    error: Optional[str] = None
    finding_count: Optional[int] = None
