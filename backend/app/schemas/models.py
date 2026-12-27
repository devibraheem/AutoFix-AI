"""Pydantic communication schemas shared by orchestrator, agents and API.

Mirrored by frontend/src/types/autofix.ts. tests/test_schemas.py checks field parity.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Optional
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .common import (
    AgentId,
    AgentStatus,
    FindingCategory,
    Platform,
    ScanStatus,
    Severity,
    ValidationStatus,
)


def new_id() -> str:
    return str(uuid4())


def utcnow() -> datetime:
    return datetime.now(UTC)


class _Base(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ScanRequest(_Base):
    """User request. `authorization_id` is mandatory: no scan without authorization."""

    platform: Platform
    target_url: Optional[str] = None  # web
    apk_storage_path: Optional[str] = None  # android (Supabase Storage path)
    project_id: str
    authorization_id: str
    repository_url: Optional[str] = None  # only if repo access is authorized
    enabled_agents: list[AgentId] = Field(default_factory=lambda: list(AgentId))

    @field_validator("target_url")
    @classmethod
    def _http_only(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and not v.lower().startswith(("http://", "https://")):
            raise ValueError("target_url must be http(s)")
        return v

    @model_validator(mode="after")
    def _platform_fields(self) -> ScanRequest:
        if self.platform == Platform.WEB and not self.target_url:
            raise ValueError("web scans require target_url")
        if self.platform == Platform.ANDROID and not self.apk_storage_path:
            raise ValueError("android scans require apk_storage_path")
        return self


class ScanContext(_Base):
    scan_id: str = Field(default_factory=new_id)
    request: ScanRequest
    status: ScanStatus = ScanStatus.QUEUED
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    finding_ids: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)


class Evidence(_Base):
    evidence_id: str = Field(default_factory=new_id)
    scan_id: str
    kind: str  # screenshot | dom | har | log | video | report | trace
    storage_path: str  # private Supabase Storage path
    sha256: Optional[str] = None
    captured_at: datetime = Field(default_factory=utcnow)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ReproductionInfo(_Base):
    steps: list[str] = Field(default_factory=list)
    expected: Optional[str] = None
    actual: Optional[str] = None
    environment: dict[str, Any] = Field(default_factory=dict)


class Finding(_Base):
    finding_id: str = Field(default_factory=new_id)
    scan_id: str
    title: str
    description: str = ""
    category: FindingCategory
    source_agent: AgentId
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    affected_resource: str  # URL, screen name, file path ...
    evidence_ids: list[str] = Field(default_factory=list)
    reproduction: ReproductionInfo = Field(default_factory=ReproductionInfo)
    validation_status: ValidationStatus = ValidationStatus.UNVALIDATED
    repair_eligible: bool = False
    created_at: datetime = Field(default_factory=utcnow)


class DiagnosticTest(_Base):
    """AIBV diagnostic test. priority = G / (C * (1 + N)) - experimental heuristic."""

    test_id: str = Field(default_factory=new_id)
    finding_id: str
    description: str
    diagnostic_gain: float = Field(ge=0.0)  # G(t)
    estimated_cost: float = Field(gt=0.0)  # C(t)
    previous_attempts: int = Field(default=0, ge=0)  # N(t)

    @property
    def priority(self) -> float:
        return self.diagnostic_gain / (self.estimated_cost * (1 + self.previous_attempts))


class ValidationDecision(_Base):
    finding_id: str
    status: ValidationStatus
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: str
    test_ids: list[str] = Field(default_factory=list)
    decided_at: datetime = Field(default_factory=utcnow)


class RepairPatch(_Base):
    repair_id: str = Field(default_factory=new_id)
    finding_id: str
    root_cause: str
    diff: str  # unified diff; never applied automatically to production
    target_branch: Optional[str] = None
    created_at: datetime = Field(default_factory=utcnow)


class VerificationResult(_Base):
    verification_id: str = Field(default_factory=new_id)
    repair_id: str
    finding_id: str
    fixed: bool
    regressions_found: int = Field(default=0, ge=0)
    evidence_ids: list[str] = Field(default_factory=list)
    notes: str = ""


class AgentResult(_Base):
    agent_id: AgentId
    scan_id: str
    status: AgentStatus
    findings: list[Finding] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    error: Optional[str] = None
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
