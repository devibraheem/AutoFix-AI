"""Typed models for the repair (A6) / verification (A7) workflow."""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ---------------------------------------------------------------- what the LLM may return
class FileEdit(_Strict):
    """One exact search/replace edit. `search` must occur exactly once in the file (checked in code)."""

    path: str = Field(min_length=1, max_length=300)
    search: str = Field(min_length=1, max_length=6000)
    replace: str = Field(max_length=6000)


class PatchProposal(_Strict):
    root_cause: str = Field(max_length=1200)
    explanation: str = Field(default="", max_length=1500)
    edits: list[FileEdit] = Field(default_factory=list, max_length=6)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    needs_manual_review: bool = False
    manual_review_reason: str = Field(default="", max_length=600)


class PatchReview(_Strict):
    """Output of the independent Patch Review agent: it sees the finding and the exact diff, never the proposer's reasoning."""

    verdict: Literal["ok", "concerns", "blocking"]
    side_effects: list[str] = Field(default_factory=list, max_length=8)
    expected_impact: str = Field(default="", max_length=600)
    notes: str = Field(default="", max_length=800)


class SuggestedFix(_Strict):
    title: str = Field(max_length=200)
    detail: str = Field(max_length=1200)
    likelihood: Literal["low", "medium", "high"] = "medium"


class SuggestionSet(_Strict):
    summary: str = Field(max_length=800)
    fixes: list[SuggestedFix] = Field(default_factory=list, max_length=6)


# ---------------------------------------------------------------- request
class RepoSource(_Strict):
    """Where the code lives. `kind=local` requires the path to sit under REPAIR_AUTHORIZED_LOCAL_ROOTS;
    `kind=github` requires owner/name in REPAIR_AUTHORIZED_GITHUB_REPOS."""

    kind: Literal["local", "github"]
    path: str | None = None
    repo: str | None = None  # "owner/name"
    base_branch: str | None = None  # default: the repository's current/default branch

    @field_validator("repo")
    @classmethod
    def _repo(cls, v: str | None) -> str | None:
        import re

        if v is not None and not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}", v):
            raise ValueError("repo must look like owner/name")
        return v


class HttpCheck(_Strict):
    """A safe, loopback-only HTTP probe against the app started inside the sandbox (GET/HEAD only)."""

    method: Literal["GET", "HEAD"] = "GET"
    path: str = Field(pattern=r"^/[A-Za-z0-9_\-./~%?=&:+@,]*$", max_length=300)
    # "fixed" expectation. Default (both unset): any status < 400. "reproduced" is the opposite (>= 400 / no answer).
    expect_status: list[int] | None = None
    body_contains: str | None = Field(default=None, max_length=300)
    body_not_contains: str | None = Field(default=None, max_length=300)
    # operator declares that an empty/placeholder answer ({} [] null ...) is a legitimate result of this endpoint
    # (e.g. an empty list for a user with no rows). Without it, such an answer after a patch is treated as "hidden, not fixed".
    allow_empty: bool = False

    @field_validator("path")
    @classmethod
    def _no_authority(cls, v: str) -> str:
        if v.startswith("//") or ".." in v.split("?")[0].split("/"):
            raise ValueError("path must be a single-slash absolute path without '..'")
        return v


class UiCheck(_Strict):
    """Re-measurement of a UI defect with the A2 (HCI) measurement engine against the app started in the sandbox.
    Used to verify measurable UI fixes (layout/contrast/target size ...). Loopback-only, process backend only."""

    path: str = Field(pattern=r"^/[A-Za-z0-9_\-./~%?=&:+@,]*$", max_length=300)
    viewport: Literal["desktop", "tablet", "mobile"]
    check_id: str = Field(max_length=60)
    selectors: list[str] = Field(
        default_factory=list, max_length=8
    )  # element-level checks: the defect must be gone for these


class SecCheck(_Strict):
    """Re-observation of a passive security weakness (A3 catalog type) against the app started in the sandbox:
    a direct loopback GET evaluated with the same rule that reported the finding. Process backend only."""

    path: str = Field(pattern=r"^/[A-Za-z0-9_\-./~%?=&:+@,]*$", max_length=300)
    wtype: str = Field(max_length=60)  # catalog weakness type, e.g. "hdr.xcto_missing"
    name: str = Field(default="", max_length=80)  # cookie name (lower case) for cookie.* types

    @field_validator("path")
    @classmethod
    def _no_authority(cls, v: str) -> str:
        if v.startswith("//") or ".." in v.split("?")[0].split("/"):
            raise ValueError("path must be a single-slash absolute path without '..'")
        return v


class PerfCheck(_Strict):
    """Re-measurement of a performance problem with REAL Lighthouse runs (A4 measurement code) on the app started in the sandbox, in the same
    configuration (form factor, simulated throttling) before and after the patch. Loopback-only, process backend only.
    The problem counts as present while the measured median is above `target` (or, for `audit_score`, while the Lighthouse audit still fails)."""

    path: str = Field(pattern=r"^/[A-Za-z0-9_\-./~%?=&:+@,]*$", max_length=300)
    audit_id: str = Field(max_length=60)  # Lighthouse audit id, e.g. "render-blocking-insight"
    kind: Literal[
        "audit_savings_ms", "audit_savings_bytes", "audit_score", "metric"
    ]  # "metric": only the metric condition below decides
    target: float = Field(ge=0)  # fixed when median savings <= target (ignored for audit_score and metric)
    metric: str | None = Field(default=None, max_length=8)  # optional second condition, e.g. "CLS"
    metric_target: float | None = None
    form_factor: Literal["mobile", "desktop"] = "mobile"
    runs: int = Field(default=3, ge=1, le=5)

    @field_validator("path")
    @classmethod
    def _no_authority(cls, v: str) -> str:
        if v.startswith("//") or ".." in v.split("?")[0].split("/"):
            raise ValueError("path must be a single-slash absolute path without '..'")
        return v


class AppSpec(_Strict):
    """How to build/start/test the project. These come from the operator (never from the LLM or the page).
    Commands are restricted to `npm`/`node` with allowlisted shapes (see tools/sandbox.py)."""

    install: bool = True  # `npm ci --ignore-scripts` when a package-lock.json exists
    build_command: list[str] | None = None  # e.g. ["npm","run","build"]
    test_command: list[str] | None = ["npm", "test"]
    start_command: list[str] | None = None  # e.g. ["npm","start"]; PORT is injected
    ready_path: str = "/"
    start_timeout_seconds: int = 25
    # independent reproduction. If both unset it is derived from the finding (URL path of a failing request).
    repro_http: list[HttpCheck] = Field(default_factory=list, max_length=8)
    repro_ui: list[UiCheck] = Field(
        default_factory=list, max_length=6
    )  # measurable UI defects (A2 re-measurement)
    repro_sec: list[SecCheck] = Field(
        default_factory=list, max_length=8
    )  # passive security weaknesses (A3 re-observation)
    repro_perf: list[PerfCheck] = Field(
        default_factory=list, max_length=4
    )  # performance problems (A4 Lighthouse re-measurement)
    # files written by the VERIFIER after the patch is applied, never visible to the repair model
    repro_overlay: dict[str, str] = Field(default_factory=dict)
    repro_test_command: list[str] | None = None  # e.g. ["node","--test",".autofix-verify/repro.test.js"]
    # probes that must behave the same before/after (regression guard)
    regression_http: list[HttpCheck] = Field(default_factory=list, max_length=12)


class RepairRequest(_Strict):
    finding: dict[str, Any]  # a finding as produced by A1/orchestrator (dict form)
    validation: dict[str, Any] | None = None  # the AIBV decision for that finding, if any
    evidence_excerpts: list[str] = Field(default_factory=list, max_length=20)
    source: RepoSource | None = None  # None -> "source unavailable": suggestions only
    app: AppSpec = Field(default_factory=AppSpec)
    attestation: bool = False  # caller states they are authorized to modify this repository
    max_attempts: int = Field(default=3, ge=1, le=3)
    allow_unvalidated: bool = False  # operator override for findings AIBV has not confirmed (still marked)
    # security-category findings need this ADDITIONAL, explicit approval (a security configuration change reviewed by a human)
    security_change_approved: bool = False


# ---------------------------------------------------------------- results
class Verdict(str, Enum):
    VERIFIED = "verified"
    FAILED = "failed"
    UNCERTAIN = "uncertain"


class CommandResult(BaseModel):
    argv: list[str]
    exit_code: int | None
    timed_out: bool = False
    seconds: float = 0.0
    stdout_tail: str = ""
    stderr_tail: str = ""
    killed_reason: str | None = None


class ProbeResult(BaseModel):
    path: str
    status: int | None
    ok: bool
    detail: str = ""
    # a success status with an empty or placeholder body ("", {}, [], null, ok ...) on a check that did not ask for any body content:
    # the failure may have been hidden instead of fixed
    hollow: bool = False


class TestCounts(BaseModel):
    passed: int | None = None
    failed: int | None = None
    exit_code: int | None = None


class VerificationReport(BaseModel):
    verdict: Verdict
    reasons: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    baseline_reproduced: bool | None = None
    original_failure_fixed: bool | None = None
    build_ok: bool | None = None
    baseline_tests: TestCounts | None = None
    patched_tests: TestCounts | None = None
    regression_ok: bool | None = None
    probes_before: list[ProbeResult] = Field(default_factory=list)
    probes_after: list[ProbeResult] = Field(default_factory=list)
    commands: list[CommandResult] = Field(default_factory=list)
    sandbox: dict[str, Any] = Field(default_factory=dict)


class AttemptRecord(BaseModel):
    attempt: int
    proposal: PatchProposal | None = None
    outcome: Literal["rejected_patch", "verification_failed", "verified", "llm_error", "manual_review"]
    patch_violations: list[str] = Field(default_factory=list)
    diff: str = ""
    verification: VerificationReport | None = None
    rolled_back: bool = False
    feedback_to_repair_agent: str = ""


class RepairStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    AWAITING_APPROVAL = "awaiting_approval"
    FAILED = "failed"
    UNCERTAIN = "uncertain"
    MANUAL_REVIEW = "manual_review_required"
    SUGGESTIONS_ONLY = "suggestions_only"
    INELIGIBLE = "ineligible"
    CANCELLED = "cancelled"
    APPROVED = "approved"
    REJECTED = "rejected"
    BRANCH_PUBLISHED = "branch_published"
    PR_CREATED = "pull_request_created"
