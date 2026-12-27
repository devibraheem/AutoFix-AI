"""Category-specific routing/validation policies. Functional bugs go to AIBV; everything else has its own rule
and is NEVER confirmed as a functional bug by the orchestrator."""

from __future__ import annotations

from dataclasses import dataclass

from app.schemas import AgentId, FindingCategory


@dataclass(frozen=True)
class CategoryPolicy:
    category: FindingCategory
    owner_agent: AgentId  # agent expected to produce/verify findings of this category
    validator: str  # "aibv" or a human-readable validation requirement
    auto_confirm_allowed: bool
    repair_allowed: bool
    note: str


POLICIES: dict[FindingCategory, CategoryPolicy] = {
    FindingCategory.FUNCTIONAL: CategoryPolicy(
        FindingCategory.FUNCTIONAL,
        AgentId.A5_VALIDATION,
        "aibv",
        True,
        True,
        "Suspected functional defects are validated independently by AIBV (A5).",
    ),
    FindingCategory.RUNTIME_ERROR: CategoryPolicy(
        FindingCategory.RUNTIME_ERROR,
        AgentId.A5_VALIDATION,
        "aibv",
        True,
        True,
        "Runtime errors are validated independently by AIBV (A5).",
    ),
    FindingCategory.UX: CategoryPolicy(
        FindingCategory.UX,
        AgentId.A2_HCI,
        "heuristic evaluation by A2 with cited usability heuristic + screenshot "
        "evidence; human review before any action",
        False,
        False,
        "UX/HCI recommendations are advisory; they are never classified as confirmed functional bugs.",
    ),
    FindingCategory.SECURITY: CategoryPolicy(
        FindingCategory.SECURITY,
        AgentId.A3_SECURITY,
        "independent re-observation by A3 (authorized, passive: ZAP passive rules + native checks) plus human triage",
        False,
        False,
        "Passive security alerts are leads, not confirmed vulnerabilities; A3 may confirm a configuration observation independently, and repair always needs developer + security-change approval.",
    ),
    FindingCategory.PERFORMANCE: CategoryPolicy(
        FindingCategory.PERFORMANCE,
        AgentId.A4_PERFORMANCE,
        "repeated Lighthouse measurement by A4 (multiple runs, fixed profile, exclusive of other scans) against a stated threshold",
        False,
        False,
        "Performance observations need repeated measurements; one slow load is not a defect. Lab data is reported separately from field data and is never auto-confirmed.",
    ),
}


def policy_for(category: FindingCategory) -> CategoryPolicy:
    return POLICIES[category]
