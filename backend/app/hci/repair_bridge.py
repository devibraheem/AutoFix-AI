"""Route an A2 finding to the Repair Agent (A6/A7) - only when it is safe to do so.

Rules:
* Only MEASURABLE UI defects whose fix can be re-measured automatically are routable. Heuristic recommendations,
  vision-model opinions and uncertain items are never turned into code changes (they stay suggestions).
* A developer must have approved the repair explicitly (`developer_approved=True`) and an authorized, supported source
  repository must exist; otherwise the answer is the suggested fix only.
* The repair itself still goes through the full Phase 5 workflow: independent baseline, A2 re-measurement as the
  reproduction, 3 attempts, rollback, developer review of the diff, branch/PR only after a second approval.
"""

from __future__ import annotations

from typing import Any

from app.hci.fixes import REPAIR_VERIFIABLE
from app.repair.models import AppSpec, RepairRequest, RepoSource, UiCheck


def _selectors(h: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for e in h.get("elements") or []:
        if "selector" in e:
            out.append(e["selector"])
        for side in ("a", "b"):
            if side in e:
                out.append(e[side]["selector"])
    if h.get("selector") and h["selector"] not in ("document", "title"):
        out += [x.strip() for x in h["selector"].split(" x ")]
    seen: list[str] = []
    for s in out:
        if s and s not in seen:
            seen.append(s)
    return seen[:8]


def derive_ui_checks(finding: dict[str, Any]) -> list[UiCheck]:
    """The A2 re-measurement checks for a finding, or [] when it is not a measurable, re-measurable UI defect. No approval logic here."""
    h = ((finding.get("reproduction") or {}).get("environment") or {}).get("hci")
    if not h or h.get("classification") != "measurable_defect" or h.get("check_id") not in REPAIR_VERIFIABLE:
        return []
    path = (h.get("paths") or ["/"])[0]
    try:
        return [
            UiCheck(path=path, viewport=v, check_id=h["check_id"], selectors=_selectors(h))
            for v in (h.get("viewports") or ["desktop"])[:3]
        ]
    except ValueError:
        return []


def route_to_repair(
    finding: dict[str, Any],
    *,
    developer_approved: bool,
    source: RepoSource | None,
    app: AppSpec,
    attestation: bool,
) -> tuple[RepairRequest | None, dict[str, Any]]:
    """Returns (request or None, decision). `decision` always explains why a request was or was not produced."""
    h = ((finding.get("reproduction") or {}).get("environment") or {}).get("hci")
    fix = (h or {}).get("fix") or {}

    def refuse(reason: str, **kw: Any) -> tuple[None, dict[str, Any]]:
        return None, {"routed": False, "reason": reason, "suggested_fix": fix.get("suggestion"), **kw}

    if not h:
        return refuse("not an A2 (HCI) finding")
    if h.get("classification") != "measurable_defect":
        return refuse(
            f"classification is '{h.get('classification')}': only measurable UI defects can be repaired; "
            "subjective/heuristic recommendations stay suggestions for a human to implement"
        )
    if h.get("check_id") not in REPAIR_VERIFIABLE:
        return refuse(
            f"check '{h.get('check_id')}' cannot be re-measured automatically, so a repair could not be verified"
        )
    if not developer_approved:
        return refuse(
            "developer approval is required before a UI repair is attempted (set developer_approved=true)"
        )
    if source is None:
        return refuse("no authorized source repository: use the suggested fix")
    checks = derive_ui_checks(finding)
    spec = app.model_copy(update={"repro_ui": checks})
    evidence = [
        f"A2 measurement ({h['check_id']}, rule: {h.get('rule_source')}): {finding.get('reproduction', {}).get('actual')}",
        f"Affected selector(s): {', '.join(_selectors(h)) or 'page-level'}; viewports: {', '.join(h.get('viewports', []))}",
        f"Design suggestion from A2 (advice, verify before use): {fix.get('suggestion')}",
    ]
    f2 = dict(finding)
    f2["repair_eligible"] = False  # eligibility comes from the explicit approval below, not from AIBV
    return RepairRequest(
        finding=f2,
        source=source,
        app=spec,
        attestation=attestation,
        evidence_excerpts=evidence,
        allow_unvalidated=True,
    ), {
        "routed": True,
        "reason": "measurable UI defect with developer approval; "
        "verification = A2 re-measurement of the same check on the patched app",
        "ui_checks": [c.model_dump() for c in checks],
    }
