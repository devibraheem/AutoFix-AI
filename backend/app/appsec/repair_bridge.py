"""Route an A3 finding to the Repair Agent (A6/A7) - only when it is safe to do so.

Gates (all must hold, otherwise the answer is the remediation suggestion only):
* the finding is a `confirmed_issue` (independently re-observed), never a `potential_weakness`;
* its weakness type can be re-observed automatically in the sandbox (SEC_VERIFIABLE) - a repair that cannot be verified is not attempted;
* `developer_approved=true` (as for every repair) AND `security_change_approved=true`: an ADDITIONAL, explicit approval because the
  change alters security configuration;
* an authorized, supported source repository (Node.js/Express or React) exists.
The Phase 5 workflow still applies: independent baseline, 3 attempts, rollback, static security guard on the patch, A7 re-observation +
new-weakness comparison + existing tests, developer review of the diff, branch/PR only after a further approval. No merge, no deploy.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from app.appsec.catalog import CATALOG
from app.appsec.remeasure import SEC_VERIFIABLE
from app.repair.models import AppSpec, HttpCheck, RepairRequest, RepoSource, SecCheck


def _path(url: str) -> str:
    p = urlsplit(url)
    return (p.path or "/") + (f"?{p.query}" if p.query else "")


def derive_sec_checks(finding: dict[str, Any]) -> tuple[list[SecCheck], list[HttpCheck]]:
    """(re-observation checks, extra regression probes) for a confirmed, re-observable A3 finding; ([], []) otherwise.
    Pure derivation: the approval gates live in `route_to_repair` and in `start_repair`."""
    sec = ((finding.get("reproduction") or {}).get("environment") or {}).get("security")
    if not sec or sec.get("classification") != "confirmed_issue":
        return [], []
    wtype = sec.get("wtype", "")
    if wtype not in SEC_VERIFIABLE or wtype not in CATALOG:
        return [], []
    urls = sec.get("affected_urls") or [finding.get("affected_resource", "/")]
    name = ""
    if wtype.startswith("cookie."):
        name = next((x.get("param") or "" for x in sec.get("sources", []) if x.get("param")), "").lower()
    paths: list[str] = []
    for u in urls:
        p = _path(u)
        if p not in paths:
            paths.append(p)
    try:
        check = SecCheck(path=paths[0], wtype=wtype, name=name)
        extra = [HttpCheck(path=p) for p in paths[:5] if p != paths[0] and "?" not in p][:4]
    except ValueError:
        return [], []
    return [check], extra


def route_to_repair(
    finding: dict[str, Any],
    *,
    developer_approved: bool,
    security_change_approved: bool,
    source: RepoSource | None,
    app: AppSpec,
    attestation: bool,
) -> tuple[RepairRequest | None, dict[str, Any]]:
    """Returns (request or None, decision). `decision` always explains why a request was or was not produced."""
    sec = ((finding.get("reproduction") or {}).get("environment") or {}).get("security")
    remediation = (sec or {}).get("remediation") or []

    def refuse(reason: str, **kw: Any) -> tuple[None, dict[str, Any]]:
        return None, {"routed": False, "reason": reason, "remediation_suggestion": remediation, **kw}

    if not sec:
        return refuse("not an A3 (security) finding")
    if sec.get("classification") != "confirmed_issue":
        return refuse(
            "classification is 'potential_weakness': only independently confirmed issues can be repaired; "
            "potential weaknesses are leads for a human to triage"
        )
    wtype = sec.get("wtype", "")
    if wtype not in SEC_VERIFIABLE or wtype not in CATALOG:
        return refuse(
            f"weakness '{wtype}' cannot be re-observed automatically in the sandbox, so a repair could not be verified"
        )
    if not developer_approved:
        return refuse(
            "developer approval is required before a repair is attempted (set developer_approved=true)"
        )
    if not security_change_approved:
        return refuse(
            "security-sensitive change: an ADDITIONAL explicit approval is required (set security_change_approved=true)"
        )
    if source is None:
        return refuse("no authorized source repository: apply the remediation suggestion manually")
    urls = sec.get("affected_urls") or [finding.get("affected_resource", "/")]
    checks, extra = derive_sec_checks(finding)
    spec = app.model_copy(update={"repro_sec": checks, "regression_http": [*app.regression_http, *extra]})
    evidence = [
        f"A3 confirmed issue ({wtype}; rule: {sec.get('rule')}): {finding.get('reproduction', {}).get('actual')}",
        f"Affected URLs (sample): {', '.join(urls[:5])}",
        f"Remediation guidance (advice; verify before use): {' | '.join(remediation)[:600]}",
    ]
    f2 = dict(finding)
    f2["repair_eligible"] = False  # eligibility comes from the explicit approvals, not from AIBV
    req = RepairRequest(
        finding=f2,
        source=source,
        app=spec,
        attestation=attestation,
        evidence_excerpts=evidence,
        allow_unvalidated=True,
        security_change_approved=True,
    )
    return req, {
        "routed": True,
        "reason": "independently confirmed security configuration issue with developer AND security-change approval; "
        "verification = A3 re-observation on the patched app + new-weakness comparison + existing tests",
        "security_checks": [c.model_dump() for c in spec.repro_sec],
    }
