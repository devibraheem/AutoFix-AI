"""Route an A4 finding to the Repair Agent (A6/A7) - only when it is safe and verifiable.

Gates (all must hold, otherwise the answer is the optimization recommendation only):
* an `optimization_opportunity` finding whose audit has a plausible SOURCE fix without a new dependency or a binary asset (render-blocking scripts, static caching
  headers, unsized images, late-discovered LCP image) - everything else (minification, image resizing, compression, code splitting, server latency) stays a recommendation;
* `developer_approved=true` and an authorized, supported source repository (Node/Express or React/HTML);
* verification is a REAL before/after Lighthouse measurement in the same configuration (A7 re-measures twice before and twice after), plus the project's tests,
  regression probes and a comparison of the other metrics. No merge, no deploy; the diff is reviewed by a human.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from app.perf.catalog import OPPORTUNITIES
from app.repair.models import AppSpec, HttpCheck, PerfCheck, RepairRequest, RepoSource

# audits whose verdict is pass/fail (no estimated savings). No metric condition: a metric (e.g. CLS) is only added when it is reproducibly non-zero for the page
SCORE_BASED = {"unsized-images": (None, None), "lcp-discovery-insight": (None, None)}
# audits fixed to speed up a metric: verified by that metric improving by at least 10% (the observed run-to-run variability is ~1%) in the same Lighthouse configuration (a floor of unavoidable cost, e.g. one
# simulated round trip for a tiny stylesheet, would make "audit savings back to zero" unreachable)
METRIC_BASED = {"render-blocking-insight": ("FCP", 0.9)}


def derive_perf_checks(finding: dict[str, Any], runs: int = 3) -> tuple[list[PerfCheck], list[HttpCheck]]:
    try:
        return _derive_perf_checks(finding, runs)
    except ValueError:  # a value the check model rejects (odd path, out-of-range number): no automatic check
        return [], []


def _derive_perf_checks(finding: dict[str, Any], runs: int) -> tuple[list[PerfCheck], list[HttpCheck]]:
    """(Lighthouse re-measurement checks, extra regression probes) for a stable, source-repairable A4 finding; ([], []) otherwise.
    Pure derivation: the approval gates live in `route_to_repair` and in `start_repair`."""
    p = ((finding.get("reproduction") or {}).get("environment") or {}).get("performance")
    if not p or p.get("classification") != "optimization_opportunity":
        return [], []
    aid = p.get("audit")
    spec = OPPORTUNITIES.get(aid or "")
    if spec is None or not spec.repairable:
        return [], []
    facts = p.get("facts", {})
    path = urlsplit(finding.get("affected_resource", "/")).path or "/"
    form = "desktop" if "desktop" in str(p.get("measurement_profile", "")) else "mobile"
    base_metric = (facts.get("metric_medians") or {}).get(METRIC_BASED.get(aid, ("", 0))[0])
    if aid in METRIC_BASED and base_metric:
        m, factor = METRIC_BASED[aid]
        check = PerfCheck(
            path=path,
            audit_id=aid,
            kind="metric",
            target=0,
            metric=m,
            metric_target=round(base_metric * factor, 1),
            form_factor=form,
            runs=runs,
        )
    elif aid in SCORE_BASED:
        metric, mt = SCORE_BASED[aid]
        check = PerfCheck(
            path=path,
            audit_id=aid,
            kind="audit_score",
            target=0,
            metric=metric,
            metric_target=mt,
            form_factor=form,
            runs=runs,
        )
    elif facts.get("estimated_savings_ms", 0) >= max(spec.min_ms, 1):
        check = PerfCheck(
            path=path,
            audit_id=aid,
            kind="audit_savings_ms",
            target=max(spec.min_ms, 0.5 * float(facts["estimated_savings_ms"])),
            form_factor=form,
            runs=runs,
        )
    else:
        check = PerfCheck(
            path=path,
            audit_id=aid,
            kind="audit_savings_bytes",
            target=max(spec.min_bytes, 0.5 * float(facts.get("estimated_savings_bytes", 0))),
            form_factor=form,
            runs=runs,
        )
    return [check], ([HttpCheck(path=path)] if "?" not in path else [])


def route_to_repair(
    finding: dict[str, Any],
    *,
    developer_approved: bool,
    source: RepoSource | None,
    app: AppSpec,
    attestation: bool,
    runs: int = 3,
) -> tuple[RepairRequest | None, dict[str, Any]]:
    """Returns (request or None, decision). `decision` always explains why a request was or was not produced."""
    p = ((finding.get("reproduction") or {}).get("environment") or {}).get("performance")
    advice = (p or {}).get("remediation") or []

    def refuse(reason: str, **kw: Any) -> tuple[None, dict[str, Any]]:
        return None, {"routed": False, "reason": reason, "recommendation": advice, **kw}

    if not p:
        return refuse("not an A4 (performance) finding")
    if p.get("classification") != "optimization_opportunity":
        return refuse(
            f"classification is '{p.get('classification')}': only stable optimization opportunities with a source-level fix are repaired; "
            "measured symptoms and uncertain results stay recommendations"
        )
    aid = p.get("audit")
    spec = OPPORTUNITIES.get(aid or "")
    if spec is None or not spec.repairable:
        return refuse(
            f"audit '{aid}' needs build-step, asset or infrastructure changes (minification, image resizing, compression, code splitting, server work) "
            "that the Repair Agent cannot make safely: apply the recommendation manually"
        )
    if not developer_approved:
        return refuse(
            "developer approval is required before a performance repair is attempted (set developer_approved=true)"
        )
    if source is None:
        return refuse("no authorized source repository: apply the recommendation manually")
    facts = p.get("facts", {})
    checks, extra_http = derive_perf_checks(finding, runs)
    if not checks:
        return refuse("the measurement could not be turned into a re-measurable check")
    check = checks[0]
    spec_app = app.model_copy(update={"repro_perf": checks, "regression_http": [*app.regression_http, *extra_http]})
    evidence = [
        f"A4 Lighthouse measurement ({p.get('measurement_profile')}): {finding.get('reproduction', {}).get('actual')}",
        f"Evidence: {facts}",
        f"Recommendation (advice; verify before use): {' | '.join(advice)}",
    ]
    f2 = dict(finding)
    f2["repair_eligible"] = False  # eligibility comes from the explicit approval, not from AIBV
    req = RepairRequest(
        finding=f2,
        source=source,
        app=spec_app,
        attestation=attestation,
        evidence_excerpts=[e[:1500] for e in evidence],
        allow_unvalidated=True,
    )
    return req, {
        "routed": True,
        "reason": "stable optimization opportunity with developer approval; verification = real before/after Lighthouse measurement (same configuration), "
        "tests, regression probes and a check that no other metric became poor",
        "performance_checks": [check.model_dump()],
    }
