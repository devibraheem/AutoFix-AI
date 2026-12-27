"""Build the A7 re-measurement specs (A2 UI / A3 security / A4 performance) FROM THE FINDING, when the operator gave none.

Before this, only HTTP failures got an automatic reproduction (`derive_http_repro`); an A2/A3/A4 finding reached A7 without
its re-measurement unless the caller had hand-written `repro_ui` / `repro_sec` / `repro_perf`.

Rules
* An operator-supplied spec always wins: nothing is derived when the operator set any `repro_*` list or a reproduction test.
* Only findings that the owning agent can RE-MEASURE are derived (same gates as the A2/A3/A4 repair bridges: measurable UI defect with a
  verifiable check, independently confirmed + re-observable weakness, stable source-repairable optimisation). Everything else yields no check,
  so A7 behaves exactly as before for it.
* This module only builds checks. Approvals (developer, security change, attestation) stay where they were: `start_repair` / the bridges.
* The security check is derived only when `security_change_approved` is already true on the request.
"""

from __future__ import annotations

from typing import Any

from .models import AppSpec, RepairRequest


def _operator_gave_spec(app: AppSpec) -> bool:
    return bool(
        app.repro_ui or app.repro_sec or app.repro_perf or app.repro_http or app.repro_test_command or app.repro_overlay
    )


def derive_app_spec(
    finding: dict[str, Any], app: AppSpec, *, security_change_approved: bool = False
) -> tuple[AppSpec, dict[str, Any]]:
    """Returns (app spec with derived checks, note). The note says what was derived (or why nothing was) and is stored in the report."""
    if _operator_gave_spec(app):
        return app, {"derived": [], "reason": "the operator supplied the reproduction; nothing was derived"}
    # lazy: these pull in the agents' measurement code (Playwright, Lighthouse helpers)
    from app.appsec.repair_bridge import derive_sec_checks
    from app.hci.repair_bridge import derive_ui_checks
    from app.perf.repair_bridge import derive_perf_checks

    env = (finding.get("reproduction") or {}).get("environment") or {}
    update: dict[str, Any] = {}
    derived: list[str] = []
    extra_http = []
    if env.get("hci"):
        ui = derive_ui_checks(finding)
        if ui:
            update["repro_ui"] = ui
            derived.append(f"A2 UI re-measurement ({ui[0].check_id}, {len(ui)} viewport(s))")
    if env.get("security") and security_change_approved:
        sec, extra = derive_sec_checks(finding)
        if sec:
            update["repro_sec"] = sec
            extra_http += extra
            derived.append(f"A3 re-observation ({sec[0].wtype})")
    if env.get("performance"):
        perf, extra = derive_perf_checks(finding)
        if perf:
            update["repro_perf"] = perf
            extra_http += extra
            derived.append(f"A4 Lighthouse re-measurement ({perf[0].audit_id}, {perf[0].runs} runs)")
    if not derived:
        return app, {"derived": [], "reason": "no automatic re-measurement exists for this finding"}
    if extra_http:
        update["regression_http"] = [*app.regression_http, *extra_http][:12]
    return app.model_copy(update=update), {"derived": derived, "reason": "re-measurement built from the finding"}


def with_derived_repro(req: RepairRequest) -> tuple[RepairRequest, dict[str, Any]]:
    app, note = derive_app_spec(req.finding, req.app, security_change_approved=req.security_change_approved)
    if app is req.app:
        return req, note
    return req.model_copy(update={"app": app}), note
