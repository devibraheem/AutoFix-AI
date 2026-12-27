"""A7 re-measurement specs (A2 UI / A3 security / A4 performance) are built from the finding when the operator gave none."""

import importlib.util
from pathlib import Path

from app.repair.derive import derive_app_spec, with_derived_repro
from app.repair.models import AppSpec, HttpCheck, RepairRequest, UiCheck

_T = Path(__file__).parent


def _load(name):  # noqa: ANN001, ANN202
    spec = importlib.util.spec_from_file_location(name, _T / f"{name}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


H, S, P = _load("test_hci_unit"), _load("test_security_unit"), _load("test_perf_unit")
APP = AppSpec(start_command=["npm", "start"])


def test_a2_finding_gets_ui_checks_per_viewport():
    app, note = derive_app_spec(H._finding(viewports=("desktop", "mobile")), APP)
    assert [(c.viewport, c.check_id, c.path) for c in app.repro_ui] == [
        ("desktop", "color.contrast", "/page"),
        ("mobile", "color.contrast", "/page"),
    ]
    assert note["derived"] and "A2" in note["derived"][0]


def test_a2_heuristic_or_unverifiable_check_gets_nothing():
    for f in (H._finding("heuristic_recommendation"), H._finding(check="nav.ambiguous_link_text")):
        app, note = derive_app_spec(f, APP)
        assert app is APP and note["derived"] == []


def test_a3_needs_confirmation_verifiable_type_and_security_approval():
    app, _ = derive_app_spec(S._finding(), APP, security_change_approved=True)
    assert [(c.wtype, c.path) for c in app.repro_sec] == [("hdr.xcto_missing", "/")]
    assert [c.path for c in app.regression_http] == ["/about"]  # the other affected URL becomes a regression probe
    unapproved, _ = derive_app_spec(S._finding(), APP, security_change_approved=False)
    assert unapproved is APP
    potential, _ = derive_app_spec(S._finding(cls="potential_weakness"), APP, security_change_approved=True)
    assert potential is APP


def test_a4_finding_gets_a_lighthouse_check():
    app, note = derive_app_spec(P._opp_finding(), APP)
    assert app.repro_perf and app.repro_perf[0].audit_id == "render-blocking-insight"
    assert "A4" in note["derived"][0]


def test_operator_spec_always_wins():
    mine = APP.model_copy(update={"repro_ui": [UiCheck(path="/x", viewport="desktop", check_id="color.contrast")]})
    app, note = derive_app_spec(H._finding(), mine)
    assert app is mine and "operator" in note["reason"]
    http = APP.model_copy(update={"repro_http": [HttpCheck(path="/a")]})
    assert derive_app_spec(S._finding(), http, security_change_approved=True)[0] is http


def test_non_measurable_finding_unchanged():
    f = {"finding_id": "x", "reproduction": {"environment": {"kind": "http_error"}}}
    app, note = derive_app_spec(f, APP)
    assert app is APP and "no automatic" in note["reason"]


def test_request_wrapper_uses_the_requests_security_approval():
    req = RepairRequest(finding=S._finding(), app=APP, security_change_approved=True)
    new, note = with_derived_repro(req)
    assert new.app.repro_sec and note["derived"]
    req2 = RepairRequest(finding=S._finding(), app=APP)
    assert with_derived_repro(req2)[0].app.repro_sec == []
