"""AIBV integration tests: real A1 scans, real Chromium replay, real HTTP retests, real benchmark servers."""

from __future__ import annotations

import asyncio

import pytest

from app.agents.validation_agent.agent import ValidationAgent, apply_decision
from app.research.aibv.cost import CostModel
from app.research.aibv.engine import AIBVEngine, EngineConfig
from app.research.aibv.matrix import TEST_IDS
from app.research.aibv.model import Decision
from app.research.aibv.tools import IndependentReplay, default_tools
from app.research.aibv.types import Expectations, ValidationContext
from app.schemas import (
    AgentId,
    Finding,
    FindingCategory,
    Platform,
    ReproductionInfo,
    ScanContext,
    ScanRequest,
    Severity,
)
from tests.conftest import bench, make_manager, run_scan

pytestmark = pytest.mark.browser


def _engine(**kw):
    return AIBVEngine(default_tools(), CostModel.load(TEST_IDS), EngineConfig(**kw))


def _ctx(scan, finding, expectations=None, origin=None):
    return ValidationContext(
        finding,
        scan["report"],
        scan["mgr"].store,
        scan["mgr"].policy(),
        origin or scan["server"].url,
        expectations or Expectations(),
    )


def _find(scan, kind, path):
    for f in (Finding(**x) for x in scan["report"]["findings"]):
        sig = f.reproduction.environment["signature"]
        if sig["kind"] == kind and sig["resource_url"].endswith(path):
            return f
    raise AssertionError(f"no {kind} finding for {path}")


def _claim(base: Finding, fid: str, origin: str, **sig_updates) -> Finding:
    sig = {**base.reproduction.environment["signature"], **sig_updates}
    env = {**base.reproduction.environment, "signature": sig, "kind": sig["kind"]}
    return base.model_copy(
        update={
            "finding_id": fid,
            "affected_resource": sig["resource_url"],
            "reproduction": ReproductionInfo(steps=["claim"], environment=env),
        }
    )


def validate(scan, finding, **kw):
    return asyncio.run(_engine().validate(_ctx(scan, finding, **kw)))


@pytest.fixture(scope="module")
def validation_scan(tmp_path_factory):
    srv = bench.BenchmarkServer("validation").start()
    tmp = tmp_path_factory.mktemp("validation")
    mgr = make_manager(tmp, srv)
    rec, report = run_scan(mgr, srv.url)
    yield {"mgr": mgr, "report": report, "server": srv}
    srv.stop()


# ---------------------------------------------------------------- genuine defects
def test_real_broken_link_confirmed_and_repair_eligible(faulty_scan):
    r = validate(faulty_scan, _find(faulty_scan, "http_error", "/missing-page"))
    assert (
        r.decision == Decision.CONFIRMED_DEFECT and r.repair_eligible and r.remaining_hypotheses == ["defect"]
    )
    outcomes = {s.selected: s.outcome for s in r.trace}
    assert outcomes["independent_replay"] == "reproduced" and outcomes["clean_session_retest"] == "persists"
    assert outcomes["environment_health_check"] == "healthy"
    ir = next(s for s in r.trace if s.selected == "independent_replay")
    assert ir.details["replay_url"].startswith(
        faulty_scan["server"].url
    )  # a brand-new browser fetched it itself


@pytest.mark.parametrize(
    "kind,path",
    [
        ("js_exception", "/js-error"),
        ("resource_error", "/js/missing.js"),
        ("api_error", "/api/live"),
        ("api_error", "/api/profile"),
        ("js_exception", "/click-bugs"),
    ],
)
def test_other_real_defects_are_confirmed(faulty_scan, kind, path):
    r = validate(faulty_scan, _find(faulty_scan, kind, path))
    assert r.decision == Decision.CONFIRMED_DEFECT, (
        path,
        r.decision,
        r.remaining_hypotheses,
        [s.outcome for s in r.trace],
    )
    assert r.repair_eligible


def test_interaction_defect_is_replayed_via_independently_located_control(faulty_scan):
    f = _find(faulty_scan, "api_error", "/api/profile")
    assert (
        f.reproduction.environment["signature"]["trigger"]["text"] == "Load profile"
    )  # attribution fixed in A1
    res = asyncio.run(IndependentReplay().run(_ctx(faulty_scan, f)))
    assert res.outcome == "reproduced" and res.details["trigger_clicked"] is True


def test_console_error_without_declared_expectation_stays_uncertain(faulty_scan):
    r = validate(faulty_scan, _find(faulty_scan, "console_error", "/console-error"))
    assert r.decision == Decision.UNCERTAIN and not r.repair_eligible
    assert set(r.remaining_hypotheses) == {"defect", "expected_behavior"}


def test_request_failed_confirmed_but_not_auto_repairable(faulty_scan):
    r = validate(faulty_scan, _find(faulty_scan, "request_failed", "/api/reset"))
    assert r.decision == Decision.CONFIRMED_DEFECT and not r.repair_eligible
    assert any("not auto-repairable" in b for b in r.repair_blockers)


# ---------------------------------------------------------------- the agent's claim is NOT accepted blindly
def test_hallucinated_claim_is_never_confirmed(faulty_scan):
    base = _find(faulty_scan, "api_error", "/api/live")
    claim = _claim(
        base,
        "h1",
        faulty_scan["server"].url,
        resource_url=faulty_scan["server"].url + "/api/items",
        page_url=faulty_scan["server"].url + "/products",
        trigger=None,
        status=500,
    )
    r = validate(faulty_scan, claim)
    assert r.decision != Decision.CONFIRMED_DEFECT and not r.repair_eligible
    cs = next(s for s in r.trace if s.selected == "clean_session_retest")
    assert cs.outcome == "absent" and cs.details["status"] == 200  # the server really answers 200


def test_claim_with_nonexistent_control_is_agent_mistake(faulty_scan):
    base = _find(faulty_scan, "api_error", "/api/profile")
    claim = _claim(
        base,
        "h2",
        faulty_scan["server"].url,
        trigger={"type": "click", "text": "Checkout now", "page_url": ""},
    )
    r = validate(faulty_scan, claim)
    assert r.decision == Decision.AGENT_MISTAKE and not r.repair_eligible
    assert any(s.selected == "independent_replay" and s.outcome == "trigger_missing" for s in r.trace)


def test_replay_never_clicks_destructive_controls(faulty_scan):
    base = _find(faulty_scan, "api_error", "/api/profile")
    claim = _claim(
        base,
        "h3",
        faulty_scan["server"].url,
        page_url=faulty_scan["server"].url + "/",
        trigger={"type": "click", "text": "Delete account", "page_url": ""},
    )
    res = asyncio.run(IndependentReplay().run(_ctx(faulty_scan, claim)))
    assert res.outcome == "replay_infra_failure" and "unsafe" in res.details.get("note", "")
    assert faulty_scan["server"].hits["POST /api/delete-account"] == 0


def test_stale_agent_claim_about_clean_resource_is_not_confirmed(faulty_scan):
    base = _find(faulty_scan, "resource_error", "/static/missing.css")
    claim = _claim(
        base,
        "h4",
        faulty_scan["server"].url,
        resource_url=faulty_scan["server"].url + "/static/site.css",
        page_url=faulty_scan["server"].url + "/products",
        status=404,
    )
    assert validate(faulty_scan, claim).decision != Decision.CONFIRMED_DEFECT


# ---------------------------------------------------------------- environment
def test_origin_outage_during_validation_is_environment_failure(faulty_scan):
    srv = faulty_scan["server"]
    base = _find(faulty_scan, "api_error", "/api/live")
    claim = base.model_copy(update={"finding_id": "outage-case"})
    srv.set_outage(True)
    try:
        r = validate(faulty_scan, claim)
    finally:
        srv.set_outage(False)
    assert r.decision == Decision.ENVIRONMENT_FAILURE and not r.repair_eligible
    assert r.trace[0].outcome in ("replay_infra_failure", "unreachable")


def test_transient_failure_is_not_confirmed(validation_scan):
    f = _find(validation_scan, "api_error", "/api/flaky-data")
    assert f.reproduction.environment["signature"]["status"] == 500
    r = validate(validation_scan, f)
    assert (
        r.decision != Decision.CONFIRMED_DEFECT and not r.repair_eligible
    )  # server recovered: replay sees 200


# ---------------------------------------------------------------- expected behaviour
def test_declared_expected_404_is_closed_as_expected(validation_scan):
    f = _find(validation_scan, "http_error", "/legacy")
    r = validate(validation_scan, f, expectations=Expectations(expected_statuses={"/legacy": [404]}))
    assert r.decision == Decision.EXPECTED_BEHAVIOR and not r.repair_eligible
    assert any(s.selected == "expected_behavior_check" and s.outcome == "allowed_by_spec" for s in r.trace)


def test_same_404_without_declaration_is_presumed_unintended_but_never_auto_closed(validation_scan):
    r = validate(validation_scan, _find(validation_scan, "http_error", "/legacy"))
    assert r.decision == Decision.CONFIRMED_DEFECT  # presumption recorded, not hidden
    assert any("presumption" in a for a in r.assumptions)


def test_403_without_declaration_is_uncertain_not_a_bug(validation_scan):
    r = validate(validation_scan, _find(validation_scan, "http_error", "/members"))
    assert r.decision == Decision.UNCERTAIN and not r.repair_eligible


# ---------------------------------------------------------------- agent wrapper
def test_validation_agent_applies_decisions_and_never_approves_non_functional(faulty_scan):
    mgr, rep, srv = faulty_scan["mgr"], faulty_scan["report"], faulty_scan["server"]
    real = [Finding(**x) for x in rep["findings"]][:4]
    ux = Finding(
        scan_id=rep["scan_id"],
        title="ux",
        category=FindingCategory.UX,
        source_agent=AgentId.A2_HCI,
        severity=Severity.LOW,
        confidence=0.9,
        affected_resource=srv.url,
        reproduction=ReproductionInfo(environment={"kind": "ux"}),
    )
    sec = ux.model_copy(
        update={
            "finding_id": "sec1",
            "category": FindingCategory.SECURITY,
            "source_agent": AgentId.A3_SECURITY,
        }
    )
    agent = ValidationAgent(
        findings=[*real, ux, sec], scan_report=rep, store=mgr.store, policy=mgr.policy(), scope_origin=srv.url
    )
    ctx = ScanContext(
        scan_id=rep["scan_id"],
        request=ScanRequest(platform=Platform.WEB, target_url=srv.url, project_id="p", authorization_id="a"),
    )
    res = asyncio.run(agent.run(ctx))
    assert res.status.value == "succeeded" and len(res.findings) == 6
    by = {f.finding_id: f for f in res.findings}
    assert (
        by[ux.finding_id].validation_status.value == "inconclusive" and not by[ux.finding_id].repair_eligible
    )
    assert by["sec1"].validation_status.value == "inconclusive" and not by["sec1"].repair_eligible
    for f in res.findings[:4]:
        assert f.validation_status.value != "unvalidated"
        if f.repair_eligible:
            assert f.validation_status.value == "confirmed_bug"
    assert agent.results[0].formula == "P(t) = G(t) / [C(t) * (1 + N(t))]"


def test_apply_decision_only_sets_eligibility_from_validation(faulty_scan):
    f = Finding(**faulty_scan["report"]["findings"][0])
    assert f.repair_eligible is False and f.validation_status.value == "unvalidated"
    r = validate(faulty_scan, f)
    g = apply_decision(f, r)
    assert g.repair_eligible == r.repair_eligible and g.validation_status.value != "unvalidated"
