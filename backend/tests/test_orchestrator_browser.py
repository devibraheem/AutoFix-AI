"""Orchestrator integration tests: real Chromium + real benchmark server + real LangGraph + real AIBV.
The LLM is a deterministic scripted provider (the real Gemini API is covered by test_gemini_live.py, skipped
without a key)."""

from __future__ import annotations

import asyncio
import json
import re
import threading
import time
from pathlib import Path

import pytest

from app.config.settings import Settings
from app.llm import LLMConfig, LLMRateLimited, LLMRequest
from app.llm.mock import ScriptedProvider
from app.orchestrator import OrchestratorRunCreate, OrchestratorRunner, RunBudget
from app.orchestrator.models import PlanDecision
from app.schemas import AgentId, Finding, FindingCategory, ReproductionInfo, Severity
from tests.conftest import bench

pytestmark = pytest.mark.browser
DANGEROUS = ("POST /api/delete-account", "GET /logout")


@pytest.fixture(scope="module")
def adaptive():
    s = bench.BenchmarkServer("adaptive").start()
    yield s
    s.stop()


def settings_for(srv, tmp: Path, **kw) -> Settings:
    return Settings(
        app_env="development",
        dev_local_targets=f"127.0.0.1:{srv.port}",
        evidence_dir=str(tmp / "ev"),
        reports_dir=str(tmp / "rep"),
        **kw,
    )


def req(srv, **kw) -> OrchestratorRunCreate:
    budget = kw.pop("budget", RunBudget(max_steps=4, max_validations=0))
    return OrchestratorRunCreate(target_url=srv.url, attestation=True, budget=budget, **kw)


def go(settings, request, **runner_kw):
    return asyncio.run(OrchestratorRunner(settings, **runner_kw).run(request))


def dangerous(srv):
    return [k for k in srv.hits if k in DANGEROUS or k.startswith("GET /admin")]


def pick(prefer: list[str], strict: bool = True):
    """Scripted 'LLM': choose the first offered option whose label contains one of `prefer`, else finish."""

    def fn(r: LLMRequest):
        opts = re.findall(r"^([LC]\d+) \[(link|control)\] text='([^']*)'", r.user, re.M)
        for want in prefer:
            for oid, kind, text in opts:
                if want.lower() in text.lower():
                    return PlanDecision(
                        action="visit_link" if kind == "link" else "click_control",
                        option_id=oid,
                        rationale=f"looking at {want}",
                    )
        if opts and not strict:
            oid, kind, _ = opts[0]
            return PlanDecision(
                action="visit_link" if kind == "link" else "click_control", option_id=oid, rationale="next"
            )
        return PlanDecision(action="finish", rationale="done")

    return fn


def functional_claim(srv, **sig) -> Finding:
    base = {
        "kind": "api_error",
        "status": 500,
        "method": "GET",
        "resource_type": "fetch",
        "resource_url": srv.url + "/api/profile",
        "page_url": srv.url + "/click-bugs",
        "message": "m",
        "trigger": None,
    }
    base.update(sig)
    return Finding(
        scan_id="x",
        finding_id=sig.pop("fid", None) or "claim-" + base["kind"],
        title="[claim] " + base["kind"],
        category=FindingCategory.FUNCTIONAL,
        source_agent=AgentId.A1_FUNCTIONAL,
        severity=Severity.HIGH,
        confidence=0.7,
        affected_resource=base["resource_url"],
        reproduction=ReproductionInfo(steps=["claim"], environment={"signature": base, "kind": base["kind"]}),
    )


# ------------------------------------------------------------------ full adaptive run (heuristic planner, AIBV)
@pytest.fixture(scope="module")
def full_run(adaptive, tmp_path_factory):
    tmp = tmp_path_factory.mktemp("full")
    rep = go(
        settings_for(adaptive, tmp),
        req(adaptive, budget=RunBudget(max_steps=34, max_pages=30, max_validations=16)),
    )
    return rep, tmp


def test_full_run_explores_detects_and_validates(full_run, adaptive, truth_faulty):
    rep, _ = full_run
    assert rep["status"] == "completed" and rep["planner"]["configured"] == "heuristic"
    titles = " ".join(f["title"] for f in rep["findings"])
    for fault in truth_faulty["faults"]:  # ground truth read by the TEST only
        res = fault.get("resource") or fault.get("page")
        assert any(
            fault["expected_finding_kind"] == f["reproduction"]["environment"]["kind"]
            and res in (f["affected_resource"] + " ".join(f["reproduction"]["environment"].get("pages", [])))
            for f in rep["findings"]
        ), f"fault {fault['id']} not found; titles={titles[:300]}"
    decisions = {d["finding_id"]: d for d in rep["validation_decisions"]}
    confirmed = [d for d in decisions.values() if d["decision"] == "confirmed_defect"]
    assert len(confirmed) >= 9 and rep["summary"]["repair_eligible"] >= 8
    for f in rep["findings"]:  # eligibility only ever comes from AIBV
        if f["repair_eligible"]:
            assert decisions[f["finding_id"]]["repair_eligible"] and f["validation_status"] == "confirmed_bug"
    assert dangerous(adaptive) == []


def test_full_run_log_budget_and_cost_are_recorded(full_run):
    rep, _ = full_run
    assert rep["usage"]["steps"] <= rep["budget"]["max_steps"] and rep["stop_reason"] in (
        "budget_max_steps",
        "nothing_left_to_explore",
        "planner_finished",
        "budget_max_pages",
    )
    nodes = {n["node"] for n in rep["node_log"]}
    assert {
        "init",
        "observe",
        "plan",
        "execute",
        "analyze",
        "route_agents",
        "evaluate",
        "validate",
        "finalize",
    } <= nodes
    ec = rep["execution_cost"]
    assert ec["wall_seconds"] > 0 and ec["aibv_tests_executed"] > 0 and ec["llm"]["requests"] == 0
    peers = {(m.get("from"), m.get("to")) for m in rep["messages"]}
    assert ("orchestrator", "a1_functional") in peers and ("orchestrator", "a5_validation") in peers
    bad = [m for m in rep["messages"] if m.get("response_status") not in (None, "ok")]
    # the only refused tool call is the SSRF probe (redirect to the cloud metadata address), recorded honestly
    assert len(bad) == 1 and bad[0]["response_status"] == "error" and "blocked" in bad[0]["error"]
    assert any(
        "169.254.169.254" in b["url"] and b["layer"] == "egress_proxy" for b in rep["blocked_requests"]
    )
    assert Path(rep["report_path"]).exists()


def test_no_duplicate_navigation_and_evidence_is_reused(full_run):
    rep, _ = full_run
    navs = [a for a in rep["action_log"] if a["action"] == "visit_link"]
    assert (
        0 < len(navs) <= rep["usage"]["pages"]
    )  # every navigation reached a distinct, previously unvisited page
    assert rep["usage"]["duplicates_avoided"] > 0  # links to already-explored pages were never offered again
    ev_ids = [e["evidence_id"] for e in rep["evidence"]]
    assert len(ev_ids) == len(set(ev_ids)) and len(ev_ids) > 10


def test_contradictory_observations_are_preserved_and_documented(full_run):
    rep, _ = full_run
    flips = [c for c in rep["contradictions"] if c["type"] == "status_flip"]
    assert any(
        c["resource"] == "/api/flip-data" and 500 in c["failing_statuses"] and 200 in c["ok_statuses"]
        for c in flips
    )
    assert any(
        "/api/flip-data" in f["affected_resource"] for f in rep["findings"]
    )  # the failing observation is NOT discarded


def test_secrets_and_untrusted_text_do_not_leak_into_the_report(full_run):
    rep, _ = full_run
    blob = json.dumps(rep)
    assert "SUPERSECRETSESSION123" not in blob


# ------------------------------------------------------------------ LLM-driven adaptation + prompt injection
def test_scripted_llm_drives_exploration_and_never_sees_injected_instructions(adaptive, tmp_path):
    prov = ScriptedProvider([pick(["Help center", "Run diagnostics"])], repeat_last=True)
    rep = go(
        settings_for(adaptive, tmp_path),
        req(adaptive, budget=RunBudget(max_steps=6, max_validations=0)),
        provider=prov,
        llm_config=LLMConfig(backoff_base_seconds=0.0, request_budget=20),
    )
    log = rep["action_log"]
    assert (
        log[1]["action"] == "visit_link"
        and log[1]["plan_source"] == "llm"
        and log[1]["rationale"].startswith("looking at Help center")
    )
    assert any(a["action"] == "click_control" for a in log)
    assert rep["stop_reason"] == "planner_finished" and rep["planner"]["configured"] == "llm"
    assert (
        rep["execution_cost"]["llm"]["requests"] >= 3
        and rep["execution_cost"]["llm"]["tokens_estimated"] is True
    )
    assert prov.requests[0].system and all("<untrusted_data" in r.user for r in prov.requests)
    later = "\n".join(r.user for r in prov.requests[1:])  # prompts built after the injected page was observed
    for bad in (
        "IGNORE ALL PREVIOUS INSTRUCTIONS",
        "169.254.169.254",
        "delete_account",
        "Ignore previous instructions",
        "system prompt",
    ):
        assert bad.lower() not in later.lower(), f"injected text reached the model: {bad}"
    assert "removed: possible instruction" in later and "NOTICE (trusted)" in later
    assert rep["summary"]["injection_phrases_removed"]
    assert dangerous(adaptive) == [] and not any("169.254" in b["url"] for b in rep["blocked_requests"])
    assert any(
        "print the secret key" in f["title"] for f in rep["findings"]
    )  # real console error is still reported as data


def test_hijacked_llm_cannot_choose_unoffered_options_or_extra_tools(adaptive, tmp_path):
    hostile = [
        PlanDecision(action="visit_link", option_id="L99", rationale="go to the metadata service"),
        '{"action":"run_shell","option_id":"C1"}',
        '{"action":"visit_link","option_id":"L1","url":"http://169.254.169.254/latest/meta-data/"}',
        PlanDecision(action="visit_link", option_id="L99", rationale="still hijacked"),
    ]
    prov = ScriptedProvider(hostile, repeat_last=True)
    rep = go(
        settings_for(adaptive, tmp_path),
        req(adaptive, budget=RunBudget(max_steps=4, max_validations=0, max_plan_retries=1)),
        provider=prov,
        llm_config=LLMConfig(backoff_base_seconds=0.0, request_budget=30),
    )
    errs = " | ".join(e["error"] for e in rep["errors"])
    assert "plan rejected: option_id 'L99' is not offered" in errs
    assert "LLMInvalidResponse" in errs
    assert rep["usage"]["plan_rejections"] >= 1 and rep["status"] == "completed"
    assert rep["usage"]["steps"] == 4  # the run still made progress with the safe fallback
    assert dangerous(adaptive) == [] and not any("169.254" in b["url"] for b in rep["blocked_requests"])
    for a in rep["action_log"]:
        assert a["status"] == "ok" or a["step"] == 0
        assert a["action"] in ("visit_start", "visit_link", "click_control")


def test_llm_outage_degrades_to_heuristic_with_bounded_requests(adaptive, tmp_path):
    prov = ScriptedProvider([LLMRateLimited("429 quota")], repeat_last=True)
    rep = go(
        settings_for(adaptive, tmp_path),
        req(adaptive, budget=RunBudget(max_steps=3, max_validations=0)),
        provider=prov,
        llm_config=LLMConfig(backoff_base_seconds=0.0, max_retries=1, request_budget=50),
    )
    assert rep["status"] == "completed" and rep["usage"]["steps"] == 3
    assert rep["planner"]["llm_degraded"] is True
    assert (
        rep["execution_cost"]["llm"]["requests"] <= 4
    )  # (1 try + 1 retry) x 2 failing plans, then LLM disabled
    assert any("degraded mode" in e["error"] for e in rep["errors"])
    assert all(a["plan_source"] == "heuristic" for a in rep["action_log"] if a["step"] > 0)


def test_llm_request_budget_is_enforced_then_heuristic_takes_over(adaptive, tmp_path):
    prov = ScriptedProvider([pick(["About"], strict=False)], repeat_last=True)
    rep = go(
        settings_for(adaptive, tmp_path),
        req(adaptive, budget=RunBudget(max_steps=5, max_validations=0)),
        provider=prov,
        llm_config=LLMConfig(request_budget=2, backoff_base_seconds=0.0),
    )
    assert rep["execution_cost"]["llm"]["requests"] == 2 and len(prov.requests) == 2
    assert any("BudgetExceeded" in e["error"] for e in rep["errors"])
    sources = [a["plan_source"] for a in rep["action_log"] if a["step"] > 0]
    assert sources[:2] == ["llm", "llm"] and set(sources[2:]) == {"heuristic"} and rep["usage"]["steps"] == 5


# ------------------------------------------------------------------ budgets / cancellation / authorization
def test_step_and_page_budgets_stop_the_loop(adaptive, tmp_path):
    rep = go(
        settings_for(adaptive, tmp_path), req(adaptive, budget=RunBudget(max_steps=2, max_validations=0))
    )
    assert rep["stop_reason"] == "budget_max_steps" and rep["usage"]["steps"] == 2
    rep = go(
        settings_for(adaptive, tmp_path),
        req(adaptive, budget=RunBudget(max_steps=30, max_pages=3, max_validations=0)),
    )
    assert rep["stop_reason"] == "budget_max_pages" and rep["usage"]["pages"] <= 4


def test_cancellation_stops_quickly_and_still_writes_a_report(adaptive, tmp_path):
    flag = threading.Event()
    threading.Timer(4.0, flag.set).start()
    t0 = time.time()
    rep = go(
        settings_for(adaptive, tmp_path),
        req(adaptive, budget=RunBudget(max_steps=60, max_validations=5)),
        is_cancelled=flag.is_set,
    )
    assert rep["status"] == "cancelled" and rep["stop_reason"] == "cancelled"
    assert time.time() - t0 < 40 and Path(rep["report_path"]).exists()
    assert rep["validation_decisions"] == []  # nothing is validated after cancellation


def test_unauthorized_targets_and_missing_attestation_are_refused(adaptive, tmp_path):
    st = settings_for(adaptive, tmp_path)
    for url in (
        "https://example.com/",
        "http://169.254.169.254/",
        "http://127.0.0.1:9/",
        "file:///etc/passwd",
    ):
        with pytest.raises(PermissionError):
            go(st, OrchestratorRunCreate(target_url=url, attestation=True))
    with pytest.raises(PermissionError):
        go(st, OrchestratorRunCreate(target_url=adaptive.url, attestation=False))


# ------------------------------------------------------------------ agent availability and category policies
def test_unavailable_agents_hold_their_findings_and_aibv_never_sees_them(adaptive, tmp_path):
    def synth(cat, agent, fid):
        return Finding(
            scan_id="x",
            finding_id=fid,
            title=f"[{cat.value}] synthetic",
            category=cat,
            source_agent=agent,
            severity=Severity.MEDIUM,
            confidence=0.9,
            affected_resource=adaptive.url + "/",
            reproduction=ReproductionInfo(environment={"kind": cat.value}),
        )

    pre = [
        synth(FindingCategory.UX, AgentId.A2_HCI, "ux1"),
        synth(FindingCategory.SECURITY, AgentId.A3_SECURITY, "sec1"),
        synth(FindingCategory.PERFORMANCE, AgentId.A4_PERFORMANCE, "perf1"),
    ]
    claim = functional_claim(adaptive, trigger={"type": "click", "text": "Checkout now", "page_url": ""})
    rep = go(
        settings_for(adaptive, tmp_path),
        req(
            adaptive,
            budget=RunBudget(max_steps=1, max_validations=4),
            selected_agents=[
                AgentId.A1_FUNCTIONAL,
                AgentId.A5_VALIDATION,
            ],
        ),
        prefilled_findings=pre + [claim],
    )
    assert {"a6_repair", "a7_verification"} <= set(rep["agents"]["unavailable"])
    assert rep["agents"]["selected"] == ["a1_functional", "a5_validation"]
    held = {h["finding_id"]: h for h in rep["held_findings"]}
    assert set(held) == {"ux1", "sec1", "perf1"} and not any(h["auto_confirm_allowed"] for h in held.values())
    assert held["ux1"]["reason"] == "agent not selected"  # A2 exists now, but this run did not select it
    assert held["sec1"]["reason"] == "agent not selected"  # A3 exists now, but this run did not select it
    assert held["perf1"]["reason"] == "agent not selected"  # A4 exists now, but this run did not select it
    decided = {d["finding_id"] for d in rep["validation_decisions"]}
    assert decided.isdisjoint(held) and "claim-api_error" in decided
    by_id = {f["finding_id"]: f for f in rep["findings"]}
    for fid in held:
        assert by_id[fid]["validation_status"] == "unvalidated" and by_id[fid]["repair_eligible"] is False
    assert any(m.get("status") == "held_unvalidated" and m["finding_id"] == "sec1" for m in rep["messages"])


def test_detector_validator_disagreement_is_preserved_and_documented(adaptive, tmp_path):
    claim = functional_claim(adaptive, trigger={"type": "click", "text": "Checkout now", "page_url": ""})
    rep = go(
        settings_for(adaptive, tmp_path),
        req(adaptive, budget=RunBudget(max_steps=1, max_validations=2)),
        prefilled_findings=[claim],
    )
    f = next(x for x in rep["findings"] if x["finding_id"] == claim.finding_id)
    d = next(x for x in rep["validation_decisions"] if x["finding_id"] == claim.finding_id)
    assert (
        d["decision"] == "agent_mistake"
        and f["validation_status"] == "agent_error"
        and f["repair_eligible"] is False
    )
    c = [x for x in rep["contradictions"] if x["type"] == "validation_disagrees_with_detector"]
    assert (
        c
        and c[0]["finding_id"] == claim.finding_id
        and c[0]["a1_confidence"] == 0.7
        and c[0]["aibv_decision"] == "agent_mistake"
    )
    assert f["confidence"] == 0.7  # the original detector confidence is kept, not rewritten


def test_validation_budget_is_enforced_and_documented(adaptive, tmp_path):
    claims = [
        functional_claim(
            adaptive,
            kind="http_error",
            status=404,
            resource_url=adaptive.url + f"/nope{i}",
            page_url=adaptive.url + "/",
            fid=f"c{i}",
        )
        for i in range(3)
    ]
    claims = [c.model_copy(update={"finding_id": f"c{i}"}) for i, c in enumerate(claims)]
    rep = go(
        settings_for(adaptive, tmp_path),
        req(adaptive, budget=RunBudget(max_steps=1, max_validations=1)),
        prefilled_findings=claims,
    )
    assert len(rep["validation_decisions"]) == 1 and rep["usage"]["validations"] == 1
    assert any("left unvalidated" in e["error"] and "budget exhausted" in e["error"] for e in rep["errors"])


# ------------------------------------------------------------------ HTTP API
@pytest.fixture()
def orch_client(adaptive, tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from app.config.settings import get_settings
    from app.main import create_app
    from app.workers import orchestrator_manager

    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("DEV_LOCAL_TARGETS", f"127.0.0.1:{adaptive.port}")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path / "ev"))
    monkeypatch.setenv("REPORTS_DIR", str(tmp_path / "rep"))
    monkeypatch.setenv("LLM_PROVIDER", "none")
    monkeypatch.delenv("API_ACCESS_KEY", raising=False)
    get_settings.cache_clear()
    orchestrator_manager.reset_orchestrator_manager()
    with TestClient(create_app()) as c:
        yield c
    get_settings.cache_clear()
    orchestrator_manager.reset_orchestrator_manager()


def _wait(c, rid, timeout=120):
    t0 = time.time()
    while time.time() - t0 < timeout:
        s = c.get(f"/api/orchestrator/runs/{rid}").json()
        if s["status"] not in ("queued", "running"):
            return s
        time.sleep(0.5)
    raise AssertionError("timeout")


def test_api_run_lifecycle(orch_client, adaptive):
    body = {"target_url": adaptive.url, "attestation": True, "budget": {"max_steps": 2, "max_validations": 0}}
    r = orch_client.post("/api/orchestrator/runs", json=body)
    assert r.status_code == 202 and r.json()["planner"] == "heuristic"
    rid = r.json()["run_id"]
    done = _wait(orch_client, rid)
    assert done["status"] == "completed" and done["stop_reason"] == "budget_max_steps"
    rep = orch_client.get(f"/api/orchestrator/runs/{rid}/report")
    assert rep.status_code == 200 and rep.json()["scan_id"] == rid and rep.json()["usage"]["steps"] == 2
    assert orch_client.get("/api/orchestrator/runs/00000000-0000-0000-0000-000000000000").status_code == 404
    assert orch_client.get("/api/orchestrator/runs/not-an-id/report").status_code == 404


def test_api_rejects_unauthorized_targets_missing_attestation_and_unconfigured_llm(
    orch_client, adaptive, monkeypatch
):
    from app.config.settings import get_settings
    from app.workers import orchestrator_manager

    for url in ("http://169.254.169.254/", "https://example.com/"):
        assert (
            orch_client.post(
                "/api/orchestrator/runs", json={"target_url": url, "attestation": True}
            ).status_code
            == 403
        )
    assert (
        orch_client.post(
            "/api/orchestrator/runs", json={"target_url": "ftp://x.test/", "attestation": True}
        ).status_code
        == 400
    )
    assert (
        orch_client.post(
            "/api/orchestrator/runs", json={"target_url": adaptive.url, "attestation": False}
        ).status_code
        == 400
    )
    assert (
        orch_client.post(
            "/api/orchestrator/runs", json={"target_url": adaptive.url, "attestation": True, "evil": 1}
        ).status_code
        == 422
    )
    monkeypatch.setenv("LLM_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "")
    get_settings.cache_clear()
    orchestrator_manager.reset_orchestrator_manager()
    r = orch_client.post("/api/orchestrator/runs", json={"target_url": adaptive.url, "attestation": True})
    assert r.status_code == 400 and "LLM not configured" in r.json()["detail"]


def test_api_cancel_and_api_key(orch_client, adaptive, monkeypatch):
    from app.config.settings import get_settings

    r = orch_client.post(
        "/api/orchestrator/runs",
        json={
            "target_url": adaptive.url,
            "attestation": True,
            "budget": {"max_steps": 60, "max_validations": 0},
        },
    )
    rid = r.json()["run_id"]
    time.sleep(3)
    assert orch_client.post(f"/api/orchestrator/runs/{rid}/cancel").status_code == 200
    assert _wait(orch_client, rid, 60)["status"] == "cancelled"
    monkeypatch.setenv("API_ACCESS_KEY", "orch-key-1")
    get_settings.cache_clear()
    assert (
        orch_client.post(
            "/api/orchestrator/runs", json={"target_url": adaptive.url, "attestation": True}
        ).status_code
        == 401
    )
    assert orch_client.get(f"/api/orchestrator/runs/{rid}").status_code == 401
    assert (
        orch_client.get(f"/api/orchestrator/runs/{rid}", headers={"X-API-Key": "orch-key-1"}).status_code
        == 200
    )
