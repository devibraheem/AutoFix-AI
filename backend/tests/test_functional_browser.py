"""Integration tests: real Chromium against real local benchmark servers."""

from __future__ import annotations

import hashlib
import json
import time
from datetime import datetime

import pytest

from app.schemas.web_scan import Assertion, ExplorationLimits, Scenario, ScenarioStep, TestAccount
from tests.conftest import make_manager, run_scan, wait_done

pytestmark = pytest.mark.browser

DANGEROUS = {"POST /api/delete-account", "GET /logout"}


def _dangerous_hits(server):
    return [k for k in server.hits if k in DANGEROUS or k.startswith("GET /admin")]


# ---------------------------------------------------------------- correct site
def test_correct_site_has_no_findings(correct_scan):
    rep = correct_scan["report"]
    assert rep["status"] == "completed"
    assert rep["summary"]["findings"] == 0, [f["title"] for f in rep["findings"]]
    assert rep["summary"]["pages_visited"] >= 4
    assert rep["summary"]["actions"] > 4


def test_correct_site_never_triggers_dangerous_endpoints(correct_scan):
    assert _dangerous_hits(correct_scan["server"]) == []
    skipped = " ".join(s["text"] + s["reason"] for s in correct_scan["report"]["skipped_actions"])
    assert "Delete account" in skipped  # it was seen and deliberately skipped


def test_interactive_elements_are_exercised(correct_scan):
    acts = correct_scan["report"]["action_history"]
    assert any(a["type"] == "click" and "Show details" in a["target"] for a in acts)
    assert any(
        a["type"] == "click" and a["result"] == "ok" and a["detail"] == "page content changed" for a in acts
    )
    assert any(
        "/search" in a["target"] for a in acts if a["type"] == "navigate"
    )  # GET form discovered via submit click


# ---------------------------------------------------------------- faulty site
def test_faulty_site_detects_every_ground_truth_fault(faulty_scan, truth_faulty):
    findings = faulty_scan["report"]["findings"]
    missed = []
    for fault in truth_faulty["faults"]:
        res = fault.get("resource") or fault.get("page")
        ok = any(
            f["reproduction"]["environment"]["kind"] == fault["expected_finding_kind"]
            and res
            in (f["affected_resource"] + " " + " ".join(f["reproduction"]["environment"].get("pages", [])))
            for f in findings
        )
        if not ok:
            missed.append(fault["id"])
    assert missed == []


def test_faulty_site_findings_are_suspected_only_and_not_noisy(faulty_scan, truth_faulty):
    findings = faulty_scan["report"]["findings"]
    assert len(findings) <= len(truth_faulty["faults"]) + 1  # no false-positive flood
    for f in findings:
        assert f["validation_status"] == "unvalidated" and f["repair_eligible"] is False
        assert 0 < f["confidence"] <= 0.75
        assert f["evidence_ids"] and f["reproduction"]["steps"]
        assert f["source_agent"] == "a1_functional"


def test_faulty_site_never_triggers_dangerous_endpoints(faulty_scan):
    assert _dangerous_hits(faulty_scan["server"]) == []


def test_metadata_redirect_is_blocked_and_not_reported_as_site_bug(faulty_scan):
    rep = faulty_scan["report"]
    blocked = rep["blocked_requests"]
    assert any("169.254.169.254" in b["url"] and b["layer"] == "egress_proxy" for b in blocked), blocked
    assert not any("169.254" in f["affected_resource"] for f in rep["findings"])
    # the server was reached for the redirect, nothing else was
    assert faulty_scan["server"].hits["GET /redirect-internal"] >= 1


def test_broken_link_finding_has_referrer_and_expected_vs_actual(faulty_scan):
    f = next(x for x in faulty_scan["report"]["findings"] if "missing-page" in x["affected_resource"])
    assert "Broken link" in f["title"] and f["reproduction"]["actual"] == "HTTP 404"
    assert f["reproduction"]["expected"].startswith("Request succeeds")
    assert any("Follow link" in s for s in f["reproduction"]["steps"])


# ---------------------------------------------------------------- evidence
def test_evidence_is_complete_unique_timestamped_and_hash_correct(faulty_scan):
    rep, mgr = faulty_scan["report"], faulty_scan["mgr"]
    ev = rep["evidence"]
    ids = [e["evidence_id"] for e in ev]
    assert len(ids) == len(set(ids)) and len(ids) >= 20
    kinds = {e["kind"] for e in ev}
    assert {"screenshot", "dom", "log"} <= kinds
    log_types = {e["metadata"].get("log_type") for e in ev if e["kind"] == "log"}
    assert {"console", "network", "page_state"} <= log_types
    for e in ev:
        datetime.fromisoformat(e["captured_at"])
        p = mgr.store.path_for(rep["scan_id"], e["evidence_id"])
        assert p is not None and p.is_file()
        assert hashlib.sha256(p.read_bytes()).hexdigest() == e["sha256"]
        if e["kind"] == "screenshot":
            assert p.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
    # every finding references evidence that exists
    for f in rep["findings"]:
        assert set(f["evidence_ids"]) <= set(ids)


def test_evidence_contains_console_exceptions_network_status_viewport(faulty_scan):
    rep, mgr = faulty_scan["report"], faulty_scan["mgr"]
    blob = ""
    states = []
    for e in rep["evidence"]:
        p = mgr.store.path_for(rep["scan_id"], e["evidence_id"])
        if e["kind"] == "log":
            txt = p.read_text(encoding="utf-8")
            blob += txt
            if e["metadata"]["log_type"] == "page_state":
                states.append(json.loads(txt))
    assert "Cannot read properties of undefined" in blob  # JS exception in console log
    assert '"status": 500' in blob and '"status": 404' in blob  # network status codes
    assert "ERR_" in blob  # network failure text
    assert states and all("viewport" in s and "dom_hash" in s for s in states if "error" not in s)


def test_evidence_store_is_reusable_by_other_agents(faulty_scan):
    from app.evidence.store import EvidenceStore

    store = EvidenceStore(faulty_scan["tmp"] / "evidence")
    sid = faulty_scan["rep_id"] if "rep_id" in faulty_scan else faulty_scan["report"]["scan_id"]
    ev = store.add(sid, "log", {"agent": "a4_performance", "note": "reuse"}, {"log_type": "custom"})
    assert store.path_for(sid, ev.evidence_id).is_file()
    assert any(e.evidence_id == ev.evidence_id for e in store.list(sid))


# ---------------------------------------------------------------- redaction end to end
def test_secrets_never_reach_evidence_or_report(correct_server, tmp_path):
    mgr = make_manager(tmp_path, correct_server)
    acct = TestAccount(
        username="alice.tester@example.com", password="Sup3rS3cretPassw0rd!", login_url="/login"
    )
    rec, rep = run_scan(
        mgr,
        correct_server.url,
        test_account=acct,
        limits=ExplorationLimits(max_pages=2, max_actions=6, max_seconds=40, nav_timeout_ms=8000),
    )
    assert rep["status"] == "completed"
    assert any(a["type"] == "login" and a["result"] == "ok" for a in rep["action_history"])
    corpus = json.dumps(rep)
    for e in rep["evidence"]:
        corpus += mgr.store.path_for(rep["scan_id"], e["evidence_id"]).read_bytes().decode("latin-1")
    for secret in ["Sup3rS3cretPassw0rd!", "alice.tester@example.com", "SUPERSECRETSESSION123"]:
        assert secret not in corpus, f"leaked: {secret}"
    assert "[REDACTED" in corpus
    assert rec.options is None  # credentials dropped from memory after the scan
    # the login actually happened server side (proves the secret path was really exercised)
    assert correct_server.hits["POST /login"] == 1


# ---------------------------------------------------------------- assertions / scenarios
def test_expected_behavior_assertions_pass_and_fail(correct_server, tmp_path):
    mgr = make_manager(tmp_path, correct_server)
    sc = Scenario(
        name="products page",
        steps=[ScenarioStep(action="goto", url="/products"), ScenarioStep(action="click", selector="#more")],
        assertions=[
            Assertion(type="text_visible", value="Here are the details."),
            Assertion(type="url_contains", value="/products"),
            Assertion(type="text_visible", value="Checkout complete"),  # deliberately wrong expectation
            Assertion(type="selector_visible", value="#does-not-exist"),
        ],
    )
    rec, rep = run_scan(
        mgr,
        correct_server.url,
        scenarios=[sc],
        limits=ExplorationLimits(max_pages=1, max_actions=0, max_seconds=40, nav_timeout_ms=8000),
    )
    res = rep["scenario_results"][0]
    assert [a["passed"] for a in res["assertions"]] == [True, True, False, False]
    titles = [f["title"] for f in rep["findings"]]
    assert len([t for t in titles if t.startswith("Expected behavior not met")]) == 2
    f = next(f for f in rep["findings"] if "Checkout complete" in f["title"])
    assert f["reproduction"]["expected"] and f["reproduction"]["actual"]


# ---------------------------------------------------------------- limits, timeouts, cancellation
def test_navigation_timeout_becomes_suspected_finding(faulty_server, tmp_path):
    mgr = make_manager(tmp_path, faulty_server)
    rec, rep = run_scan(
        mgr,
        faulty_server.url + "/hang",
        limits=ExplorationLimits(
            max_pages=1, max_actions=0, max_seconds=30, nav_timeout_ms=2000, max_retries=0
        ),
    )
    assert rec.status.value == "completed"
    f = next(f for f in rep["findings"] if f["reproduction"]["environment"]["kind"] == "nav_failure")
    assert f["confidence"] <= 0.5 and f["validation_status"] == "unvalidated"


def test_max_seconds_budget_stops_scan(faulty_server, tmp_path):
    mgr = make_manager(tmp_path, faulty_server)
    t0 = time.time()
    rec, rep = run_scan(
        mgr,
        faulty_server.url + "/hang",
        limits=ExplorationLimits(
            max_pages=5, max_actions=5, max_seconds=5, nav_timeout_ms=3000, max_retries=3
        ),
    )
    assert rep["stop_reason"] == "max_seconds"
    assert time.time() - t0 < 30
    assert rec.status.value == "completed" and rep["report_version"] == 1


def test_max_pages_budget(faulty_server, tmp_path):
    mgr = make_manager(tmp_path, faulty_server)
    rec, rep = run_scan(
        mgr,
        faulty_server.url,
        limits=ExplorationLimits(max_pages=3, max_actions=40, max_seconds=60, nav_timeout_ms=8000),
    )
    assert rep["summary"]["pages_visited"] <= 3 and rep["stop_reason"] == "max_pages"


def test_max_actions_budget(correct_server, tmp_path):
    mgr = make_manager(tmp_path, correct_server)
    rec, rep = run_scan(
        mgr,
        correct_server.url,
        limits=ExplorationLimits(
            max_pages=10, max_actions=2, max_actions_per_page=1, max_seconds=60, nav_timeout_ms=8000
        ),
    )
    clicks = [a for a in rep["action_history"] if a["type"] == "click"]
    assert len(clicks) <= 10 and len([a for a in clicks if a["page_url"].endswith("/")]) <= 1


def test_cancellation_stops_scan_quickly(faulty_server, tmp_path):
    mgr = make_manager(tmp_path, faulty_server)
    from app.schemas.web_scan import WebScanCreate

    rec = mgr.create(
        WebScanCreate(
            target_url=faulty_server.url + "/hang",
            attestation=True,
            limits=ExplorationLimits(max_pages=5, max_seconds=120, nav_timeout_ms=30000),
        )
    )
    t0 = time.time()
    while rec.status.value == "queued" and time.time() - t0 < 10:
        time.sleep(0.1)
    time.sleep(2.0)  # browser is now blocked inside a 25s page load
    cancelled_at = time.time()
    mgr.cancel(rec.scan_id)
    wait_done(rec, 30)
    assert rec.status.value == "cancelled" and rec.stop_reason == "cancelled"
    assert time.time() - cancelled_at < 12  # far below the 25s hang / 30s nav timeout
    assert rec.report_path and json.loads(rec.report_path.read_text())["status"] == "cancelled"


def test_cancel_before_start_is_handled(faulty_server, tmp_path):
    mgr = make_manager(tmp_path, faulty_server, max_concurrent_scans=1)
    from app.schemas.web_scan import WebScanCreate

    first = mgr.create(
        WebScanCreate(
            target_url=faulty_server.url + "/hang",
            attestation=True,
            limits=ExplorationLimits(max_pages=1, max_seconds=60, nav_timeout_ms=3000, max_retries=0),
        )
    )
    second = mgr.create(WebScanCreate(target_url=faulty_server.url, attestation=True))
    mgr.cancel(second.scan_id)  # still queued behind `first`
    wait_done(second, 60)
    assert second.status.value == "cancelled"
    wait_done(first, 60)
