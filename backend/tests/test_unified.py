"""The ONE scan: pipeline wiring against the REAL Supabase project (rows, RLS ownership, migration column `scan_id`).

What is real here: the database, the user accounts, the crawl/analysers over a local HTTP server (loopback treated as public through an injected policy, in this test only),
the server's host policy for Level 2 (a refusal comes from the real `create_scan`).
What is replaced: the heavy stages (browser, verify, A2, the orchestrator run, the LLM crew) by fakes that return real-shaped data, so this file tests the WIRING
(stage statuses, saved report, merge of deep findings, skip reasons, cancel). The heavy stages themselves are tested in their own files; the full real run is a separate step."""

from __future__ import annotations

import sys
import threading
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import test_safescan as T  # noqa: E402

from app.config.settings import Settings  # noqa: E402
from app.product import executor  # noqa: E402
from app.product import unified as U  # noqa: E402
from app.product.auth import AuthUser  # noqa: E402
from app.product.db import Supa  # noqa: E402
from app.safescan import jobs as safe_jobs  # noqa: E402
from app.safescan import run_safe_scan as real_scan  # noqa: E402

BASE = Settings()
pytestmark = pytest.mark.skipif(
    not (BASE.supabase_url and BASE.supabase_service_role_key and BASE.supabase_anon_key),
    reason="BLOCKED: Supabase credentials not configured",
)
PASSWORD = "Test-Pass-" + uuid.uuid4().hex[:10]


@pytest.fixture(scope="module")
def env():  # noqa: ANN201
    srv, port = T.start()
    settings = Settings(
        supabase_url=BASE.supabase_url,
        supabase_anon_key=BASE.supabase_anon_key,
        supabase_service_role_key=BASE.supabase_service_role_key,
        queue_mode="inline",
        active_agents_enabled=True,
        authorized_target_hosts="",  # this file tests the refusal path; the real .env allows any public host
    )
    executor.reset_default_service()
    svc = executor.default_service(settings)
    db = Supa(BASE)
    email = f"autofix-test-uni-{uuid.uuid4().hex[:8]}@example.test"
    uid = db.admin_create_user(email, PASSWORD)
    user = AuthUser(id=uid, email=email, token=db.sign_in(email, PASSWORD))
    yield {"svc": svc, "db": db, "user": user, "port": port, "settings": settings}
    db.delete("safe_scans", {"owner_id": f"eq.{uid}"})
    db.delete("projects", {"owner_id": f"eq.{uid}"})
    db.admin_delete_user(uid)
    srv.shutdown()
    executor.reset_default_service()


class FakeProgress:
    def __init__(self) -> None:
        self.job = SimpleNamespace(stages=[], scan_id=None, crew=None, phase="")
        self.cancel = threading.Event()
        self.calls: list[tuple] = []

    def __call__(self, phase: str, done: int, found: int, current: str | None) -> None:
        self.calls.append((phase, done, found))

    def stopped(self) -> bool:
        return self.cancel.is_set()


def fake_stages(monkeypatch, env, *, crew_status="completed"):  # noqa: ANN001, ANN201
    pol = T.policy_for(env["port"])
    calls: list[str] = []
    monkeypatch.setattr(U, "run_safe_scan", lambda url, settings, **kw: real_scan(url, settings, policy=pol, rdap_client=T.NO_RDAP, progress=kw.get("progress")))

    def browser(report, settings):  # noqa: ANN001, ANN202
        calls.append("browser")
        return {"status": "completed", "error": None, "pages": [report["url"]], "findings": [
            {"id": "browser-console-error", "category": "usability", "severity": "medium", "title": "Script error", "detail": "x", "evidence": {"n": 1}, "pages": [report["url"]], "locations": []}
        ], "skipped": [], "js_links": [], "js_links_total": 0, "seconds": 0.1}

    monkeypatch.setattr(U, "run_browser_check", browser)
    monkeypatch.setattr(U, "verify_report", lambda rep, **kw: (calls.append("verify"), {"counts": {"confirmed": 1}})[1])
    monkeypatch.setattr(U, "browser_recheck", lambda rep, pages: set())

    def design(url, settings, **kw):  # noqa: ANN001, ANN202
        calls.append("design")
        return {"status": "completed", "pages": [url], "findings": [], "viewports": ["desktop", "tablet", "mobile"], "error": None}

    monkeypatch.setattr(U, "run_design_review", design)
    monkeypatch.setattr(U, "pick_pages", lambda rep, n: [rep["url"]])

    def crew(report, settings, run, **kw):  # noqa: ANN001, ANN202
        calls.append("crew:" + ",".join(sorted({f["agent"] for f in report["findings"]})))
        run.status = crew_status
        run.result = {"status": crew_status, "reason": None if crew_status == "completed" else "no model", "agents": {}, "trace": [], "analyses": {}, "counts": {}}
        return run.result

    monkeypatch.setattr(U, "run_crew", crew)
    return calls


def run(env, url, **kw):  # noqa: ANN001, ANN201
    prog = FakeProgress()
    view = U.run_unified(env["settings"], env["svc"], env["user"], url, progress=prog, policy=T.policy_for(env["port"]), **kw)
    return view, prog


def test_unauthorized_scan_runs_level_one_and_says_why_level_two_did_not_run(env, monkeypatch) -> None:  # noqa: ANN001
    calls = fake_stages(monkeypatch, env)
    view, prog = run(env, f"http://site.test:{env['port']}/bad", authorized=False)
    st = {r["id"]: r for r in view["report"]["pipeline"]}
    assert [r["id"] for r in view["report"]["pipeline"]] == ["crawl", "browser", "verify", "orchestrator", "repair", "design", "crew"]
    assert st["crawl"]["status"] == "completed" and st["browser"]["status"] == "completed" and st["verify"]["status"] == "completed"
    assert st["orchestrator"]["status"] == "skipped" and "authorization" in st["orchestrator"]["detail"].lower()
    assert st["design"]["status"] == "completed" and st["crew"]["status"] == "completed"
    assert calls[:3] == ["browser", "verify", "design"] and calls[3].startswith("crew:"), calls
    assert view["report"]["authorized"] is False and "deep" not in view["report"]
    assert prog.job.scan_id == view["id"] and [r["id"] for r in prog.job.stages] == [r["id"] for r in view["report"]["pipeline"]]
    row = env["db"].select("safe_scans", {"id": f"eq.{view['id']}"})[0]
    assert row["owner_id"] == env["user"].id and row["scan_id"] is None and row["report"]["pipeline"]


def test_authorized_but_refused_by_server_policy_is_skipped_with_the_real_reason(env, monkeypatch) -> None:  # noqa: ANN001
    fake_stages(monkeypatch, env)
    view, _ = run(env, f"http://site.test:{env['port']}/good", authorized=True)
    st = {r["id"]: r for r in view["report"]["pipeline"]}
    assert st["orchestrator"]["status"] == "skipped", st["orchestrator"]
    assert st["orchestrator"]["detail"].startswith("not started:") or "not available" in st["orchestrator"]["detail"], st["orchestrator"]
    assert st["design"]["status"] == "completed", "A2 read-only still ran because the orchestrator's A2 did not"
    assert env["db"].select("scans", {"owner_id": f"eq.{env['user'].id}"}) == [], "no scans row without a passed authorization"


def test_authorized_scan_links_the_scans_row_and_merges_deep_findings(env, monkeypatch) -> None:  # noqa: ANN001
    calls = fake_stages(monkeypatch, env)
    created: dict[str, Any] = {}

    def fake_orch(settings, svc, user, url, sec, objective, run_scan):  # noqa: ANN001, ANN202
        proj = U._ensure_project(svc, user, "site.test")
        authz = svc._authorization(user, proj["id"], "web_host", "site.test")
        scan = svc.db.insert("scans", {
            "owner_id": user.id, "project_id": proj["id"], "authorization_id": authz["id"], "platform": "web", "target": url,
            "status": "completed", "enabled_agents": U.DEEP_AGENTS,
            "progress": {"agents": [{"agent_id": a, "state": "completed", "detail": None, "duration_seconds": 1.0} for a in U.DEEP_AGENTS]},
            "counts": {"functional": 1},
        })[0]
        fr = svc.db.insert("findings", [{
            "owner_id": user.id, "scan_id": scan["id"], "title": "Button does nothing", "description": "Clicking Save changes nothing",
            "category": "functional", "source_agent": "a1_functional", "severity": "high", "confidence": 0.8,
            "affected_resource": url, "validation_status": "confirmed_bug", "repair_eligible": True,
        }])
        created["scan"] = scan
        return scan, U._deep_findings(fr), {}, None

    monkeypatch.setattr(U, "_run_orchestrator", fake_orch)
    view, _ = run(env, f"http://site.test:{env['port']}/bad", authorized=True)
    rep = view["report"]
    st = {r["id"]: r for r in rep["pipeline"]}
    assert st["orchestrator"]["status"] == "completed" and st["design"]["status"] == "skipped" and "orchestrator" in st["design"]["detail"]
    assert rep["deep"]["scan_id"] == created["scan"]["id"] and rep["deep"]["findings"] == 1
    assert {a["agent_id"] for a in rep["deep"]["agents"]} == set(U.DEEP_AGENTS)
    deep = [f for f in rep["findings"] if f.get("level") == "authorized"]
    assert len(deep) == 1 and deep[0]["agent"] == "a1_functional" and deep[0]["evidence"]["validation_status"] == "confirmed_bug"
    assert any(c.startswith("crew:") and "a1_functional" in c for c in calls), "the crew sees the findings of BOTH levels"
    row = env["db"].select("safe_scans", {"id": f"eq.{view['id']}"})[0]
    assert row["scan_id"] == created["scan"]["id"], "the unified record links to the scans row"
    assert "design" not in calls


def test_crew_without_a_model_is_reported_as_skipped_not_hidden(env, monkeypatch) -> None:  # noqa: ANN001
    fake_stages(monkeypatch, env, crew_status="unavailable")
    view, _ = run(env, f"http://site.test:{env['port']}/good", authorized=False)
    crew = {r["id"]: r for r in view["report"]["pipeline"]}["crew"]
    assert crew["status"] == "skipped" and crew["detail"] == "no model"
    assert view["report"]["crew"]["status"] == "unavailable"


def test_a_failing_stage_is_reported_and_the_scan_goes_on(env, monkeypatch) -> None:  # noqa: ANN001
    fake_stages(monkeypatch, env)
    monkeypatch.setattr(U, "run_browser_check", lambda report, settings: (_ for _ in ()).throw(RuntimeError("chromium missing")))
    view, _ = run(env, f"http://site.test:{env['port']}/good", authorized=False)
    st = {r["id"]: r for r in view["report"]["pipeline"]}
    assert st["browser"]["status"] == "failed" and "chromium missing" in st["browser"]["detail"]
    assert st["verify"]["status"] == "completed" and st["crew"]["status"] == "completed"


def test_unreachable_page_skips_every_other_stage_with_the_reason(env, monkeypatch) -> None:  # noqa: ANN001
    fake_stages(monkeypatch, env)
    view, _ = run(env, "http://site.test:80/", authorized=False)
    if view["status"] == "completed":
        pytest.skip("something answers on 127.0.0.1:80 on this machine")
    assert view["status"] == "unreachable"
    assert {r["id"]: r["status"] for r in view["report"]["pipeline"]}["browser"] == "skipped"


def test_stop_before_the_browser_stage_skips_the_rest(env, monkeypatch) -> None:  # noqa: ANN001
    fake_stages(monkeypatch, env)
    prog = FakeProgress()
    orig = U.run_safe_scan

    def scan_then_stop(url, settings, **kw):  # noqa: ANN001, ANN202
        res = orig(url, settings, **kw)
        prog.cancel.set()
        return res

    monkeypatch.setattr(U, "run_safe_scan", scan_then_stop)
    view = U.run_unified(env["settings"], env["svc"], env["user"], f"http://site.test:{env['port']}/good", progress=prog, policy=T.policy_for(env["port"]), authorized=True)
    st = {r["id"]: r for r in view["report"]["pipeline"]}
    assert st["crawl"]["status"] == "completed"
    assert all(st[k]["status"] == "skipped" and st[k]["detail"] == "stopped by you" for k in ("browser", "verify", "orchestrator", "design", "crew"))


def test_the_job_wrapper_exposes_stages_and_scan_id(env, monkeypatch) -> None:  # noqa: ANN001
    fake_stages(monkeypatch, env)
    pol = T.policy_for(env["port"])
    job = U.start_unified(env["settings"], env["svc"], env["user"], f"http://site.test:{env['port']}/good", authorized=False, policy=pol)
    job.cancel.wait(0)  # no-op, keeps the style obvious
    import time
    for _ in range(300):
        if job.status != "running":
            break
        time.sleep(0.2)
    assert job.status == "done", job.error
    v = job.view()
    assert v["scan_id"] and [s["id"] for s in v["stages"]][0] == "crawl" and v["scan"]["id"] == v["scan_id"]
    safe_jobs._jobs.pop(job.id, None)


def _orch_with_findings(created, rows):  # noqa: ANN001, ANN202
    def fake_orch(settings, svc, user, url, sec, objective, run_scan):  # noqa: ANN001, ANN202
        proj = U._ensure_project(svc, user, "site.test")
        authz = svc._authorization(user, proj["id"], "web_host", "site.test")
        scan = svc.db.insert("scans", {
            "owner_id": user.id, "project_id": proj["id"], "authorization_id": authz["id"], "platform": "web", "target": url,
            "status": "completed", "enabled_agents": U.DEEP_AGENTS,
            "progress": {"agents": [{"agent_id": a, "state": "completed", "detail": None, "duration_seconds": 1.0} for a in U.DEEP_AGENTS]},
            "counts": {},
        })[0]
        fr = svc.db.insert("findings", [
            {"owner_id": user.id, "scan_id": scan["id"], "description": "d", "source_agent": "a1_functional", "confidence": 0.8,
             "affected_resource": url, **r} for r in rows
        ])
        created["scan"] = scan
        return scan, U._deep_findings(fr), {}, None

    return fake_orch


def test_without_source_code_a6_proposes_and_a7_retests_live_but_no_patch_is_attempted(env, monkeypatch) -> None:  # noqa: ANN001
    fake_stages(monkeypatch, env)
    monkeypatch.setattr(U, "_run_orchestrator", _orch_with_findings({}, [
        {"title": "Save broken", "category": "functional", "severity": "high", "validation_status": "confirmed_bug", "repair_eligible": True}]))
    view, _ = run(env, f"http://site.test:{env['port']}/bad", authorized=True)
    st = {r["id"]: r for r in view["report"]["pipeline"]}
    assert st["repair"]["status"] == "completed" and "fix proposal" in st["repair"]["detail"], st["repair"]
    fixes = view["report"]["fixes"]
    assert fixes["mode"] == "live" and fixes["items"][0]["a6"]["fixes"] and fixes["items"][0]["a7"]["outcome"] == "not_retestable"
    assert "repairs" not in view["report"], "no source code: no patch is attempted, and nothing pretends one was"


def test_repair_stage_runs_a6_a7_for_confirmed_findings_and_skips_the_rest_with_reasons(env, monkeypatch) -> None:  # noqa: ANN001
    fake_stages(monkeypatch, env)
    created: dict[str, Any] = {}
    monkeypatch.setattr(U, "_run_orchestrator", _orch_with_findings(created, [
        {"title": "Save broken", "category": "functional", "severity": "high", "validation_status": "confirmed_bug", "repair_eligible": True},
        {"title": "Odd flicker", "category": "functional", "severity": "low", "validation_status": "inconclusive", "repair_eligible": False},
        {"title": "Missing header", "category": "security", "severity": "medium", "validation_status": "confirmed_bug", "repair_eligible": True},
    ]))
    started: list[str] = []

    def fake_start(svc, settings, user, finding, measurable, body):  # noqa: ANN001, ANN202
        started.append(finding["title"])
        assert body.attestation is True and body.source.kind == "local"
        return svc.db.insert("repairs", {
            "owner_id": user.id, "finding_id": finding["id"], "scan_id": finding["scan_id"], "root_cause": finding["title"],
            "diff": "--- a/x.js\n+++ b/x.js\n@@\n-bug\n+fix\n", "status": "awaiting_approval", "explanation": "null check", "changed_files": ["x.js"],
        })[0]

    monkeypatch.setattr(U.rp, "start_repair", fake_start)
    cfg = {"source": U.rp.RepoSource(kind="local", path="C:/nowhere"), "app": U.rp.AppSpec(), "security_change_approved": False}
    view, _ = run(env, f"http://site.test:{env['port']}/bad", authorized=True, repair=cfg)
    assert "repairs" in view["report"], [(r["id"], r["status"], r["detail"]) for r in view["report"]["pipeline"] if r["id"] in ("orchestrator", "repair")]
    rep = view["report"]["repairs"]
    st = {r["id"]: r for r in view["report"]["pipeline"]}
    assert st["repair"]["status"] == "completed", st["repair"]
    assert started == ["Save broken"], "only the AIBV-confirmed, non-security finding is repaired"
    assert rep["results"][0]["status"] == "awaiting_approval" and rep["results"][0]["needs_approval"] and rep["results"][0]["changed_files"] == ["x.js"]
    reasons = {x["finding"]: x["reason"] for x in rep["skipped"]}
    assert "AIBV" in reasons["Odd flicker"] and "security" in reasons["Missing header"]


def test_acting_agents_are_switched_off_by_default_and_the_read_only_scan_still_runs(env, monkeypatch) -> None:  # noqa: ANN001
    calls = fake_stages(monkeypatch, env)
    off = Settings(**{**env["settings"].model_dump(), "active_agents_enabled": False})
    prog = FakeProgress()
    called: list[str] = []
    monkeypatch.setattr(U, "_run_orchestrator", lambda *a, **k: called.append("orch"))
    view = U.run_unified(off, env["svc"], env["user"], f"http://site.test:{env['port']}/off", authorized=True, progress=prog, policy=T.policy_for(env["port"]))
    st = {r["id"]: r for r in view["report"]["pipeline"]}
    assert not called, "the orchestrator ran although the acting agents are switched off"
    assert st["orchestrator"]["status"] == "skipped" and "switched off" in st["orchestrator"]["detail"]
    assert st["repair"]["status"] == "skipped" and "switched off" in st["repair"]["detail"]
    assert all(st[s]["status"] == "completed" for s in ("crawl", "browser", "verify", "design", "crew")), st
    assert {"browser", "verify", "design"} <= set(calls)
