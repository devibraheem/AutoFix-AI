"""Phase 6C integration tests: REAL Google Lighthouse (Chrome) against deliberately slow and optimized local sites, the workload gate with the real manager,
the orchestrator, and repair verification by real before/after Lighthouse measurements (scripted MOCK repair model: pipeline test, not a model-quality test).
Slow (each Lighthouse run takes ~25 s). Skipped automatically when Lighthouse/Node/Chrome is not installed."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).parent))
import repair_support as S  # noqa: E402
from bench_loader import load_bench_server  # noqa: E402

PerfBenchmarkServer = load_bench_server("perf").PerfBenchmarkServer

from app.config.settings import Settings  # noqa: E402
from app.evidence.store import EvidenceStore  # noqa: E402
from app.llm.mock import ScriptedProvider  # noqa: E402
from app.orchestrator import OrchestratorRunCreate, OrchestratorRunner, RunBudget  # noqa: E402
from app.perf.engine import PerfEngine, reset_perf_quota  # noqa: E402
from app.perf.lighthouse import LighthouseUnavailable, locate  # noqa: E402
from app.perf.models import PerfRequest  # noqa: E402
from app.perf.repair_bridge import route_to_repair  # noqa: E402
from app.repair import RepairEngine, RepairStatus  # noqa: E402
from app.repair.models import AppSpec, FileEdit, PatchProposal, RepairRequest, RepoSource  # noqa: E402
from app.schemas import AgentId  # noqa: E402
from app.security.target_guard import TargetPolicy  # noqa: E402
from app.tools.repo_workspace import RepoManager  # noqa: E402
from app.tools.sandbox import free_port  # noqa: E402
from app.workers.perf_manager import PerfManager  # noqa: E402
from app.workers.workload_gate import get_gate, reset_gate  # noqa: E402

TRUTH = json.loads((ROOT / "benchmark" / "ground_truth" / "perf_faults.json").read_text(encoding="utf-8"))


def _available() -> bool:
    try:
        locate(Settings())
        return True
    except LighthouseUnavailable:
        return False


pytestmark = pytest.mark.skipif(
    not _available(), reason="Lighthouse / Node / Chrome not installed (see docs/performance-agent.md)"
)


def perf(f):  # noqa: ANN001, ANN201
    return f["reproduction"]["environment"]["performance"]


def policy_for(port: int) -> TargetPolicy:
    return TargetPolicy(dev_local_targets=frozenset({f"127.0.0.1:{port}"}), allow_dev_local=True)


def settings_in(tmp: Path, **kw) -> Settings:  # noqa: ANN003
    return Settings(evidence_dir=str(tmp / "ev"), reports_dir=str(tmp / "rep"), app_env="development", **kw)


def audit(tmp: Path, srv, *, path: str = "/", name: str = "run", **kw):  # noqa: ANN001, ANN003, ANN201
    reset_perf_quota()
    eng = PerfEngine(settings_in(tmp), policy=policy_for(srv.port), store=EvidenceStore(tmp / "ev"))
    return asyncio.run(eng.run(PerfRequest(target_url=srv.url + path, attestation=True, **kw)))


ATTEMPTS = 3


def measurement_valid(rep: dict) -> bool:
    """True when the lab run itself is trustworthy: it completed, all runs succeeded and every key metric was stable.
    Lighthouse timings depend on how busy the machine is; an unstable measurement is correctly reported as 'uncertain' by the engine,
    so such a run says nothing about the engine and is measured again. This never looks at WHAT was found."""
    if rep.get("status") != "completed" or rep.get("summary", {}).get("successful_runs") != 3:
        return False
    metrics = rep["pages"][0]["metrics"]
    return all(metrics[m]["stability"] == "stable" for m in ("LCP", "TBT", "FCP", "CLS"))


def audit_until_valid(tmp: Path, srv, **kw):  # noqa: ANN001, ANN003, ANN201
    """Up to ATTEMPTS measurements; returns the first valid one, otherwise the last (so the real failure is what the test reports)."""
    rep: dict = {}
    for _ in range(ATTEMPTS):
        rep = audit(tmp, srv, **kw)
        if measurement_valid(rep):
            break
    return rep


@pytest.fixture(scope="module")
def slow_run(tmp_path_factory):  # noqa: ANN001, ANN201
    tmp = tmp_path_factory.mktemp("perf-slow")
    srv = PerfBenchmarkServer(0, "slow").start()
    try:
        rep = audit_until_valid(tmp, srv, runs=3)
        return rep, dict(srv.hits), dict(srv.methods), tmp
    finally:
        srv.stop()


@pytest.fixture(scope="module")
def optimized_run(tmp_path_factory):  # noqa: ANN001, ANN201
    tmp = tmp_path_factory.mktemp("perf-opt")
    srv = PerfBenchmarkServer(0, "optimized").start()
    try:
        return audit_until_valid(tmp, srv, runs=3)
    finally:
        srv.stop()


# ------------------------------------------------------------------ real Lighthouse audits
def test_real_lighthouse_audit_finds_the_seeded_performance_faults(slow_run):  # noqa: ANN001
    rep, _hits, _methods, _tmp = slow_run
    assert rep["status"] == "completed" and rep["summary"]["successful_runs"] == 3, rep.get("error")
    found = {perf(f)["wtype"]: perf(f)["classification"] for f in rep["findings"]}
    for e in TRUTH["slow"]["expected"]:
        assert found.get(e["wtype"]) == e["class"], (e, found.get(e["wtype"]))
    allowed = {e["wtype"] for e in TRUTH["slow"]["expected"]} | {
        e["wtype"] for e in TRUTH["slow"]["tolerated"]
    }
    assert set(found) <= allowed, sorted(set(found) - allowed)


def test_measurement_conditions_and_lab_field_separation_are_recorded(slow_run):  # noqa: ANN001
    rep, _hits, _methods, _tmp = slow_run
    env = rep["pages"][0]["environment"]
    assert (
        env["lighthouse_version"] == "13.7.0"
        and "Chrome/" in env["browser"]
        and env["form_factor"] == "mobile"
        and env["throttling_method"] == "simulate"
    )
    assert (
        env["throttling"]["rttMs"]
        and env["throttling"]["cpuSlowdownMultiplier"] == 4
        and env["screen_emulation"]["width"] == 412
        and env["measured_at"].endswith("Z")
    )
    m = rep["measurement"]
    assert (
        m["sequential"]
        and m["tool"]["lighthouse"] == "13.7.0"
        and len(m["controlled_conditions"]["cpu_benchmark_indices"]) == 3
    )
    assert (
        rep["field_data"]["status"] == "unavailable"
        and rep["pages"][0]["field_data"]["status"] == "unavailable"
    )  # real-user data is never invented or mixed in
    assert (
        all(perf(f)["lab_data"] is True for f in rep["findings"])
        and "indicator" in rep["disclaimer"]
        or "indicators" in rep["disclaimer"]
    )


def test_repeated_runs_are_stable_and_variability_is_reported(slow_run):  # noqa: ANN001
    rep, _hits, _methods, _tmp = slow_run
    metrics = rep["pages"][0]["metrics"]
    for m in ("LCP", "TBT", "FCP", "CLS"):
        s = metrics[m]["summary"]
        assert s["n"] == 3 and metrics[m]["stability"] == "stable" and s["cv"] <= 0.1, (m, s)
        assert {"median", "min", "max", "stdev", "cv", "range", "values"} <= set(s)
    lcp = next(f for f in rep["findings"] if perf(f)["wtype"] == "perf.metric.lcp")
    assert lcp["confidence"] == 0.8 and perf(lcp)["facts"]["runs_over_threshold"] == "3/3"


def test_optimized_control_has_no_defects_and_is_much_faster(slow_run, optimized_run):  # noqa: ANN001
    rep, _h, _m, _t = slow_run
    assert optimized_run["status"] == "completed", optimized_run.get("error")
    assert not [f for f in optimized_run["findings"] if perf(f)["classification"] == "measured_defect"], [
        f["title"] for f in optimized_run["findings"]
    ]
    expected_slow = {e["wtype"] for e in TRUTH["slow"]["expected"]}
    assert not {perf(f)["wtype"] for f in optimized_run["findings"]} & expected_slow
    lcp_slow = rep["pages"][0]["metrics"]["LCP"]["summary"]["median"]
    lcp_opt = optimized_run["pages"][0]["metrics"]["LCP"]["summary"]["median"]
    assert lcp_opt < 2500 and lcp_slow / lcp_opt > 10
    assert (
        optimized_run["pages"][0]["resources"]["transfer_bytes"]["median"] < 100_000
        and rep["pages"][0]["resources"]["transfer_bytes"]["median"] > 8_000_000
    )


def test_only_get_requests_reach_the_target_and_only_expected_resources(slow_run):  # noqa: ANN001
    _rep, hits, methods, _tmp = slow_run
    assert set(methods) == {"GET"}
    assert set(hits) <= {"/", "/static/app.js", "/static/big.css", "/static/hero.png", "/favicon.ico"} | {
        f"/static/small{i}.js" for i in range(12)
    } | {f"/static/photo{i}.png" for i in range(3)}
    assert hits["/"] == 3  # one document request per run: no hidden extra crawling


def test_raw_lighthouse_output_is_kept_as_evidence(slow_run):  # noqa: ANN001
    rep, _h, _m, tmp = slow_run
    store = EvidenceStore(tmp / "ev")
    raws = [e for e in store.list(rep["scan_id"]) if e.metadata.get("role") == "lighthouse_raw"]
    assert len(raws) == 3
    d = json.loads(store.path_for(rep["scan_id"], raws[0].evidence_id).read_text(encoding="utf-8"))
    assert (
        d["lighthouseVersion"] == "13.7.0"
        and d["audits"]["largest-contentful-paint"]["numericValue"] > 4000
        and "fullPageScreenshot" not in d
    )
    f = rep["findings"][0]
    assert set(f["evidence_ids"]) == {e.evidence_id for e in raws}


def test_page_that_cannot_be_measured_gives_unavailable_metrics_not_numbers(tmp_path):
    srv = PerfBenchmarkServer(0, "slow").start()
    try:
        rep = audit(tmp_path, srv, path="/blank", runs=1)
    finally:
        srv.stop()
    assert rep["status"] == "failed" and "NO_FCP" in rep["error"] and rep["findings"] == []
    assert {"LCP", "CLS", "TBT", "FCP"} <= set(rep["summary"]["metrics_unavailable"])
    assert (
        rep["pages"][0]["metrics"]["LCP"]["available"] is False
        and "value" not in rep["pages"][0]["metrics"]["LCP"]
    )


def _stale_lighthouse_processes() -> list[str]:
    if sys.platform != "win32":
        return []
    out = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            "$pat = '*autofix-' + 'lh-*'; Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like $pat } | ForEach-Object { $_.ProcessId }",
        ],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.split()
    return out


def test_timeout_kills_the_lighthouse_process_tree_and_is_reported(tmp_path):
    srv = PerfBenchmarkServer(0, "slow").start()
    try:
        t0 = time.monotonic()
        rep = audit(tmp_path, srv, path="/hang", runs=1, run_timeout_seconds=30)
        assert time.monotonic() - t0 < 80
    finally:
        srv.stop()
    assert (
        rep["status"] == "failed"
        and "TIMEOUT" in rep["error"]
        and rep["pages"][0]["failures"][0]["code"] == "TIMEOUT"
        and rep["findings"] == []
    )
    for _ in range(20):  # Chrome helpers need a moment to disappear after the tree kill
        left = _stale_lighthouse_processes()
        if not left:
            break
        time.sleep(0.5)
    assert left == []  # node and Chrome are gone


# ------------------------------------------------------------------ concurrency: other scans must not overlap a measurement
def test_measurement_waits_for_running_scans_and_blocks_new_ones(tmp_path):
    reset_gate()
    reset_perf_quota()
    srv = PerfBenchmarkServer(0, "optimized").start()
    try:
        st = settings_in(tmp_path, dev_local_targets=f"127.0.0.1:{srv.port}", perf_gate_wait_seconds=60)
        mgr = PerfManager(st)
        req = PerfRequest(target_url=srv.url + "/", attestation=True, runs=1)
        pre = asyncio.run(mgr.preauthorize(req))
        release = threading.Event()
        inside = threading.Event()

        def other_scan():  # noqa: ANN202
            with get_gate().shared("a3_security(test)"):
                inside.set()
                release.wait(60)

        t = threading.Thread(target=other_scan)
        t.start()
        inside.wait(5)
        rec = mgr.create(req, pre, None)
        time.sleep(4)
        assert (
            rec.status == "queued" and get_gate().snapshot()["exclusive_waiting"] == 1
        )  # the measurement has NOT started while another scan runs
        late_started = threading.Event()
        threading.Thread(
            target=lambda: (get_gate().shared("late").__enter__(), late_started.set()), daemon=True
        ).start()
        time.sleep(1)
        assert not late_started.is_set()  # and a scan that arrives meanwhile queues behind it
        release.set()
        t.join(10)
        for _ in range(120):
            if rec.status not in ("queued", "running"):
                break
            time.sleep(1)
        assert rec.status == "completed", rec.error
        rep = json.loads(Path(rec.report_path).read_text(encoding="utf-8"))
        cc = rep["measurement"]["controlled_conditions"]
        assert (
            cc["exclusive_workload_gate"] is True
            and cc["others_running_at_request"] == ["a3_security(test)"]
            and cc["waited_seconds"] >= 3
        )
        assert late_started.wait(30)
    finally:
        reset_gate()
        srv.stop()


def test_measurement_is_refused_when_other_work_never_finishes(tmp_path):
    reset_gate()
    reset_perf_quota()
    srv = PerfBenchmarkServer(0, "optimized").start()
    try:
        st = settings_in(tmp_path, dev_local_targets=f"127.0.0.1:{srv.port}", perf_gate_wait_seconds=2)
        mgr = PerfManager(st)
        req = PerfRequest(target_url=srv.url + "/", attestation=True, runs=1)
        pre = asyncio.run(mgr.preauthorize(req))
        release = threading.Event()
        inside = threading.Event()

        def busy():  # noqa: ANN202
            with get_gate().shared("a1_functional(test)"):
                inside.set()
                release.wait(30)

        t = threading.Thread(target=busy)
        t.start()
        inside.wait(5)
        rec = mgr.create(req, pre, None)
        for _ in range(30):
            if rec.status not in ("queued", "running"):
                break
            time.sleep(0.5)
        assert rec.status == "rejected" and "misleading" in (rec.error or "") and rec.report_path is None
        release.set()
        t.join(10)
        from app.perf.engine import get_perf_quota

        assert get_perf_quota(st).snapshot()["running"] == 0  # the lease was released
    finally:
        reset_gate()
        srv.stop()


# ------------------------------------------------------------------ orchestrator
def test_orchestrator_runs_a4_as_advisory_agent_and_holds_its_findings(tmp_path):
    srv = PerfBenchmarkServer(0, "optimized").start()
    try:
        reset_perf_quota()
        st = settings_in(tmp_path, dev_local_targets=f"127.0.0.1:{srv.port}")
        budget = RunBudget(max_steps=2, max_pages=2, max_validations=1, max_seconds=120)
        rep = asyncio.run(
            OrchestratorRunner(st).run(
                OrchestratorRunCreate(
                    target_url=srv.url + "/",
                    attestation=True,
                    budget=budget,
                    use_llm=False,
                    selected_agents=[AgentId.A1_FUNCTIONAL, AgentId.A5_VALIDATION, AgentId.A4_PERFORMANCE],
                )
            )
        )
        assert any(n["node"] == "performance" for n in rep["node_log"])
        msg = next(m for m in rep["messages"] if m.get("to") == "a4_performance")
        assert msg["response_status"] == "ok", msg
        pf = [f for f in rep["findings"] if f["category"] == "performance"]
        held = {h["finding_id"]: h for h in rep["held_findings"]}
        assert all(
            f["source_agent"] == "a4_performance"
            and f["repair_eligible"] is False
            and f["finding_id"] in held
            for f in pf
        )
        assert all(
            "measured by A4" in held[f["finding_id"]]["reason"]
            and held[f["finding_id"]]["auto_confirm_allowed"] is False
            for f in pf
        )
        assert not {d["finding_id"] for d in rep["validation_decisions"]} & {
            f["finding_id"] for f in pf
        }  # never routed to AIBV
        rep2 = asyncio.run(
            OrchestratorRunner(st).run(
                OrchestratorRunCreate(
                    target_url=srv.url + "/", attestation=True, budget=budget, use_llm=False
                )
            )
        )
        assert not any(
            m.get("to") == "a4_performance" for m in rep2["messages"]
        )  # not selected -> not measured
    finally:
        srv.stop()


# ------------------------------------------------------------------ repair + verification by real before/after Lighthouse measurements
APP = AppSpec(
    start_command=["npm", "start"], ready_path="/health", build_command=None, test_command=["npm", "test"]
)
SCRIPT_OLD = '<script src="/app.js"></script>'
IMG_OLD = '<img src="/hero.svg" alt="Regional overview chart">'


@pytest.fixture(scope="module")
def perf_findings(tmp_path_factory):  # noqa: ANN001, ANN201
    """Real A4 findings (2 Lighthouse runs) for the express-perf benchmark app, measured while it runs from a pristine copy."""
    if not shutil.which("node"):
        pytest.skip("node is required")
    d = tmp_path_factory.mktemp("perf-app")
    app = d / "app"
    shutil.copytree(
        ROOT / "benchmark" / "repair" / "express-perf", app, ignore=shutil.ignore_patterns("node_modules")
    )
    subprocess.run(
        [shutil.which("npm"), "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
        cwd=app,
        check=True,
        capture_output=True,
    )
    port = free_port()
    proc = subprocess.Popen(
        [shutil.which("node"), "src/server.js"],
        cwd=app,
        env={**os.environ, "PORT": str(port)},
        stdout=subprocess.DEVNULL,
    )
    try:
        import http.client

        for _ in range(60):
            try:
                http.client.HTTPConnection("127.0.0.1", port, timeout=1).request("GET", "/health")
                break
            except OSError:
                time.sleep(0.25)
        reset_perf_quota()
        eng = PerfEngine(settings_in(d), policy=policy_for(port), store=EvidenceStore(d / "ev"))
        rep = asyncio.run(
            eng.run(PerfRequest(target_url=f"http://127.0.0.1:{port}/", attestation=True, runs=2))
        )
    finally:
        proc.kill()
    return {perf(f)["wtype"]: f for f in rep["findings"]}, rep


@pytest.fixture(scope="module")
def ws_dir(tmp_path_factory):  # noqa: ANN001, ANN201
    return tmp_path_factory.mktemp("perf-ws")


def route(finding, tmp, **kw):  # noqa: ANN001, ANN003, ANN201
    repo = S.make_repo(tmp, "express-perf", f"express-perf-{time.monotonic_ns()}")
    src = RepoSource(kind="local", path=str(repo))
    req, dec = route_to_repair(
        finding,
        developer_approved=kw.pop("approved", True),
        source=kw.pop("source", src),
        app=APP,
        attestation=True,
        runs=1,
    )
    if req is not None:
        req.max_attempts = kw.pop("max_attempts", 2)
    return repo, req, dec


def repair(settings, req, script):  # noqa: ANN001, ANN201
    return asyncio.run(RepairEngine(settings, ScriptedProvider(script, model="scripted-mock")).run(req))


def html_patch(old: str, new: str, cause: str = "performance problem") -> PatchProposal:
    return PatchProposal(
        root_cause=cause,
        explanation="minimal fix",
        confidence=0.8,
        edits=[FileEdit(path="public/index.html", search=old, replace=new)],
    )


def test_a4_found_the_seeded_problems_of_the_express_app(perf_findings):  # noqa: ANN001
    by, rep = perf_findings
    assert rep["status"] == "completed", rep.get("error")
    assert (
        perf(by["perf.opp.render_blocking"])["repair_candidate"] is True
        and perf(by["perf.opp.unsized_images"])["repair_candidate"] is True
    )
    assert perf(by["perf.opp.render_blocking"])["facts"]["estimated_savings_ms"] >= 100


def test_defer_fix_is_verified_by_before_after_lighthouse_measurement(perf_findings, tmp_path, ws_dir):  # noqa: ANN001
    by, _ = perf_findings
    settings = S.settings_for(tmp_path, repair_workspace_dir=str(ws_dir))
    repo, req, dec = route(by["perf.opp.render_blocking"], tmp_path)
    assert (
        dec["routed"]
        and req.app.repro_perf[0].audit_id == "render-blocking-insight"
        and req.app.repro_perf[0].runs == 1
    )
    assert req.app.repro_perf[0].kind == "metric" and req.app.repro_perf[0].metric == "FCP"
    removed = html_patch(SCRIPT_OLD + "\n", "", "drop the script")  # "fixes" the metric by deleting content
    good = html_patch(SCRIPT_OLD, '<script defer src="/app.js"></script>', "the script blocks rendering")
    out = repair(settings, req, [removed, good])
    rep = out.report
    a1, a2 = rep["attempts"]
    assert (
        a1["outcome"] == "rejected_patch"
        and any("removes 1 <script>" in v for v in a1["patch_violations"])
        and a1["verification"] is None
    )  # guard, before anything is measured
    detail = (
        (a2.get("verification") or {}).get("reasons"),
        [p["detail"] for p in (a2.get("verification") or {}).get("probes_after", [])],
        [p["detail"] for p in rep["baseline"]["probes"]],
    )
    assert out.status == RepairStatus.AWAITING_APPROVAL, (rep.get("reason"), detail)
    assert (
        a2["outcome"] == "verified"
        and rep["reproduction_used"]["performance_checks"][0]["audit_id"] == "render-blocking-insight"
    )
    base = rep["baseline"]["probes"][0]
    assert (
        base["path"].startswith("perf:render-blocking-insight@mobile/")
        and base["ok"] is False
        and "still present" in base["detail"]
    )
    v = rep["review"]["verification"]
    assert (
        v["original_failure_fixed"] is True
        and v["patched_tests"]["failed"] == 0
        and v["probes_after"][0]["ok"] is True
        and "fixed" in v["probes_after"][0]["detail"]
    )
    assert '+  <script defer src="/app.js"></script>' in rep["review"]["diff"]
    assert S.git(repo, "status", "--porcelain") == ""
    RepoManager(settings).cleanup(out.workspace)


def test_unsized_image_fix_is_verified_by_the_lighthouse_audit(perf_findings, tmp_path, ws_dir):  # noqa: ANN001
    by, _ = perf_findings
    settings = S.settings_for(tmp_path, repair_workspace_dir=str(ws_dir))
    _, req, dec = route(by["perf.opp.unsized_images"], tmp_path, max_attempts=1)
    assert dec["routed"] and req.app.repro_perf[0].kind == "audit_score"
    out = repair(
        settings,
        req,
        [
            html_patch(
                IMG_OLD,
                '<img src="/hero.svg" alt="Regional overview chart" width="400" height="250">',
                "the image has no reserved space",
            )
        ],
    )
    assert out.status == RepairStatus.AWAITING_APPROVAL, out.report.get("reason")
    assert out.report["review"]["verification"]["original_failure_fixed"] is True
    RepoManager(settings).cleanup(out.workspace)


def test_a_patch_that_does_not_improve_the_measurement_is_rejected(perf_findings, tmp_path, ws_dir):  # noqa: ANN001
    by, _ = perf_findings
    settings = S.settings_for(tmp_path, repair_workspace_dir=str(ws_dir))
    repo, req, _d = route(by["perf.opp.render_blocking"], tmp_path, max_attempts=1)
    out = repair(
        settings, req, [html_patch("<title>Regional report</title>", "<title>Regional report 2025</title>")]
    )  # unrelated change, same blocking script
    a = out.report["attempts"][0]
    assert out.status == RepairStatus.FAILED and a["outcome"] == "verification_failed" and a["rolled_back"]
    assert (
        "still reproduces" in " ".join(a["verification"]["reasons"])
        and "still present" in a["verification"]["probes_after"][0]["detail"]
    )
    assert S.git(repo, "status", "--porcelain") == ""


def test_performance_repair_refusals_never_change_code(perf_findings, tmp_path):  # noqa: ANN001
    by, rep = perf_findings
    f = by["perf.opp.render_blocking"]
    _, req, d = route(f, tmp_path, approved=False)
    assert req is None and "developer approval" in d["reason"] and d["recommendation"]
    _, req, d = route(f, tmp_path, source=None)
    assert req is None and "no authorized source" in d["reason"]
    cant = next(
        (
            x
            for x in rep["findings"]
            if perf(x)["wtype"]
            in (
                "perf.opp.unused_js",
                "perf.opp.unminified_js",
                "perf.opp.image_delivery",
                "perf.opp.document_latency",
            )
        ),
        None,
    )
    if cant is not None:
        _, req, d = route(cant, tmp_path)
        assert req is None and "build-step" in d["reason"]
    # the Repair engine itself refuses an unapproved performance finding (repair_eligible False, no override)
    settings = S.settings_for(tmp_path)
    repo = S.make_repo(tmp_path, "express-perf", "express-perf-refusal")
    out = asyncio.run(
        RepairEngine(settings, ScriptedProvider([])).run(
            RepairRequest(
                finding=f, source=RepoSource(kind="local", path=str(repo)), app=APP, attestation=True
            )
        )
    )
    assert out.status == RepairStatus.INELIGIBLE and "not repair_eligible" in out.report["reason"]
    assert S.git(repo, "status", "--porcelain") == ""


def test_performance_verification_is_refused_without_the_process_backend():
    from types import SimpleNamespace

    from app.agents.verification_agent.verifier import VerificationAgent
    from app.repair.models import PerfCheck

    chk = PerfCheck(path="/", audit_id="render-blocking-insight", kind="audit_savings_ms", target=100)
    v = VerificationAgent(
        SimpleNamespace(name="docker"),
        AppSpec(start_command=["npm", "start"]),
        [],
        perf_measure=lambda p, c: (None, set()),
    )  # type: ignore[arg-type,return-value]
    probes, err = v._with_app(None, [], None, None, [chk])  # type: ignore[arg-type]
    assert probes == [] and "process sandbox backend" in err
    v2 = VerificationAgent(
        SimpleNamespace(name="process"), AppSpec(start_command=["npm", "start"]), [], perf_measure=None
    )  # type: ignore[arg-type]
    assert "process sandbox backend" in v2._with_app(None, [], None, None, [chk])[1]  # type: ignore[arg-type]
