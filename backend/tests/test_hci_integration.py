"""A2 integrated with the orchestrator (advisory routing) and with the Repair/Verification agents (measurable UI
fixes only, developer-approved, verified by re-measuring with A2). Real browser, real npm install/build/tests; the
repair model is a scripted MOCK returning hand-written CSS patches (pipeline test, not a model-quality test)."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).parent))
import repair_support as S  # noqa: E402

from app.agents.verification_agent.verifier import VerificationAgent  # noqa: E402
from app.config.settings import Settings  # noqa: E402
from app.hci.engine import HciEngine  # noqa: E402
from app.hci.models import HciRequest  # noqa: E402
from app.hci.repair_bridge import route_to_repair  # noqa: E402
from app.llm.mock import ScriptedProvider  # noqa: E402
from app.orchestrator import OrchestratorRunCreate, OrchestratorRunner, RunBudget  # noqa: E402
from app.repair import RepairEngine, RepairStatus  # noqa: E402
from app.repair.models import AppSpec, RepoSource, UiCheck  # noqa: E402
from app.schemas import AgentId  # noqa: E402
from app.tools.repo_workspace import RepoManager  # noqa: E402
from app.tools.sandbox import free_port  # noqa: E402

pytestmark = pytest.mark.skipif(not shutil.which("node"), reason="node is required")

spec = importlib.util.spec_from_file_location("hci_bench", ROOT / "benchmark" / "hci" / "server.py")
bench = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
spec.loader.exec_module(bench)  # type: ignore[union-attr]


def hci(f):  # noqa: ANN001, ANN201
    return f["reproduction"]["environment"]["hci"]


# ------------------------------------------------------------------ orchestrator integration
def test_orchestrator_runs_a2_as_advisory_agent_and_holds_its_findings(tmp_path):
    srv = bench.HciBenchmarkServer().start()
    try:
        st = Settings(
            app_env="development",
            dev_local_targets=f"127.0.0.1:{srv.port}",
            evidence_dir=str(tmp_path / "ev"),
            reports_dir=str(tmp_path / "rep"),
        )
        budget = RunBudget(max_steps=3, max_pages=3, max_validations=2, max_seconds=120)
        rep = asyncio.run(
            OrchestratorRunner(st).run(
                OrchestratorRunCreate(
                    target_url=srv.url + "/faulty",
                    attestation=True,
                    budget=budget,
                    selected_agents=[AgentId.A1_FUNCTIONAL, AgentId.A5_VALIDATION, AgentId.A2_HCI],
                    use_llm=False,
                )
            )
        )
        ux = [f for f in rep["findings"] if f["category"] == "ux"]
        assert ux and all(f["source_agent"] == "a2_hci" and f["repair_eligible"] is False for f in ux)
        assert any(hci(f)["classification"] == "measurable_defect" for f in ux)
        held = {h["finding_id"]: h for h in rep["held_findings"]}
        assert all(
            f["finding_id"] in held
            and "evaluated by A2" in held[f["finding_id"]]["reason"]
            and held[f["finding_id"]]["auto_confirm_allowed"] is False
            for f in ux
        )
        validated = {d["finding_id"] for d in rep["validation_decisions"]}
        assert not validated & {
            f["finding_id"] for f in ux
        }  # UX findings never go to AIBV and are never auto-confirmed
        assert all(f["validation_status"] in ("unvalidated", "inconclusive") for f in ux)
        assert any(n["node"] == "hci" for n in rep["node_log"])
        assert any(m.get("to") == "a2_hci" and m.get("response_status") == "ok" for m in rep["messages"])
        # not selected -> no A2 pass, no UX findings
        rep2 = asyncio.run(
            OrchestratorRunner(st).run(
                OrchestratorRunCreate(
                    target_url=srv.url + "/faulty", attestation=True, budget=budget, use_llm=False
                )
            )
        )
        assert not [f for f in rep2["findings"] if f["category"] == "ux"]
        assert not any(m.get("to") == "a2_hci" for m in rep2["messages"])
    finally:
        srv.stop()


# ------------------------------------------------------------------ UI repair end to end
@pytest.fixture(scope="module")
def ui_findings(tmp_path_factory):  # noqa: ANN201
    """Real A2 findings for the express-ui benchmark app, measured while it runs from a pristine copy."""
    d = tmp_path_factory.mktemp("ui-app")
    app = d / "app"
    shutil.copytree(
        ROOT / "benchmark" / "repair" / "express-ui", app, ignore=shutil.ignore_patterns("node_modules")
    )
    subprocess.run(
        [shutil.which("npm"), "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
        cwd=app,
        check=True,
        capture_output=True,
    )
    port = free_port()
    import os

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
        st = Settings(
            app_env="development",
            dev_local_targets=f"127.0.0.1:{port}",
            evidence_dir=str(d / "ev"),
            reports_dir=str(d / "rep"),
        )
        rep = asyncio.run(
            HciEngine(st).run(
                HciRequest(
                    target_url=f"http://127.0.0.1:{port}/",
                    attestation=True,
                    pages=[f"http://127.0.0.1:{port}/"],
                )
            )
        )
    finally:
        proc.kill()
    by = {hci(f)["check_id"]: f for f in rep["findings"] if hci(f)["classification"] == "measurable_defect"}
    return by, rep


@pytest.fixture(scope="module")
def ws_dir(tmp_path_factory):  # noqa: ANN201
    return tmp_path_factory.mktemp("ui-ws")


APP = AppSpec(
    start_command=["npm", "start"], ready_path="/health", build_command=None, test_command=["npm", "test"]
)
NOTE_OLD = ".note { color: #aaaaaa; }"
TABLE_OLD = ".report-table { min-width: 700px; border-collapse: collapse; }"


def css_edit(old, new, cause):  # noqa: ANN001, ANN201
    return S.edit("public/styles.css", old, new, cause)


def route(finding, tmp, **kw):  # noqa: ANN001, ANN003, ANN201
    repo = S.make_repo(tmp, "express-ui", f"express-ui-{time.monotonic_ns()}")
    src = RepoSource(kind="local", path=str(repo))
    return repo, route_to_repair(
        finding,
        developer_approved=kw.pop("approved", True),
        source=kw.pop("source", src),
        app=APP,
        attestation=True,
    )


def repair(settings, req, script):  # noqa: ANN001, ANN201
    return asyncio.run(RepairEngine(settings, ScriptedProvider(script, model="scripted-mock")).run(req))


def test_a2_found_the_two_seeded_ui_defects_of_the_app(ui_findings):  # noqa: ANN001
    by, rep = ui_findings
    assert set(by) >= {"color.contrast", "layout.horizontal_scroll"}, list(by)
    c, h = by["color.contrast"], by["layout.horizontal_scroll"]
    assert "p.note" in json.dumps(hci(c)["elements"]) and hci(c)["measurement"]["ratio"] == 2.32
    assert hci(h)["viewports"] == ["mobile"] and hci(h)["measurement"]["page_width"] >= 700
    assert rep["findings"] and all(f["repair_eligible"] is False for f in rep["findings"])


def test_ui_contrast_repair_is_verified_by_remeasurement_after_a_failed_first_attempt(
    ui_findings, tmp_path, ws_dir
):  # noqa: ANN001
    by, _ = ui_findings
    settings = S.settings_for(tmp_path, repair_workspace_dir=str(ws_dir))
    repo, (req, decision) = route(by["color.contrast"], tmp_path)
    assert decision["routed"] and req.app.repro_ui[0].selectors and req.allow_unvalidated
    insufficient = css_edit(
        NOTE_OLD, ".note { color: #999999; }", "note text is too light"
    )  # 2.85:1, still below 4.5
    good = css_edit(NOTE_OLD, ".note { color: #595959; }", "note text is too light")
    out = repair(settings, req, [insufficient, good])
    rep = out.report
    assert out.status == RepairStatus.AWAITING_APPROVAL, rep.get("reason")
    assert (
        rep["eligibility"]["reason"].startswith("OPERATOR OVERRIDE")
        and rep["automatic_merge_or_deploy"] == "never performed"
    )
    a1, a2 = rep["attempts"]
    assert a1["outcome"] == "verification_failed" and "UI re-measurement" not in " ".join(
        a1["verification"]["reasons"]
    )
    assert "still reproduces" in " ".join(a1["verification"]["reasons"]) and a1["rolled_back"]
    assert a2["outcome"] == "verified"
    assert rep["baseline"]["reproduced"] is True and rep["baseline"]["probes"][0]["path"].startswith(
        "ui:color.contrast@desktop/"
    )
    assert rep["reproduction_used"]["ui_checks"][0]["check_id"] == "color.contrast"
    assert (
        "-.note { color: #aaaaaa; }" in rep["review"]["diff"]
        and "+.note { color: #595959; }" in rep["review"]["diff"]
    )
    assert rep["review"]["verification"]["patched_tests"]["failed"] == 0
    assert S.git(repo, "status", "--porcelain") == ""
    RepoManager(settings).cleanup(out.workspace)


def test_ui_overflow_repair_checks_the_failing_viewport(ui_findings, tmp_path, ws_dir):  # noqa: ANN001
    by, _ = ui_findings
    settings = S.settings_for(tmp_path, repair_workspace_dir=str(ws_dir))
    repo, (req, decision) = route(by["layout.horizontal_scroll"], tmp_path)
    assert [(c.viewport, c.check_id) for c in req.app.repro_ui] == [("mobile", "layout.horizontal_scroll")]
    out = repair(
        settings,
        req,
        [
            css_edit(
                TABLE_OLD,
                ".report-table { width: 100%; border-collapse: collapse; }",
                "fixed min-width overflows small screens",
            )
        ],
    )
    assert out.status == RepairStatus.AWAITING_APPROVAL, out.report.get("reason")
    v = out.report["review"]["verification"]
    assert v["original_failure_fixed"] is True and v["probes_after"][0]["detail"].startswith(
        "defect not present"
    )
    assert out.report["localization"]["candidates"][0]["path"] == "public/styles.css", out.report[
        "localization"
    ]
    assert any("selector" in r for r in out.report["localization"]["candidates"][0]["reasons"])
    RepoManager(settings).cleanup(out.workspace)


def test_a_ui_fix_that_does_not_move_the_measurement_is_rejected(ui_findings, tmp_path, ws_dir):  # noqa: ANN001
    by, _ = ui_findings
    settings = S.settings_for(tmp_path, repair_workspace_dir=str(ws_dir))
    repo, (req, _) = route(by["layout.horizontal_scroll"], tmp_path)
    req = req.model_copy(update={"max_attempts": 1})
    out = repair(
        settings,
        req,
        [
            css_edit(
                TABLE_OLD,
                ".report-table { min-width: 600px; border-collapse: collapse; }",
                "reduce min width",
            )
        ],
    )
    assert out.status == RepairStatus.FAILED
    assert "still reproduces" in " ".join(
        out.report["attempts"][0]["verification"]["reasons"]
    ) and "still present" in json.dumps(out.report["attempts"][0]["verification"]["probes_after"])
    assert out.workspace is None and S.git(repo, "status", "--porcelain") == ""


def test_hiding_the_symptom_in_css_is_caught_because_it_introduces_a_new_measurable_defect(
    ui_findings, tmp_path, ws_dir
):  # noqa: ANN001
    """overflow-x:hidden on <main> makes the page-level overflow disappear but clips the table: the re-measurement of the
    original check passes, so A7 compares ALL measurable defects before/after and rejects the patch as a regression."""
    by, _ = ui_findings
    settings = S.settings_for(tmp_path, repair_workspace_dir=str(ws_dir))
    repo, (req, _) = route(by["layout.horizontal_scroll"], tmp_path)
    req = req.model_copy(update={"max_attempts": 1})
    hide = css_edit(
        "main { padding: 16px; }", "main { padding: 16px; overflow-x: hidden; }", "hide the overflow"
    )
    out = repair(settings, req, [hide])
    assert out.status == RepairStatus.FAILED, out.report.get("reason")
    v = out.report["attempts"][0]["verification"]
    assert v["original_failure_fixed"] is True  # the targeted measurement alone would have passed it
    assert any(
        "introduced new measurable UI defect" in r and "layout.clipped_content" in r for r in v["reasons"]
    ), v["reasons"]
    assert v["regression_ok"] is False and S.git(repo, "status", "--porcelain") == ""


def test_refusals_never_attempt_a_repair(ui_findings, tmp_path):  # noqa: ANN001
    by, rep = ui_findings
    f = by["color.contrast"]
    _, (req, d) = route(f, tmp_path, approved=False)
    assert req is None and "developer approval is required" in d["reason"] and d["suggested_fix"]
    _, (req, d) = route(f, tmp_path, source=None)
    assert req is None and "no authorized source repository" in d["reason"]
    heur = next((x for x in rep["findings"] if hci(x)["classification"] == "heuristic_recommendation"), None)
    if heur is not None:
        _, (req, d) = route(heur, tmp_path)
        assert req is None and "only measurable UI defects" in d["reason"]
    # the Repair engine itself also refuses an UNapproved UX finding (repair_eligible is False and no override)
    settings = S.settings_for(tmp_path)
    plain = json.loads(json.dumps(f))
    from app.repair.models import RepairRequest

    out = asyncio.run(
        RepairEngine(settings, ScriptedProvider([])).run(
            RepairRequest(
                finding=plain, source=RepoSource(kind="local", path=str(tmp_path)), app=APP, attestation=True
            )
        )
    )
    assert out.status == RepairStatus.INELIGIBLE and "not repair_eligible" in out.report["reason"]


def test_ui_verification_is_refused_without_the_process_backend():
    check = UiCheck(path="/", viewport="mobile", check_id="layout.horizontal_scroll")
    v = VerificationAgent(
        SimpleNamespace(name="docker"),
        AppSpec(start_command=["npm", "start"]),
        [],
        ui_measure=lambda p, c: (None, set()),
    )  # type: ignore[arg-type,return-value]
    probes, err = v._with_app(None, [], [check])  # type: ignore[arg-type]
    assert probes == [] and "process sandbox backend" in err
    v2 = VerificationAgent(
        SimpleNamespace(name="process"), AppSpec(start_command=["npm", "start"]), [], ui_measure=None
    )  # type: ignore[arg-type]
    assert "process sandbox backend" in v2._with_app(None, [], [check])[1]  # type: ignore[arg-type]
