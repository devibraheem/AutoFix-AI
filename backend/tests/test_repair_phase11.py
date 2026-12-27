"""Phase 11 (web only): stage tracking, the independent Patch Review agent, final verification status and the before/after comparison, on a REAL benchmark git
repository with real npm install/build/tests and real HTTP reproduction. Only the model is scripted (hand-written proposals and reviews), so these tests prove the
workflow and its honesty (statuses follow the verification result), NOT the quality of patches or reviews a real model writes."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import repair_support as S  # noqa: E402

from app.llm.errors import LLMTransient  # noqa: E402
from app.llm.mock import ScriptedProvider  # noqa: E402
from app.repair import RepairEngine, RepairRequest, RepairStatus  # noqa: E402
from app.repair.models import PatchReview, RepoSource  # noqa: E402
from app.repair.review import comparison, final_status  # noqa: E402

pytestmark = pytest.mark.skipif(not __import__("shutil").which("node"), reason="node is required")
GOOD = S.edit(S.PROFILE, S.BUGGY, S.GOOD_FIX)


@pytest.fixture(scope="module")
def ws_dir(tmp_path_factory):
    return tmp_path_factory.mktemp("repair-p11-ws")


@pytest.fixture()
def env(tmp_path, ws_dir):
    return S.make_repo(tmp_path, "express-api"), S.settings_for(
        tmp_path, repair_workspace_dir=str(ws_dir), repair_patch_review=True
    )


def run(settings, repo, script, on_stage=None):  # noqa: ANN001, ANN201
    req = RepairRequest(
        finding=S.finding(),
        source=RepoSource(kind="local", path=str(repo)),
        app=S.express_spec(),
        attestation=True,
        evidence_excerpts=[
            "TypeError: Cannot read properties of undefined (reading 'id')\n    at src/routes/profile.js:9"
        ],
    )
    prov = ScriptedProvider(script, model="scripted-mock")
    return asyncio.run(RepairEngine(settings, prov, on_stage=on_stage).run(req)), prov


def review(verdict: str, **kw):  # noqa: ANN003, ANN201
    return PatchReview(verdict=verdict, **kw)


def test_stages_review_final_status_and_comparison(env):
    repo, settings = env
    seen: list[int] = []
    out, prov = run(
        settings,
        repo,
        [
            GOOD,
            review(
                "ok",
                side_effects=["GET /api/profile now answers 404 for an unknown id"],
                expected_impact="no more HTTP 500",
            ),
        ],
        on_stage=lambda st: seen.append(len(st)),
    )
    rep = out.report
    assert out.status == RepairStatus.AWAITING_APPROVAL, rep.get("reason")
    names = [(x["stage"], x["status"]) for x in rep["stages"]]
    assert [n for n, _ in names] == [
        "eligibility",
        "code_analysis",
        "baseline",
        "patch_generation#1",
        "patch_guard#1",
        "patch_review#1",
        "build_and_verification#1",
    ]
    assert all(st == "done" for _, st in names) and all(x["seconds"] is not None for x in rep["stages"])
    assert seen and seen == sorted(seen)  # progress was emitted live, growing step by step
    # the reviewer is a separate call that saw the diff but not the proposer's reasoning
    assert len(prov.requests) == 2 and prov.requests[1].purpose == "repair_patch_review"
    assert (
        "+  if (!user) return res.status(404)" in prov.requests[1].user
        and "profile route does not handle a missing id" not in prov.requests[1].user
    )
    assert rep["patch_review"]["state"] == "reviewed" and rep["patch_review"]["verdict"] == "ok"
    assert rep["review"]["patch_review"]["expected_impact"] == "no more HTTP 500"
    assert rep["final"] == {"status": "verified", "reasons": []}
    cmp = comparison(rep, rep["review"])
    assert (
        cmp["functional_before"]["reproduced_on_unmodified_code"] is True
        and cmp["functional_after"]["original_failure_fixed"] is True
    )
    assert cmp["build"] is True and cmp["regression"]["ok"] is True and cmp["remaining_issues"] == []
    assert cmp["repair"]["files"] == [S.PROFILE]
    assert cmp["functional_before"]["tests"].startswith("exit 0") and cmp["functional_after"][
        "tests"
    ].startswith("exit 0")


def test_blocking_review_rejects_the_attempt_before_build_and_next_attempt_is_verified(env):
    repo, settings = env
    out, prov = run(
        settings,
        repo,
        [
            GOOD,
            review("blocking", notes="swallows the error", side_effects=["hides failures"]),
            GOOD,
            review("concerns", notes="check 404 contract"),
        ],
    )
    rep = out.report
    assert out.status == RepairStatus.AWAITING_APPROVAL
    a1, a2 = rep["attempts"][0], rep["attempts"][1]
    assert a1["outcome"] == "rejected_patch" and a1["verification"] is None and a1["rolled_back"] is True
    assert "patch review" in a1["patch_violations"][0] and a2["outcome"] == "verified"
    names = [x["stage"] for x in rep["stages"]]
    assert (
        "build_and_verification#1" not in names and "build_and_verification#2" in names
    )  # the blocked attempt never reached the build
    assert (
        "Patch Review rejected" in prov.requests[2].user
    )  # the reason went back to the generator as feedback
    assert rep["review"]["patch_review"]["verdict"] == "concerns" and rep["final"]["status"] == "verified"


def test_unavailable_reviewer_is_recorded_as_unavailable_not_ok_and_verification_stays_the_gate(env):
    repo, settings = env
    out, _ = run(settings, repo, [GOOD] + [LLMTransient("503")] * 4)
    rep = out.report
    assert out.status == RepairStatus.AWAITING_APPROVAL, rep.get("reason")
    assert rep["patch_review"]["state"] == "unavailable" and "verdict" not in rep["patch_review"]
    assert [x["status"] for x in rep["stages"] if x["stage"] == "patch_review#1"] == ["skipped"]
    assert rep["final"]["status"] == "verified"  # the independent verification, not the reviewer, decides


def test_failed_repair_has_failed_final_status_and_last_stage_failed(env):
    repo, settings = env
    bad = S.edit(S.PROFILE, S.BUGGY, S.BUGGY.replace("Number(req.query.id)", "Number(req.query.id || NaN)"))
    out, _ = run(settings, repo, [bad, review("ok"), bad, review("ok"), bad, review("ok")])
    rep = out.report
    assert out.status == RepairStatus.FAILED
    assert rep["final"]["status"] == "failed" and "still reproduces" in " ".join(rep["final"]["reasons"])
    assert [x["status"] for x in rep["stages"] if x["stage"].startswith("build_and_verification")] == [
        "failed"
    ] * 3
    assert "review" not in rep  # no review package for a repair that never verified


def test_unreproducible_baseline_is_blocked_not_verified(env):
    repo, settings = env
    # a finding whose failure does not exist on the unmodified code (a path that works)
    req = RepairRequest(
        finding=S.finding("/api/health", title="API request failed: GET /api/health -> HTTP 500"),
        source=RepoSource(kind="local", path=str(repo)),
        app=S.express_spec(),
        attestation=True,
        evidence_excerpts=["at src/routes/profile.js:9"],
    )
    out2 = asyncio.run(RepairEngine(settings, ScriptedProvider([GOOD]), on_stage=None).run(req))
    assert out2.status in (RepairStatus.UNCERTAIN, RepairStatus.MANUAL_REVIEW)
    assert out2.report["final"]["status"] == "blocked"


def test_final_status_derivation_only_from_the_verification_report():
    base = {
        "verdict": "verified",
        "original_failure_fixed": True,
        "build_ok": True,
        "regression_ok": True,
        "reasons": [],
        "warnings": [],
    }
    assert final_status(base, "awaiting_approval")["status"] == "verified"
    assert (
        final_status(
            {**base, "warnings": ["no existing test command: regression coverage is limited to probes"]},
            "awaiting_approval",
        )["status"]
        == "partially_verified"
    )
    assert (
        final_status({**base, "regression_ok": None}, "awaiting_approval")["status"] == "partially_verified"
    )
    assert (
        final_status(
            {
                **base,
                "verdict": "failed",
                "original_failure_fixed": False,
                "reasons": ["the original failure still reproduces after the patch"],
            },
            "failed",
        )["status"]
        == "failed"
    )
    assert (
        final_status(
            {**base, "verdict": "failed", "build_ok": False, "reasons": ["build failed after the patch: x"]},
            "failed",
        )["status"]
        == "failed"
    )
    assert (
        final_status(
            {
                **base,
                "verdict": "failed",
                "regression_ok": False,
                "reasons": ["regression: existing tests fail after the patch"],
            },
            "failed",
        )["status"]
        == "regression_detected"
    )
    assert final_status(None, "uncertain")["status"] == "blocked"
    # a patch that merely applied cleanly (no verification result at all) is never "verified"
    assert final_status(None, "awaiting_approval")["status"] == "blocked"
