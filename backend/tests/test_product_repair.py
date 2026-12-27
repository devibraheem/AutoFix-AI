"""Phase 9: the Repair Center end to end against the REAL Supabase project, a REAL local git repository (benchmark/repair/express-api), real npm install/build/tests
and the real HTTP reproduction in the restricted process sandbox. Only the patch author is scripted: a MOCK provider returns hand-written patch proposals, so these tests
prove the pipeline (authorisation, queue state machine, independent verification, rollback, approval, publication of a NEW branch, isolation, cleanup),
NOT the quality of patches a real model writes (the Gemini quota was exhausted; see docs/phase9-repair-center.md)."""

from __future__ import annotations

import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parent))
import repair_support as S  # noqa: E402

import app.repair  # noqa: E402, F401
from app.config.settings import Settings, get_settings  # noqa: E402
from app.llm.mock import ScriptedProvider  # noqa: E402
from app.main import create_app  # noqa: E402
from app.product import executor  # noqa: E402
from app.product import repairs as rp  # noqa: E402
from app.product.db import Supa  # noqa: E402

BASE = Settings()
pytestmark = [
    pytest.mark.skipif(
        not (BASE.supabase_url and BASE.supabase_service_role_key and BASE.supabase_anon_key),
        reason="BLOCKED: Supabase credentials not configured",
    ),
    pytest.mark.skipif(not __import__("shutil").which("node"), reason="node is required"),
]
PASSWORD = "Test-Pass-" + uuid.uuid4().hex[:10]
GOOD = S.edit(S.PROFILE, S.BUGGY, S.GOOD_FIX)
BAD = S.edit(
    S.PROFILE, S.BUGGY, S.BUGGY.replace("Number(req.query.id)", "Number(req.query.id || NaN)")
)  # plausible but ineffective


class Script:
    """Replaces the provider the worker builds; one scripted list per repair run."""

    def __init__(self) -> None:
        self.next: list[Any] = []

    def __call__(self, _settings: Any) -> ScriptedProvider:
        return ScriptedProvider(list(self.next), model="scripted-mock")


@pytest.fixture(scope="module")
def ws_dir(tmp_path_factory):
    return tmp_path_factory.mktemp("repair-product-ws")


@pytest.fixture(scope="module")
def env(tmp_path_factory, ws_dir):  # noqa: ANN001, ANN201
    tmp = tmp_path_factory.mktemp("prod-repair")
    settings = S.settings_for(
        tmp,
        repair_workspace_dir=str(ws_dir),
        queue_mode="inline",
        api_access_key="",
        llm_provider="gemini",
        gemini_api_key="unused-scripted",
        supabase_url=BASE.supabase_url,
        supabase_anon_key=BASE.supabase_anon_key,
        supabase_service_role_key=BASE.supabase_service_role_key,
    )
    script = Script()
    mp = pytest.MonkeyPatch()
    mp.setattr(rp, "build_provider", script)
    app = create_app()
    app.dependency_overrides[get_settings] = lambda: settings
    executor.reset_default_service()
    db = Supa(BASE)
    users = {}
    for name in ("a", "b"):
        email = f"autofix-test-{name}-{uuid.uuid4().hex[:8]}@example.test"
        uid = db.admin_create_user(email, PASSWORD)
        users[name] = {"id": uid, "email": email, "token": db.sign_in(email, PASSWORD)}
    yield {
        "client": TestClient(app),
        "db": db,
        "users": users,
        "settings": settings,
        "tmp": tmp,
        "script": script,
    }
    for u in users.values():
        db.admin_delete_user(u["id"])
    mp.undo()
    executor.reset_default_service()


def H(env: dict[str, Any], who: str = "a") -> dict[str, str]:
    return {"Authorization": f"Bearer {env['users'][who]['token']}"}


def seed_finding(
    env: dict[str, Any], *, eligible: bool = True, category: str = "functional"
) -> dict[str, Any]:
    c, db, u = env["client"], env["db"], env["users"]["a"]
    p = c.post(
        "/api/v1/projects", json={"name": "repair-" + uuid.uuid4().hex[:6], "platform": "web"}, headers=H(env)
    ).json()
    az = c.post(
        f"/api/v1/projects/{p['id']}/authorizations",
        json={
            "target_type": "web_host",
            "target_value": "repair.example",
            "statement": "I own this host and may test it.",
        },
        headers=H(env),
    ).json()
    sc = db.insert(
        "scans",
        {
            "owner_id": u["id"],
            "project_id": p["id"],
            "authorization_id": az["id"],
            "platform": "web",
            "target": "http://repair.example",
            "status": "completed",
        },
    )[0]
    f = S.finding(eligible=eligible)
    row = db.insert(
        "findings",
        {
            "owner_id": u["id"],
            "scan_id": sc["id"],
            "title": f["title"],
            "description": f["description"],
            "category": category,
            "source_agent": "a1_functional",
            "severity": "high",
            "confidence": 0.7,
            "affected_resource": f["affected_resource"],
            "evidence_ids": [],
            "reproduction": f["reproduction"],
            "validation_status": "confirmed_bug" if eligible else "unvalidated",
            "repair_eligible": eligible,
        },
    )[0]
    return {"project": p, "scan": sc, "finding": row}


def start(env: dict[str, Any], finding_id: str, repo: Path, *, who: str = "a", **kw: Any):  # noqa: ANN202
    body = {
        "source": {"kind": "local", "path": str(repo)},
        "app": S.express_spec().model_dump(),
        "attestation": True,
        **kw,
    }
    return env["client"].post(f"/api/v1/findings/{finding_id}/repairs", json=body, headers=H(env, who))


def wait_repair(env: dict[str, Any], rid: str, who: str = "a", timeout: float = 400.0) -> dict[str, Any]:
    t0, r = time.time(), {}
    while time.time() - t0 < timeout:
        r = env["client"].get(f"/api/v1/repairs/{rid}", headers=H(env, who)).json()
        if r["status"] not in ("queued", "running"):
            return r
        time.sleep(1.0)
    raise AssertionError(f"repair did not finish: {r.get('status')}")


def git(repo: Path, *a: str) -> str:
    return subprocess.run(
        ["git", *a], cwd=str(repo), capture_output=True, text=True, check=True
    ).stdout.strip()


def test_suggestions_only_without_a_repository(env) -> None:  # noqa: ANN001
    seed = seed_finding(env)
    r = env["client"].post(f"/api/v1/findings/{seed['finding']['id']}/repairs", headers=H(env))
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["status"] == "proposed" and body["diff"] == "" and body["suggestion"]


def test_start_is_refused_when_not_authorised_or_not_eligible(env) -> None:  # noqa: ANN001
    repo = S.make_repo(env["tmp"], "express-api", "refusals")
    seed = seed_finding(env)
    fid = seed["finding"]["id"]
    r = env["client"].post(
        f"/api/v1/findings/{fid}/repairs",
        json={"source": {"kind": "local", "path": str(repo)}},
        headers=H(env),
    )
    assert r.status_code == 422 and "attestation" in r.json()["detail"]
    outside = env["tmp"] / "outside"
    outside.mkdir(exist_ok=True)
    r = start(env, fid, outside)
    assert r.status_code == 403 and "not authorised" in r.json()["detail"]
    r = env["client"].post(
        f"/api/v1/findings/{fid}/repairs",
        json={"source": {"kind": "github", "repo": "evil/repo"}, "attestation": True},
        headers=H(env),
    )
    assert r.status_code in (403, 409)  # not in the allow-list (403) - never cloned
    sec = seed_finding(env, category="security")
    r = start(env, sec["finding"]["id"], repo)
    assert r.status_code == 409 and "security_change_approved" in r.json()["detail"]
    nope = seed_finding(env, eligible=False)
    r = start(env, nope["finding"]["id"], repo)
    assert r.status_code == 409 and "not confirmed" in r.json()["detail"]
    assert not env["db"].select("repairs", {"finding_id": f"eq.{fid}"}), (
        "a refused start must not create a run"
    )
    # another user cannot start a repair for this finding
    assert start(env, fid, repo, who="b").status_code == 404


def test_verified_repair_is_reviewed_approved_and_published_as_a_new_branch(env) -> None:  # noqa: ANN001
    repo = S.make_repo(env["tmp"], "express-api", "flow")
    main_before = git(repo, "rev-parse", "main")
    seed = seed_finding(env)
    env["script"].next = [GOOD]
    r = start(env, seed["finding"]["id"], repo)
    assert r.status_code == 201, r.text
    assert r.json()["status"] in ("queued", "running")
    rid = r.json()["id"]
    done = wait_repair(env, rid)
    assert done["status"] == "awaiting_approval", done
    assert "profile.js" in done["diff"] and "404" in done["diff"] and done["changed_files"] == [S.PROFILE]
    assert (
        done["verification"]["fixed"] is True
        and done["verification"]["verdict"] == "verified"
        and done["verification"]["regressions_found"] == 0
    )
    assert (
        done["original_code"]
        and done["modified_code"]
        and done["repair_branch"].startswith("autofix/")
        and done["patch_commit"]
    )
    assert [a["outcome"] for a in done["attempts"]] == ["verified"]
    ws = Path(env["db"].select("repairs", {"id": f"eq.{rid}"})[0]["workspace_path"])
    assert ws.exists()
    # the original repository was NOT touched
    assert (
        git(repo, "rev-parse", "main") == main_before
        and git(repo, "branch", "--list", done["repair_branch"]) == ""
    )
    # nothing can be published before the developer approves
    assert env["client"].post(f"/api/v1/repairs/{rid}/publish-branch", headers=H(env)).status_code == 409
    # another user cannot see or decide it
    assert env["client"].get(f"/api/v1/repairs/{rid}", headers=H(env, "b")).status_code == 404
    assert (
        env["client"]
        .post(f"/api/v1/repairs/{rid}/approve", json={"approve": True}, headers=H(env, "b"))
        .status_code
        == 404
    )
    # the same job delivered twice must not run twice
    assert rp.run_repair(env["settings"], rid) == "skipped"
    ok = env["client"].post(f"/api/v1/repairs/{rid}/approve", json={"approve": True}, headers=H(env))
    assert (
        ok.status_code == 200
        and ok.json()["status"] == "approved"
        and ok.json()["approved_by_developer"] is True
    )
    pub = env["client"].post(f"/api/v1/repairs/{rid}/publish-branch", headers=H(env))
    assert pub.status_code == 200, pub.text
    assert (
        pub.json()["status"] == "branch_published"
        and pub.json()["publication"]["branch"] == done["repair_branch"]
    )
    assert (
        git(repo, "branch", "--list", done["repair_branch"]) != ""
        and git(repo, "rev-parse", "main") == main_before
    ), "a NEW branch only: main is unchanged"
    assert "profile.js" in git(repo, "diff", "--stat", f"main..{done['repair_branch']}")
    assert not ws.exists(), "the temporary clone is removed after publication"
    assert (
        env["client"].post(f"/api/v1/repairs/{rid}/pull-request", headers=H(env)).status_code == 409
    )  # local repositories have no pull requests
    actions = [a["action"] for a in env["client"].get("/api/v1/audit?limit=100", headers=H(env)).json()]
    assert {"repair.start", "repair.finished", "repair.approve", "repair.publish_branch"} <= set(actions)


def test_failed_verification_rolls_back_and_reports_honestly(env) -> None:  # noqa: ANN001
    repo = S.make_repo(env["tmp"], "express-api", "failing")
    head = git(repo, "rev-parse", "HEAD")
    seed = seed_finding(env)
    env["script"].next = [BAD, BAD, BAD]
    rid = start(env, seed["finding"]["id"], repo).json()["id"]
    done = wait_repair(env, rid)
    assert done["status"] == "failed" and "no verified patch" in done["reason"]
    assert len(done["attempts"]) == 3 and all(a["outcome"] == "verification_failed" for a in done["attempts"])
    assert done["verification"]["fixed"] is False and done["workspace_available"] is False
    assert git(repo, "rev-parse", "HEAD") == head and git(repo, "status", "--porcelain") == ""
    assert (
        env["client"]
        .post(f"/api/v1/repairs/{rid}/approve", json={"approve": True}, headers=H(env))
        .status_code
        == 409
    )


def test_rejection_discards_the_clone_and_cancel_works(env) -> None:  # noqa: ANN001
    repo = S.make_repo(env["tmp"], "express-api", "reject")
    seed = seed_finding(env)
    env["script"].next = [GOOD]
    rid = start(env, seed["finding"]["id"], repo).json()["id"]
    done = wait_repair(env, rid)
    assert done["status"] == "awaiting_approval"
    ws = Path(env["db"].select("repairs", {"id": f"eq.{rid}"})[0]["workspace_path"])
    rej = env["client"].post(f"/api/v1/repairs/{rid}/approve", json={"approve": False}, headers=H(env))
    assert rej.json()["status"] == "rejected" and not ws.exists()
    assert git(repo, "branch", "--list", "autofix/*") == ""
    # a queued run can be cancelled before a worker takes it
    seed2 = seed_finding(env)
    row = env["db"].insert(
        "repairs",
        {
            "owner_id": env["users"]["a"]["id"],
            "finding_id": seed2["finding"]["id"],
            "scan_id": seed2["scan"]["id"],
            "root_cause": "x",
            "diff": "",
            "status": "queued",
            "source": {"kind": "local", "path": str(repo)},
            "app_spec": S.express_spec().model_dump(),
            "attestation": True,
        },
    )[0]
    c = env["client"].post(f"/api/v1/repairs/{row['id']}/cancel", headers=H(env))
    assert c.status_code == 200 and c.json()["status"] == "cancelled"
    assert rp.run_repair(env["settings"], row["id"]) == "skipped"


def test_without_an_llm_only_suggestions_are_produced_and_no_code_changes(env) -> None:  # noqa: ANN001
    repo = S.make_repo(env["tmp"], "express-api", "nollm")
    head = git(repo, "rev-parse", "HEAD")
    seed = seed_finding(env)
    row = env["db"].insert(
        "repairs",
        {
            "owner_id": env["users"]["a"]["id"],
            "finding_id": seed["finding"]["id"],
            "scan_id": seed["scan"]["id"],
            "root_cause": "x",
            "diff": "",
            "status": "queued",
            "source": {"kind": "local", "path": str(repo)},
            "app_spec": S.express_spec().model_dump(),
            "attestation": True,
        },
    )[0]
    from app.llm import LLMNotConfigured

    def raising(_s: Any) -> None:
        raise LLMNotConfigured("no key")

    mp = pytest.MonkeyPatch()
    mp.setattr(rp, "build_provider", raising)
    try:
        assert rp.run_repair(env["settings"], row["id"]) == "suggestions_only"
    finally:
        mp.undo()
    r = env["client"].get(f"/api/v1/repairs/{row['id']}", headers=H(env)).json()
    assert (
        r["status"] == "suggestions_only" and r["diff"] == "" and r["suggestion"] and "no LLM" in r["reason"]
    )
    assert git(repo, "rev-parse", "HEAD") == head


def test_capabilities_report_repair_readiness_honestly(env) -> None:  # noqa: ANN001
    cap = env["client"].get("/api/v1/capabilities", headers=H(env)).json()["integrations"]["repair"]
    assert cap["never_merges_or_deploys"] is True and "available" in cap and isinstance(cap["problems"], list)


def wait_reverify(env: dict[str, Any], rid: str, timeout: float = 400.0) -> dict[str, Any]:
    t0, r = time.time(), {}
    while time.time() - t0 < timeout:
        r = env["client"].get(f"/api/v1/repairs/{rid}", headers=H(env)).json()
        if (r.get("reverification") or {}).get("state") == "done":
            return r
        time.sleep(1.0)
    raise AssertionError(f"verification did not finish: {r.get('reverification')}")


def test_phase11_verify_after_approval_history_report_readiness_and_discard(env) -> None:  # noqa: ANN001
    repo = S.make_repo(env["tmp"], "express-api", "p11")
    seed = seed_finding(env)
    c = env["client"]
    # readiness: nothing ran in this seeded scan, so the chain says exactly what is missing and offers the action that supplies it
    rd = c.get(f"/api/v1/scans/{seed['scan']['id']}/repair-readiness", headers=H(env)).json()
    steps = {x["id"]: x for x in rd["steps"]}
    assert (
        rd["ready"] is False
        and steps["functional_testing"]["state"] == "not_run"
        and steps["functional_testing"]["action"]["agents"] == ["a1_functional", "a5_validation"]
    )
    assert steps["validated_findings"]["state"] == "done" and steps["repair_environment"]["state"] in (
        "done",
        "blocked",
    )
    assert (
        c.get(f"/api/v1/scans/{seed['scan']['id']}/repair-readiness", headers=H(env, "b")).status_code == 404
    )
    env["script"].next = [GOOD]
    rid = start(env, seed["finding"]["id"], repo).json()["id"]
    done = wait_repair(env, rid)
    assert done["status"] == "awaiting_approval" and done["final"]["status"] == "verified"
    assert [s["stage"] for s in done["stages"]][:3] == ["eligibility", "code_analysis", "baseline"] and all(
        s["status"] == "done" for s in done["stages"]
    )
    assert (
        done["comparison"]["functional_after"]["original_failure_fixed"] is True
        and done["comparison"]["build"] is True
    )
    # verification after approval needs an approved patch
    assert c.post(f"/api/v1/repairs/{rid}/verify", headers=H(env)).status_code == 409
    assert (
        c.post(f"/api/v1/repairs/{rid}/approve", json={"approve": True}, headers=H(env)).json()["status"]
        == "approved"
    )
    assert c.post(f"/api/v1/repairs/{rid}/verify", headers=H(env, "b")).status_code == 404
    v = c.post(f"/api/v1/repairs/{rid}/verify", headers=H(env))
    assert v.status_code == 202, v.text
    assert (
        c.post(f"/api/v1/repairs/{rid}/verify", headers=H(env)).status_code == 409
    )  # one verification at a time
    fin = wait_reverify(env, rid)
    rv = fin["reverification"]
    assert rv["final"]["status"] == "verified", rv
    assert (
        rv["verification"]["original_failure_fixed"]
        and rv["verification"]["build_ok"]
        and rv["verification"]["regression_ok"]
    )
    assert [p["status"] for p in rv["verification"]["probes_before"]] == [500] and [
        p["status"] for p in rv["verification"]["probes_after"]
    ] == [200]
    runs = env["db"].select("verification_runs", {"repair_id": f"eq.{rid}"})
    assert len(runs) == 2 and sorted(x["details"].get("kind", "pre_approval") for x in runs) == [
        "post_approval",
        "pre_approval",
    ]
    # the temporary clone is back on the repair branch and still holds the patch commit
    row = env["db"].select("repairs", {"id": f"eq.{rid}"})[0]
    ws = Path(row["workspace_path"])
    assert (
        git(ws, "rev-parse", "--abbrev-ref", "HEAD") == row["repair_branch"]
        and git(ws, "rev-parse", "HEAD") == row["patch_commit"]
    )
    # history + final report come from stored results
    hist = c.get("/api/v1/repairs", headers=H(env)).json()
    assert any(h["id"] == rid and h["final_status"] == "verified" for h in hist) and not any(
        h["id"] == rid for h in c.get("/api/v1/repairs", headers=H(env, "b")).json()
    )
    rep = c.get(f"/api/v1/repairs/{rid}/report", headers=H(env)).json()
    assert (
        rep["pre_approval_verification"]["status"] == "verified"
        and rep["post_approval_verification"]["status"] == "verified"
        and rep["comparison"]
        and rep["stages"]
    )
    # rollback of an unpublished patch deletes the clone; nothing in the repository changed
    main_before = git(repo, "rev-parse", "main")
    d = c.post(f"/api/v1/repairs/{rid}/discard", headers=H(env))
    assert (
        d.status_code == 200
        and d.json()["status"] == "rejected"
        and not ws.exists()
        and git(repo, "rev-parse", "main") == main_before
    )
    assert c.post(f"/api/v1/repairs/{rid}/discard", headers=H(env)).status_code == 409
    assert c.post(f"/api/v1/repairs/{rid}/verify", headers=H(env)).status_code == 409
    actions = {a["action"] for a in c.get("/api/v1/audit?limit=100", headers=H(env)).json()}
    assert {"repair.verify_start", "repair.verify_finished", "repair.discard"} <= actions
