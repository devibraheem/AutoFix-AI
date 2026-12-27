"""Repair Center backend: real A6 (patch proposal) + A7 (independent verification) runs for confirmed findings.

Flow: `start` (validated, authorised, stored as `queued`) -> Celery `repair` queue -> `run_repair` (RepairEngine: authorised clone, localisation, independent baseline,
up to 3 propose/apply/verify attempts) -> `awaiting_approval` with diff + verification -> developer approves -> publish a NEW branch (-> optional draft PR).
Nothing is merged or deployed by AutoFix. State lives in Supabase (`repairs`), so the API process and the worker process only share the database and, for the
temporary clone kept while a verified patch waits for approval, the worker's disk."""

from __future__ import annotations

import asyncio
import json
import threading
import time
import traceback
from pathlib import Path
from typing import Any

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app.config.settings import Settings
from app.llm import LLMNotConfigured, build_provider
from app.product import queueing
from app.product.db import Supa, eq
from app.product.service import audit, now_iso
from app.repair import RepairEngine, RepairRequest, RepairStatus
from app.repair.derive import derive_app_spec, with_derived_repro
from app.repair.models import AppSpec, RepoSource
from app.repair.review import final_status
from app.tools.repo_workspace import GitError, RepoManager, RepoNotAuthorized, Workspace
from app.tools.sandbox import SandboxUnavailable, select_sandbox
from app.workers.workload_gate import GateBusy, get_gate

FINISHED = (
    "awaiting_approval",
    "approved",
    "branch_published",
    "pull_request_created",
    "suggestions_only",
    "manual_review_required",
    "uncertain",
    "ineligible",
    "failed",
    "rejected",
    "cancelled",
    "verified",
)
ACTIVE = ("queued", "running")


class RepairStart(BaseModel):
    """Body of POST /findings/{id}/repairs. Without `source` the call only records suggestions (no code is touched)."""

    model_config = ConfigDict(extra="forbid")
    source: RepoSource | None = None
    app: AppSpec = Field(default_factory=AppSpec)
    attestation: bool = False  # the caller states being authorised to modify this repository
    security_change_approved: bool = False
    allow_unvalidated: bool = (
        False  # measurable finding not confirmed by AIBV: independent verification stays the only gate
    )


# ------------------------------------------------------------------------------------------------ capability
def repair_capability(settings: Settings) -> dict[str, Any]:
    """What a repair run needs on this deployment, reported honestly (no run is attempted to find out)."""
    problems: list[str] = []
    try:
        sb = select_sandbox(settings, Path(settings.repair_workspace_dir) / "_npm_cache").describe()
    except SandboxUnavailable as exc:
        sb = None
        problems.append(str(exc))
    llm = False
    try:
        llm = build_provider(settings) is not None
    except LLMNotConfigured:
        llm = False
    if not llm:
        problems.append("no LLM provider configured: only suggestions can be produced, no patch")
    roots = [x for x in settings.repair_authorized_local_roots.split(",") if x.strip()]
    gh = [x for x in settings.repair_authorized_github_repos.split(",") if x.strip()]
    if not roots and not gh:
        problems.append(
            "no authorised repositories configured (REPAIR_AUTHORIZED_LOCAL_ROOTS / REPAIR_AUTHORIZED_GITHUB_REPOS)"
        )
    return {
        "available": not problems,
        "problems": problems,
        "sandbox": sb,
        "llm_configured": llm,
        "local_roots": len(roots),
        "github_repos": gh,
        "github_token_configured": bool(settings.github_token),
        "attempt_limit": settings.repair_max_attempts,
        "never_merges_or_deploys": True,
    }


# ------------------------------------------------------------------------------------------------ start
def _finding_dict(f: dict[str, Any]) -> dict[str, Any]:
    return {
        "finding_id": f["id"],
        "scan_id": f["scan_id"],
        "title": f["title"],
        "description": f.get("description", ""),
        "category": f["category"],
        "source_agent": f["source_agent"],
        "severity": f["severity"],
        "confidence": float(f["confidence"]),
        "affected_resource": f["affected_resource"],
        "evidence_ids": f.get("evidence_ids", []),
        "reproduction": f.get("reproduction") or {},
        "validation_status": f.get("validation_status", "unvalidated"),
        "repair_eligible": bool(f.get("repair_eligible")),
    }


def _excerpts(f: dict[str, Any]) -> list[str]:
    rep = f.get("reproduction") or {}
    out = [f.get("description", "")]
    if rep.get("actual"):
        out.append(f"actual: {rep['actual']}")
    if rep.get("steps"):
        out.append("steps: " + " | ".join(map(str, rep["steps"])))
    return [x[:1500] for x in out if x]


def start_repair(
    s: Any, settings: Settings, user: Any, finding: dict[str, Any], measurable: bool, body: RepairStart
) -> dict[str, Any]:
    """Validates everything that can be checked synchronously, stores the run and enqueues it. Returns the new `repairs` row."""
    eligible = bool(finding["repair_eligible"])
    if not (eligible or (measurable and body.allow_unvalidated)):
        raise HTTPException(
            status_code=409,
            detail="this finding was not confirmed as a defect by AIBV; only a measurable finding can be repaired, and only with allow_unvalidated=true (verification stays the only gate)",
        )
    if finding["category"] == "security" and not body.security_change_approved:
        raise HTTPException(
            status_code=409,
            detail="security-sensitive change: security_change_approved=true is required before any code is changed",
        )
    if not body.attestation:
        raise HTTPException(
            status_code=422,
            detail="attestation=true is required: you must be authorised to modify this repository",
        )
    if s.db.select(
        "repairs",
        {
            "finding_id": eq(finding["id"]),
            "status": "in.(queued,running,awaiting_approval,approved,proposed)",
        },
        token=user.token,
    ):
        raise HTTPException(status_code=409, detail="an active repair already exists for this finding")
    assert body.source is not None
    try:
        RepoManager(settings).authorize(body.source)
    except RepoNotAuthorized as exc:
        raise HTTPException(status_code=403, detail=f"repository not authorised: {exc}") from exc
    if body.source.kind == "github" and not settings.github_token:
        raise HTTPException(
            status_code=409,
            detail="GITHUB_TOKEN is not configured on the server (needed to clone/push/open PRs)",
        )
    cap = repair_capability(settings)
    if not cap["available"]:
        raise HTTPException(
            status_code=409,
            detail="repair is not available on this deployment: " + "; ".join(cap["problems"]),
        )
    row = s.db.insert(
        "repairs",
        {
            "owner_id": user.id,
            "finding_id": finding["id"],
            "scan_id": finding["scan_id"],
            "root_cause": finding["title"],
            "diff": "",
            "status": "queued",
            "source": body.source.model_dump(exclude_none=True),
            "app_spec": body.app.model_dump(),
            "attestation": True,
            "security_change_approved": body.security_change_approved,
        },
    )[0]
    audit(
        s.db,
        user.id,
        "repair.start",
        "repair",
        row["id"],
        {
            "finding_id": finding["id"],
            "source": body.source.model_dump(exclude_none=True),
            "allow_unvalidated": body.allow_unvalidated,
        },
    )
    queueing.enqueue_repair(
        settings, row["id"], {"allow_unvalidated": body.allow_unvalidated and not eligible}
    )
    return row


# ------------------------------------------------------------------------------------------------ run (worker side)
def _suggestion_text(rep: dict[str, Any]) -> str | None:
    sf = rep.get("suggested_fixes")
    if not sf:
        return None
    lines = [sf.get("summary", "")] + [f"- {x.get('title')}: {x.get('detail')}" for x in sf.get("fixes", [])]
    return "\n".join(x for x in lines if x)[:4000]


def _heartbeat(settings: Settings, repair_id: str, stop: threading.Event) -> None:
    while not stop.wait(20):
        queueing.heartbeat(settings, repair_id)


def run_repair(
    settings: Settings,
    repair_id: str,
    opts: dict[str, Any] | None = None,
    db: Supa | None = None,
    provider: Any = None,
    sandbox: Any = None,
) -> str:
    db = db or Supa(settings)
    opts = opts or {}
    if opts.get("mode") == "reverify":
        return run_reverify(settings, repair_id, db, sandbox)
    claimed = db.update(
        "repairs",
        {"id": eq(repair_id), "status": eq("queued")},
        {"status": "running", "started_at": now_iso()},
    )
    if not claimed:
        return "skipped"  # redelivered / cancelled before start: never run twice
    row = claimed[0]
    queueing.heartbeat(settings, repair_id)
    stop = threading.Event()
    threading.Thread(target=_heartbeat, args=(settings, repair_id, stop), daemon=True).start()
    cache: dict[str, Any] = {"t": 0.0, "v": False}

    def cancelled() -> bool:
        if time.monotonic() - cache["t"] > 3:
            cache["t"] = time.monotonic()
            cur = db.select("repairs", {"id": eq(repair_id)}, columns="status")
            cache["v"] = not cur or cur[0]["status"] == "cancelled"
        return bool(cache["v"])

    try:
        f = db.select("findings", {"id": eq(row["finding_id"])})[0]
        scan = db.select("scans", {"id": eq(row["scan_id"])}, columns="report")
        decisions = (scan[0].get("report") or {}).get("validation_decisions", []) if scan else []
        validation = next((d for d in decisions if d.get("finding_id") == f["id"]), None)
        req = RepairRequest(
            finding=_finding_dict(f),
            validation=validation,
            evidence_excerpts=_excerpts(f),
            source=RepoSource(**row["source"]),
            app=AppSpec(**row["app_spec"]),
            attestation=bool(row.get("attestation")),
            security_change_approved=bool(row.get("security_change_approved")),
            allow_unvalidated=bool(opts.get("allow_unvalidated")),
            max_attempts=settings.repair_max_attempts,
        )
        req, _ = with_derived_repro(req)  # so the perf gate below sees a derived Lighthouse check; the engine records the note
        try:
            prov = provider or build_provider(settings)
        except LLMNotConfigured:
            prov = None

        def live(
            stages: list[dict[str, Any]],
        ) -> None:  # real progress, visible in the Repair Center while the run is still going
            db.update(
                "repairs",
                {"id": eq(repair_id), "status": eq("running")},
                {"report": {"live": True, "stages": json.loads(json.dumps(stages, default=str))}},
            )

        engine = RepairEngine(settings, prov, sandbox=sandbox, is_cancelled=cancelled, on_stage=live)
        gate = (
            get_gate().exclusive("repair+perf", settings.perf_gate_wait_seconds)
            if req.app.repro_perf
            else get_gate().shared("repair")
        )
        try:
            with gate:
                out = asyncio.run(engine.run(req, row.get("run_id") or repair_id))
        except GateBusy:
            db.update("repairs", {"id": eq(repair_id)}, {"status": "queued", "started_at": None})
            return "busy"
        persist_outcome(db, settings, row, f, out)
        return out.status.value
    except Exception as exc:  # noqa: BLE001 - recorded, never swallowed
        traceback.print_exc()
        db.update(
            "repairs",
            {"id": eq(repair_id), "status": "in.(running,queued)"},
            {
                "status": "failed",
                "reason": f"internal error: {type(exc).__name__}: {exc}"[:400],
                "finished_at": now_iso(),
            },
        )
        return "failed"
    finally:
        stop.set()


def persist_outcome(
    db: Supa, settings: Settings, row: dict[str, Any], finding: dict[str, Any], out: Any
) -> None:
    rep = out.report
    review = rep.get("review") or {}
    status = out.status.value
    if status == RepairStatus.CANCELLED.value:
        db.update("repairs", {"id": eq(row["id"])}, {"reason": "cancelled", "finished_at": now_iso()})
        return
    last = (rep.get("attempts") or [{}])[-1]
    diff = review.get("diff") or last.get("diff") or ""
    prop = last.get("proposal") or {}
    patch: dict[str, Any] = {
        "status": status,
        "reason": (rep.get("reason") or "")[:1000],
        "report": json.loads(json.dumps(rep, default=str)),
        "finished_at": now_iso(),
        "run_id": rep.get("run_id"),
        "diff": diff[:200_000],
        "root_cause": (review.get("root_cause") or prop.get("root_cause") or row["root_cause"])[:1200],
        "explanation": (review.get("explanation") or prop.get("explanation") or "")[:1500],
        "suggestion": _suggestion_text(rep),
    }
    if review:

        def _txt(v: Any) -> str:
            return v if isinstance(v, str) else json.dumps(v, indent=1, default=str)

        ws: Workspace | None = out.workspace
        patch.update(
            original_code=_txt(review.get("original_code"))[:100_000],
            modified_code=_txt(review.get("modified_code"))[:100_000],
            changed_files=list(review.get("changed_files") or []),
            base_branch=ws.base_branch if ws else None,
            base_commit=review.get("base_commit"),
            repair_branch=review.get("repair_branch"),
            patch_commit=review.get("patch_commit"),
            workspace_path=str(ws.root) if ws else None,
            target_branch=review.get("repair_branch"),
        )
    db.update("repairs", {"id": eq(row["id"])}, patch)
    # A7: the independent verification result, persisted for the Verification page (the last attempt that reached verification)
    for att in reversed(rep.get("attempts") or []):
        v = att.get("verification")
        if v:
            fixed = v.get("verdict") == "verified" and bool(v.get("original_failure_fixed"))
            notes = "; ".join(v.get("reasons") or []) or ("independent verification passed" if fixed else "")
            db.insert(
                "verification_runs",
                {
                    "owner_id": row["owner_id"],
                    "repair_id": row["id"],
                    "finding_id": finding["id"],
                    "scan_id": row["scan_id"],
                    "fixed": fixed,
                    "regressions_found": 0 if v.get("regression_ok") is not False else 1,
                    "notes": notes[:2000],
                    "verdict": v.get("verdict"),
                    "details": json.loads(
                        json.dumps(
                            {
                                k: v.get(k)
                                for k in (
                                    "baseline_reproduced",
                                    "original_failure_fixed",
                                    "build_ok",
                                    "baseline_tests",
                                    "patched_tests",
                                    "regression_ok",
                                    "probes_before",
                                    "probes_after",
                                    "warnings",
                                    "sandbox",
                                )
                            },
                            default=str,
                        )
                    ),
                },
            )
            break
    audit(
        db,
        row["owner_id"],
        "repair.finished",
        "repair",
        row["id"],
        {"status": status, "attempts": len(rep.get("attempts") or [])},
        actor="system",
    )


# ------------------------------------------------------------------------------------------------ decisions / publication
def _workspace(repair: dict[str, Any], *, need_root: bool) -> Workspace:
    src = RepoSource(**repair["source"])
    root = Path(repair["workspace_path"]) if repair.get("workspace_path") else None
    if need_root and (root is None or not root.exists()):
        raise HTTPException(
            status_code=410,
            detail="the temporary clone of this repair no longer exists on the worker (expired or cleaned); run the repair again",
        )
    original = Path(src.path).resolve() if src.kind == "local" and src.path else None
    return Workspace(
        root or Path("."),
        (repair.get("report") or {}).get("repository", {}).get("source", src.kind),
        src,
        repair.get("base_branch") or "",
        repair.get("base_commit") or "",
        repair["repair_branch"],
        original,
        [],
    )


def cleanup_workspace(settings: Settings, repair: dict[str, Any]) -> None:
    p = repair.get("workspace_path")
    if not p:
        return
    root = Path(p)
    base = Path(settings.repair_workspace_dir).resolve()
    if (
        root.exists() and base in root.resolve().parents
    ):  # only ever removes inside the configured workspace directory
        RepoManager(settings).cleanup(
            Workspace(root, "", RepoSource(kind="local", path="."), "", "", "", None, [])
        )


def cleanup_for_rows(settings: Settings, rows: list[dict[str, Any]]) -> None:
    for r in rows:
        try:
            cleanup_workspace(settings, r)
        except OSError:
            traceback.print_exc()


def publish_branch(s: Any, settings: Settings, user: Any, repair: dict[str, Any]) -> dict[str, Any]:
    if repair["status"] != "approved":
        raise HTTPException(
            status_code=409,
            detail=f"repair is '{repair['status']}': approve it first (only an approved, verified repair can be published)",
        )
    ws = _workspace(repair, need_root=True)
    try:
        pub = RepoManager(settings).publish_branch(ws)
    except GitError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    s.db.update("repairs", {"id": eq(repair["id"])}, {"status": "branch_published", "publication": pub})
    audit(
        s.db,
        user.id,
        "repair.publish_branch",
        "repair",
        repair["id"],
        pub | {"note": "a new branch only; AutoFix never merges or deploys"},
    )
    cleanup_workspace(settings, repair)
    return pub


def open_pull_request(
    s: Any, settings: Settings, user: Any, repair: dict[str, Any], finding_title: str
) -> dict[str, Any]:
    if repair["status"] != "branch_published":
        raise HTTPException(
            status_code=409, detail=f"repair is '{repair['status']}': publish the branch first"
        )
    if RepoSource(**repair["source"]).kind != "github":
        raise HTTPException(status_code=409, detail="pull requests exist only for GitHub repositories")
    ws = _workspace(repair, need_root=False)
    v = ((repair.get("report") or {}).get("review") or {}).get("verification") or {}
    body = (
        f"Automated repair proposed by AutoFix AI for finding `{repair['finding_id']}` (approved by {user.email}).\n\n**Root cause:** {repair.get('root_cause', '')}\n\n"
        f"**Independent verification:** {v.get('verdict')} (original failure fixed: {v.get('original_failure_fixed')}, regressions: {'none found' if v.get('regression_ok') else 'see report'}).\n\n"
        "Opened as a DRAFT. Review the diff; AutoFix never merges or deploys."
    )
    try:
        pr = RepoManager(settings).create_pull_request(ws, f"AutoFix: {finding_title[:120]}", body)
    except GitError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    s.db.update(
        "repairs",
        {"id": eq(repair["id"])},
        {
            "status": "pull_request_created",
            "publication": (repair.get("publication") or {}) | {"pull_request": pr},
        },
    )
    audit(s.db, user.id, "repair.pull_request", "repair", repair["id"], pr)
    return pr


# ------------------------------------------------------------------------------------------------ post-approval verification (Start Verification)
def start_reverify(s: Any, settings: Settings, user: Any, repair: dict[str, Any]) -> None:
    """Re-runs the full independent verification (clean baseline on the unmodified code, then build + original failure + tests + regression on the approved patch)."""
    if repair["status"] != "approved":
        raise HTTPException(
            status_code=409,
            detail=f"repair is '{repair['status']}': verification after approval needs an approved repair that has not been published yet",
        )
    rv = (repair.get("report") or {}).get("reverification") or {}
    if rv.get("state") in ("queued", "running"):
        raise HTTPException(status_code=409, detail="a verification is already running for this repair")
    ws = _workspace(repair, need_root=True)  # 410 when the temporary clone is gone
    if not (repair.get("patch_commit") and repair.get("base_commit")):
        raise HTTPException(status_code=409, detail="this repair has no recorded patch commit to verify")
    del ws
    rep = dict(repair.get("report") or {})
    rep["reverification"] = {"state": "queued", "queued_at": now_iso()}
    s.db.update("repairs", {"id": eq(repair["id"])}, {"report": rep})
    audit(
        s.db,
        user.id,
        "repair.verify_start",
        "repair",
        repair["id"],
        {"patch_commit": repair.get("patch_commit")},
    )
    queueing.enqueue_repair(settings, repair["id"], {"mode": "reverify"})


def _set_reverify(db: Supa, repair_id: str, value: dict[str, Any]) -> None:
    cur = db.select("repairs", {"id": eq(repair_id)}, columns="report")
    rep = dict((cur[0].get("report") if cur else None) or {})
    rep["reverification"] = value
    db.update("repairs", {"id": eq(repair_id)}, {"report": json.loads(json.dumps(rep, default=str))})


def run_reverify(settings: Settings, repair_id: str, db: Supa, sandbox: Any = None) -> str:
    """Worker side. The patch stays committed on the repair branch of the temporary clone; the clean baseline is taken from the recorded base commit."""
    import subprocess

    from app.agents.verification_agent.verifier import VerificationAgent, derive_http_repro

    row = db.select("repairs", {"id": eq(repair_id)})[0]
    if row["status"] != "approved":
        return "skipped"
    started = now_iso()
    _set_reverify(db, repair_id, {"state": "running", "started_at": started})
    root = Path(row["workspace_path"]) if row.get("workspace_path") else None
    try:
        if root is None or not root.exists():
            raise RuntimeError("the temporary clone no longer exists on the worker")
        f = db.select("findings", {"id": eq(row["finding_id"])})[0]
        app, _ = derive_app_spec(
            _finding_dict(f), AppSpec(**row["app_spec"]), security_change_approved=bool(row.get("security_change_approved"))
        )
        sb = sandbox or select_sandbox(settings, Path(settings.repair_workspace_dir) / "_npm_cache")
        from app.hci.remeasure import make_ui_measure

        sec_measure = perf_measure = None
        if app.repro_sec:
            from app.appsec.remeasure import make_sec_measure

            sec_measure = make_sec_measure()
        if app.repro_perf:
            from app.perf.remeasure import make_perf_measure

            perf_measure = make_perf_measure(settings)
        verifier = VerificationAgent(
            sb,
            app,
            list(app.repro_http) or derive_http_repro(_finding_dict(f)),
            ui_measure=make_ui_measure(),
            sec_measure=sec_measure,
            perf_measure=perf_measure,
        )
        ws = _workspace(row, need_root=True)
        allowed = set(row.get("changed_files") or [])

        def git(*a: str) -> None:
            subprocess.run(["git", *a], cwd=str(root), capture_output=True, text=True, check=True, timeout=60)

        git("checkout", "--force", "--detach", row["base_commit"])
        base = verifier.baseline(ws)  # independent clean baseline
        git("checkout", "--force", "--detach", row["patch_commit"])
        git(
            "reset", "--soft", row["base_commit"]
        )  # detached HEAD only: the repair branch keeps pointing at the patch commit
        out: dict[str, Any]
        try:
            if not base.ok:
                out = {
                    "state": "done",
                    "started_at": started,
                    "finished_at": now_iso(),
                    "verification": None,
                    "final": final_status(None, "uncertain"),
                    "reasons": [
                        "the original failure could not be reproduced on the unmodified code: "
                        + "; ".join(base.reasons)
                    ],
                }
            else:
                v = verifier.verify(ws, base, sb.describe(), allowed).model_dump()
                out = {
                    "state": "done",
                    "started_at": started,
                    "finished_at": now_iso(),
                    "verification": json.loads(json.dumps(v, default=str)),
                    "final": final_status(v, "awaiting_approval"),
                }
                db.insert(
                    "verification_runs",
                    {
                        "owner_id": row["owner_id"],
                        "repair_id": repair_id,
                        "finding_id": f["id"],
                        "scan_id": row["scan_id"],
                        "fixed": bool(v.get("original_failure_fixed")),
                        "regressions_found": 0 if v.get("regression_ok") is not False else 1,
                        "notes": ("; ".join(v.get("reasons") or []) or "post-approval verification")[:2000],
                        "verdict": v.get("verdict"),
                        "details": {
                            "kind": "post_approval",
                            "final_status": out["final"]["status"],
                            "build_ok": v.get("build_ok"),
                            "baseline_tests": v.get("baseline_tests"),
                            "patched_tests": v.get("patched_tests"),
                            "probes_before": v.get("probes_before"),
                            "probes_after": v.get("probes_after"),
                            "warnings": v.get("warnings"),
                        },
                    },
                )
        finally:
            git(
                "checkout", "--force", row["repair_branch"]
            )  # leave the clone on the repair branch exactly as it was
        _set_reverify(db, repair_id, out)
        audit(
            db,
            row["owner_id"],
            "repair.verify_finished",
            "repair",
            repair_id,
            {"final": out["final"]["status"]},
            actor="system",
        )
        return out["final"]["status"]
    except Exception as exc:  # noqa: BLE001 - recorded, never swallowed
        traceback.print_exc()
        _set_reverify(
            db,
            repair_id,
            {
                "state": "done",
                "started_at": started,
                "finished_at": now_iso(),
                "verification": None,
                "final": {"status": "blocked", "reasons": [f"{type(exc).__name__}: {exc}"[:300]]},
            },
        )
        return "blocked"


def discard_repair(s: Any, settings: Settings, user: Any, repair: dict[str, Any]) -> None:
    """Rollback of an unpublished repair: deletes the temporary clone. The user's repository was never modified; a published branch is NOT deleted here."""
    if repair["status"] not in ("awaiting_approval", "approved"):
        raise HTTPException(
            status_code=409,
            detail=f"repair is '{repair['status']}': only an unpublished patch can be discarded (a published branch must be deleted by the repository owner)",
        )
    cleanup_workspace(settings, repair)
    s.db.update(
        "repairs",
        {"id": eq(repair["id"])},
        {
            "status": "rejected",
            "approved_by_developer": False,
            "workspace_path": None,
            "reason": "discarded by the developer; the temporary clone was deleted",
            "decided_at": now_iso(),
        },
    )
    audit(s.db, user.id, "repair.discard", "repair", repair["id"], {"note": "no repository was modified"})
