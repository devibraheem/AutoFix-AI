"""Repair engine: eligibility -> authorized clone -> localization -> independent baseline (A7) -> up to 3
propose/apply/verify attempts (A6/A7) -> developer review package. Nothing is merged, pushed or deployed here."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from app.agents.repair_agent.proposer import propose
from app.agents.verification_agent.verifier import VerificationAgent, derive_http_repro
from app.config.settings import Settings
from app.evidence.redaction import Redactor
from app.llm import LLMConfig, LLMError, LLMProvider, ManagedLLM
from app.orchestrator.sanitize import sanitize_untrusted
from app.repair.derive import with_derived_repro
from app.repair.localize import localize
from app.repair.models import (
    AttemptRecord,
    RepairRequest,
    RepairStatus,
    Verdict,
)
from app.repair.patching import apply_proposal
from app.repair.review import StageLog, final_status, review_patch
from app.repair.suggest import suggest
from app.tools.repo_workspace import GitError, RepoManager, RepoNotAuthorized, Workspace
from app.tools.sandbox import Sandbox, SandboxUnavailable, select_sandbox

LIMITATIONS = [
    "Supported: JavaScript/TypeScript React and Node.js/Express projects; Android/React Native/Expo repair is not part of this phase.",
    "Static patch guards are heuristics; behavioural verification only covers the reproduction, existing tests and declared probes.",
    "A verified patch is a candidate: it needs developer review. Nothing is merged or deployed automatically.",
]


def _iso() -> str:
    return datetime.now(UTC).isoformat()


class RepairOutcome:
    def __init__(self) -> None:
        self.status: RepairStatus = RepairStatus.RUNNING
        self.report: dict[str, Any] = {}
        self.workspace: Workspace | None = None
        self.patch_commit: str | None = None


class RepairEngine:
    def __init__(
        self,
        settings: Settings,
        provider: LLMProvider | None = None,
        *,
        sandbox: Sandbox | None = None,
        is_cancelled: Callable[[], bool] = lambda: False,
        llm_config: LLMConfig | None = None,
        on_stage: Callable[[list[dict[str, Any]]], None] | None = None,
    ) -> None:
        self.on_stage = on_stage
        self._stages = StageLog()
        self.s, self.provider, self._sandbox = settings, provider, sandbox
        self.is_cancelled = is_cancelled
        self.llm_config = llm_config or LLMConfig.from_settings(settings)
        self.repos = RepoManager(settings)

    # ---------------------------------------------------------------- eligibility
    @staticmethod
    def eligibility(req: RepairRequest) -> tuple[bool, str]:
        f = req.finding
        if not f.get("finding_id"):
            return False, "finding has no finding_id"
        if f.get("repair_eligible") is True:
            return True, "finding is repair_eligible (set by the independent AIBV validation)"
        if req.allow_unvalidated:
            return True, "OPERATOR OVERRIDE: finding not confirmed by AIBV; verification is the only gate"
        return False, (
            "finding is not repair_eligible: AIBV has not confirmed it as a defect with a reproduced, "
            f"persistent, healthy-environment failure (validation_status={f.get('validation_status')})"
        )

    # ---------------------------------------------------------------- main
    async def run(self, req: RepairRequest, run_id: str | None = None) -> RepairOutcome:
        run_id = run_id or str(uuid4())
        t0 = time.monotonic()
        out = RepairOutcome()
        req, derivation = with_derived_repro(req)  # A2/A3/A4 re-measurement built from the finding when the operator gave none
        f = req.finding
        redactor = Redactor()
        llm = (
            ManagedLLM(self.provider, self.llm_config, is_cancelled=self.is_cancelled)
            if self.provider
            else None
        )
        evidence = [sanitize_untrusted(e, 1500, redactor)[0] for e in req.evidence_excerpts]
        rep: dict[str, Any] = {
            "run_id": run_id,
            "started_at": _iso(),
            "finding": redactor.obj(f),
            "validation": req.validation,
            "evidence_excerpts_sanitized": evidence,
            "attempts": [],
            "limitations": LIMITATIONS,
            "automatic_merge_or_deploy": "never performed",
            "repair_attempt_limit": req.max_attempts,
            "reproduction_derivation": derivation,
        }
        out.report = rep
        stages = StageLog(self.on_stage)
        self._stages = stages
        rep["stages"] = stages.items

        def done(status: RepairStatus, reason: str) -> RepairOutcome:
            out.status = status
            rep["attempts"] = [a.model_dump() if hasattr(a, "model_dump") else a for a in rep["attempts"]]
            stages.fail_running(reason)
            last_v = next(
                (
                    a["verification"]
                    for a in reversed(rep["attempts"])
                    if isinstance(a, dict) and a.get("verification")
                ),
                None,
            )
            rep["final"] = final_status(last_v, status.value)
            rep.update(
                status=status.value,
                reason=reason,
                finished_at=_iso(),
                seconds=round(time.monotonic() - t0, 2),
                llm_usage=llm.usage_summary(self.s.llm_price_input_per_mtok, self.s.llm_price_output_per_mtok)
                if llm
                else None,
            )
            return out

        stages.start(
            "eligibility",
            "Repair Orchestrator",
            "checking AIBV validation, repair eligibility and authorisation",
        )
        ok, why = self.eligibility(req)
        rep["eligibility"] = {"eligible": ok, "reason": why}
        stages.end("eligibility", "done" if ok else "failed", why)
        if not ok:
            rep["suggested_fixes"] = await suggest(f, evidence, None, redactor)
            return done(RepairStatus.INELIGIBLE, why)
        if f.get("category") == "security" and not req.security_change_approved:
            rep["suggested_fixes"] = await suggest(f, evidence, None, redactor)
            return done(
                RepairStatus.INELIGIBLE,
                "security-sensitive change: additional developer approval "
                "(security_change_approved=true) is required before any code is changed",
            )
        if req.source is None:
            rep["suggested_fixes"] = await suggest(f, evidence, llm, redactor)
            return done(RepairStatus.SUGGESTIONS_ONLY, "no source repository was provided: suggestions only")
        if not req.attestation:
            return done(
                RepairStatus.INELIGIBLE,
                "attestation=true is required: you must be authorized to modify this repository",
            )

        try:
            ws = self.repos.open(req.source, str(f["finding_id"]), run_id)
        except RepoNotAuthorized as exc:
            return done(RepairStatus.INELIGIBLE, f"repository not authorized: {exc}")
        except (GitError, OSError) as exc:
            return done(RepairStatus.FAILED, f"could not prepare the workspace: {exc}")
        out.workspace = ws
        rep["repository"] = ws.info() | {"notes": ws.notes}

        keep = False
        try:
            result = await self._with_workspace(req, ws, llm, evidence, redactor, rep, done)
            keep = result.status == RepairStatus.AWAITING_APPROVAL
            out.patch_commit = out.patch_commit or rep.get("patch_commit")
            return result
        finally:
            if not keep:
                self.repos.cleanup(ws)
                out.workspace = None

    async def _with_workspace(self, req, ws, llm, evidence, redactor, rep, done) -> RepairOutcome:  # noqa: ANN001
        f = req.finding
        st = self._stages
        st.start("code_analysis", "Code Analysis", "locating the faulty source files")
        loc = localize(ws.root, f, evidence)
        st.end(
            "code_analysis",
            "done" if loc.reliable else "failed",
            loc.note if not loc.reliable else f"{loc.framework}: {', '.join(loc.top_files(3))}",
        )
        rep["localization"] = {
            "framework": loc.framework,
            "reliable": loc.reliable,
            "note": loc.note,
            "candidates": [{"path": c.path, "score": c.score, "reasons": c.reasons} for c in loc.candidates],
        }
        if not loc.reliable:
            rep["suggested_fixes"] = await suggest(f, evidence, None, redactor)
            return done(
                RepairStatus.MANUAL_REVIEW,
                f"code localization is unreliable: {loc.note}. Manual review requested.",
            )
        allowed = set(loc.top_files(3))
        rep["editable_files"] = sorted(allowed)
        if llm is None:
            rep["suggested_fixes"] = await suggest(f, evidence, None, redactor)
            return done(RepairStatus.SUGGESTIONS_ONLY, "no LLM provider configured: cannot generate a patch")

        try:
            sandbox = self._sandbox or select_sandbox(
                self.s, Path(self.s.repair_workspace_dir) / "_npm_cache"
            )
        except SandboxUnavailable as exc:
            return done(RepairStatus.UNCERTAIN, f"no safe sandbox to verify a repair: {exc}")
        rep["sandbox"] = sandbox.describe()

        repro = list(req.app.repro_http) or derive_http_repro(f)
        rep["reproduction_used"] = {
            "http": [c.model_dump() for c in repro],
            "overlay_test": bool(req.app.repro_test_command),
            "ui_checks": [c.model_dump() for c in req.app.repro_ui],
            "security_checks": [c.model_dump() for c in req.app.repro_sec],
            "performance_checks": [c.model_dump() for c in req.app.repro_perf],
            "derived_from_finding": not req.app.repro_http and bool(repro),
        }
        from app.hci.remeasure import make_ui_measure  # lazy: pulls in Playwright only when needed

        sec_measure = None
        if req.app.repro_sec:
            from app.appsec.remeasure import make_sec_measure  # lazy

            sec_measure = make_sec_measure()
        perf_measure = None
        if req.app.repro_perf:
            from app.perf.remeasure import make_perf_measure  # lazy

            perf_measure = make_perf_measure(self.s)
        verifier = VerificationAgent(
            sandbox,
            req.app,
            repro,
            ui_measure=make_ui_measure(),
            sec_measure=sec_measure,
            perf_measure=perf_measure,
        )
        if self.is_cancelled():
            return done(RepairStatus.CANCELLED, "cancelled")
        st.start(
            "baseline", "Verification", "building and reproducing the original failure on the UNMODIFIED code"
        )
        base = await asyncio.to_thread(verifier.baseline, ws)
        st.end(
            "baseline",
            "done" if base.ok else "failed",
            "original failure reproduced twice on unmodified code"
            if base.ok
            else "; ".join(base.reasons)[:300],
        )
        rep["baseline"] = {
            "ok": base.ok,
            "reproduced": base.reproduced,
            "reasons": base.reasons,
            "warnings": base.warnings,
            "tests": base.tests.model_dump() if base.tests else None,
            "probes": [p.model_dump() for p in base.probes],
            "commands": [c.model_dump() for c in base.commands],
        }
        if not base.ok:
            rep["suggested_fixes"] = await suggest(f, evidence, None, redactor)
            return done(
                RepairStatus.UNCERTAIN,
                "original failure could not be independently reproduced/verified: " + "; ".join(base.reasons),
            )

        previous: list[str] = []
        for n in range(1, req.max_attempts + 1):
            if self.is_cancelled():
                self.repos.rollback(ws)
                return done(RepairStatus.CANCELLED, "cancelled")
            att = AttemptRecord(attempt=n, outcome="llm_error")
            rep["attempts"].append(att)  # replaced by dicts at the end
            st.start(
                f"patch_generation#{n}",
                "Root Cause + Patch Generation",
                f"attempt {n}: asking the model for a minimal patch",
            )
            try:
                proposal, stats = await propose(
                    llm, f, evidence, req.validation, ws.root, loc.top_files(3), previous, redactor
                )
                rep["prompt_sanitization"] = stats
            except LLMError as exc:
                att.feedback_to_repair_agent = f"{type(exc).__name__}: {exc}"[:300]
                st.end(f"patch_generation#{n}", "failed", att.feedback_to_repair_agent)
                rep["attempts"] = [a.model_dump() for a in rep["attempts"]]
                rep["suggested_fixes"] = await suggest(f, evidence, None, redactor)
                return done(
                    RepairStatus.FAILED,
                    f"repair model unavailable or invalid: {att.feedback_to_repair_agent}",
                )
            att.proposal = proposal
            if proposal.needs_manual_review or not proposal.edits:
                att.outcome = "manual_review"
                st.end(
                    f"patch_generation#{n}",
                    "failed",
                    "model asked for manual review: "
                    + (proposal.manual_review_reason or "no confident patch")[:200],
                )
                rep["attempts"] = [a.model_dump() for a in rep["attempts"]]
                rep["suggested_fixes"] = await suggest(f, evidence, None, redactor)
                return done(
                    RepairStatus.MANUAL_REVIEW,
                    "repair model asked for manual review: "
                    + (proposal.manual_review_reason or "no confident patch"),
                )

            st.end(
                f"patch_generation#{n}", "done", f"{len(proposal.edits)} edit(s): {proposal.root_cause[:160]}"
            )
            st.start(
                f"patch_guard#{n}",
                "Patch Guard (static policy)",
                "validating paths, tests, forbidden constructs; applying in the temporary clone",
            )
            patch = apply_proposal(
                ws.root,
                proposal,
                allowed,
                security_mode=f.get("category") == "security",
                perf_mode=f.get("category") == "performance",
            )
            st.end(
                f"patch_guard#{n}",
                "done" if patch.ok else "failed",
                "applied" if patch.ok else "; ".join(patch.violations)[:300],
            )
            if not patch.ok:
                att.outcome, att.patch_violations = "rejected_patch", patch.violations
                att.feedback_to_repair_agent = "Your patch was rejected before it was applied: " + "; ".join(
                    patch.violations
                )
                previous.append(att.feedback_to_repair_agent)
                self.repos.rollback(ws)
                att.rolled_back = True
                continue
            att.diff = self.repos.worktree_diff(ws) or patch.diff
            pr: dict[str, Any] | None = None
            if self.s.repair_patch_review:
                st.start(f"patch_review#{n}", "Patch Review", "independent model review of the exact diff")
                pr = await review_patch(llm, f, evidence, att.diff, redactor)
                st.end(
                    f"patch_review#{n}",
                    "done" if pr["state"] == "reviewed" else "skipped",
                    (
                        f"verdict {pr['verdict']}"
                        if pr["state"] == "reviewed"
                        else "reviewer unavailable: " + pr.get("reason", "")
                    ),
                )
                rep["patch_review"] = pr
                if pr["state"] == "reviewed" and pr["verdict"] == "blocking":
                    att.outcome, att.patch_violations = (
                        "rejected_patch",
                        ["patch review: " + (pr.get("notes") or "blocking concern")[:300]]
                        + list(pr.get("side_effects") or [])[:3],
                    )
                    att.feedback_to_repair_agent = (
                        "The independent Patch Review rejected your patch: " + "; ".join(att.patch_violations)
                    )
                    previous.append(att.feedback_to_repair_agent)
                    self.repos.rollback(ws)
                    att.rolled_back = True
                    continue
            st.start(
                f"build_and_verification#{n}",
                "Web Build + Verification + Regression",
                "build, original-failure re-check, existing tests, regression probes",
            )
            vrep = await asyncio.to_thread(verifier.verify, ws, base, sandbox.describe(), allowed)
            st.end(
                f"build_and_verification#{n}",
                "done" if vrep.verdict == Verdict.VERIFIED else "failed",
                "verified" if vrep.verdict == Verdict.VERIFIED else "; ".join(vrep.reasons)[:300],
            )
            att.verification = vrep
            if vrep.verdict == Verdict.VERIFIED:
                att.outcome = "verified"
                commit = self.repos.commit(
                    ws,
                    f"autofix: {f.get('title', 'repair')[:60]}\n\nfinding {f['finding_id']}\n"
                    f"root cause: {proposal.root_cause[:300]}",
                )
                rep["patch_commit"] = commit
                rep["attempts"] = [a.model_dump() for a in rep["attempts"]]
                rep["review"] = {
                    "root_cause": proposal.root_cause,
                    "explanation": proposal.explanation,
                    "diff": att.diff,
                    "original_code": patch.before,
                    "modified_code": patch.after,
                    "changed_files": patch.changed_files,
                    "base_commit": ws.base_commit,
                    "repair_branch": ws.repair_branch,
                    "patch_commit": commit,
                    "verification": vrep.model_dump(),
                    "patch_review": pr,
                    "evidence_excerpts": evidence,
                    "evidence_ids": f.get("evidence_ids", []),
                }
                return done(
                    RepairStatus.AWAITING_APPROVAL,
                    "patch verified independently; waiting for developer approval",
                )
            att.outcome = "verification_failed"
            att.feedback_to_repair_agent = (
                "Independent verification FAILED for your patch: "
                + "; ".join(vrep.reasons)
                + "\nThe patch was rolled back. Diff that failed:\n"
                + att.diff[:1500]
            )
            previous.append(att.feedback_to_repair_agent)
            self.repos.rollback(ws)
            att.rolled_back = True

        rep["attempts"] = [a.model_dump() for a in rep["attempts"]]
        rep["suggested_fixes"] = await suggest(f, evidence, None, redactor)
        return done(
            RepairStatus.FAILED,
            f"no verified patch within {req.max_attempts} attempts; all changes were rolled back",
        )


def write_report(settings: Settings, rep: dict[str, Any]) -> Path:
    d = Path(settings.reports_dir)
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"repair_{rep['run_id']}.json"
    p.write_text(json.dumps(rep, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    return p
