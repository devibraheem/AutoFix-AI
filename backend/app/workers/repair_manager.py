"""In-process manager for repair runs + the developer-approval state machine.

Flow: queued -> running -> awaiting_approval --approve--> approved --publish--> branch_published --pr--> pull_request_created
                       \\-> failed | uncertain | manual_review_required | suggestions_only | ineligible | cancelled
`reject` discards the workspace. No state leads to a merge or a deployment.
"""

from __future__ import annotations

import asyncio
import threading
import traceback
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from app.config.settings import Settings
from app.llm import LLMProvider
from app.repair import RepairEngine, RepairRequest, RepairStatus, write_report
from app.tools.repo_workspace import GitError, RepoManager, Workspace
from app.tools.sandbox import Sandbox
from app.workers.workload_gate import get_gate


def _iso() -> str:
    return datetime.now(UTC).isoformat()


class StateError(RuntimeError):
    pass


@dataclass
class RepairRecord:
    run_id: str
    finding_id: str
    created_at: str = field(default_factory=_iso)
    status: str = RepairStatus.QUEUED.value
    reason: str | None = None
    error: str | None = None
    finished_at: str | None = None
    report: dict[str, Any] = field(default_factory=dict)
    report_path: Path | None = None
    workspace: Workspace | None = None
    cancel_event: threading.Event = field(default_factory=threading.Event)
    approved_by: str | None = None
    publication: dict[str, Any] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)


class RepairManager:
    def __init__(
        self, settings: Settings, provider: LLMProvider | None = None, sandbox: Sandbox | None = None
    ) -> None:
        self.settings, self._provider, self._sandbox = settings, provider, sandbox
        self.runs: dict[str, RepairRecord] = {}
        self.repos = RepoManager(settings)
        self._sem = threading.BoundedSemaphore(max(1, settings.max_concurrent_scans))

    def create(self, req: RepairRequest, provider: LLMProvider | None) -> RepairRecord:
        rec = RepairRecord(run_id=str(uuid4()), finding_id=str(req.finding.get("finding_id", "")))
        self.runs[rec.run_id] = rec
        threading.Thread(
            target=self._main, args=(rec, req, provider), daemon=True, name=f"repair-{rec.run_id[:8]}"
        ).start()
        return rec

    def get(self, run_id: str) -> RepairRecord | None:
        return self.runs.get(run_id)

    def cancel(self, run_id: str) -> RepairRecord | None:
        rec = self.runs.get(run_id)
        if rec and rec.status in (RepairStatus.QUEUED.value, RepairStatus.RUNNING.value):
            rec.cancel_event.set()
        return rec

    def _main(self, rec: RepairRecord, req: RepairRequest, provider: LLMProvider | None) -> None:
        while not self._sem.acquire(timeout=0.5):
            if rec.cancel_event.is_set():
                rec.status, rec.finished_at = RepairStatus.CANCELLED.value, _iso()
                return
        try:
            rec.status = RepairStatus.RUNNING.value
            engine = RepairEngine(
                self.settings, provider, sandbox=self._sandbox, is_cancelled=rec.cancel_event.is_set
            )
            # a repair whose verification measures performance needs the machine to itself (no other AutoFix workload may disturb Lighthouse)
            ctx = (
                get_gate().exclusive("repair+perf", self.settings.perf_gate_wait_seconds)
                if req.app.repro_perf
                else get_gate().shared("repair")
            )
            with ctx:
                out = asyncio.run(engine.run(req, rec.run_id))
            rec.report, rec.workspace, rec.reason = out.report, out.workspace, out.report.get("reason")
            rec.report_path = write_report(self.settings, out.report)
            rec.status = out.status.value
        except Exception as exc:  # noqa: BLE001 - surfaced to the caller, never swallowed silently
            rec.status, rec.error = RepairStatus.FAILED.value, f"{type(exc).__name__}: {exc}"[:300]
            traceback.print_exc()
        finally:
            rec.finished_at = _iso()
            self._sem.release()

    # ------------------------------------------------------------------ developer decisions
    def _require(self, rec: RepairRecord, *allowed: RepairStatus) -> None:
        if rec.status not in {a.value for a in allowed}:
            raise StateError(f"run is '{rec.status}', expected one of {[a.value for a in allowed]}")

    def approve(self, run_id: str, approver: str) -> RepairRecord:
        rec = self.runs[run_id]
        with rec.lock:
            self._require(rec, RepairStatus.AWAITING_APPROVAL)
            rec.status, rec.approved_by = RepairStatus.APPROVED.value, approver[:80]
        return rec

    def reject(self, run_id: str) -> RepairRecord:
        rec = self.runs[run_id]
        with rec.lock:
            self._require(rec, RepairStatus.AWAITING_APPROVAL, RepairStatus.APPROVED)
            if rec.workspace:
                self.repos.cleanup(rec.workspace)
                rec.workspace = None
            rec.status = RepairStatus.REJECTED.value
        return rec

    def publish_branch(self, run_id: str) -> RepairRecord:
        rec = self.runs[run_id]
        with rec.lock:
            self._require(rec, RepairStatus.APPROVED)
            assert rec.workspace is not None
            try:
                rec.publication = self.repos.publish_branch(rec.workspace)
            except GitError as exc:
                raise StateError(str(exc)) from exc
            rec.status = RepairStatus.BRANCH_PUBLISHED.value
        return rec

    def create_pull_request(self, run_id: str) -> RepairRecord:
        rec = self.runs[run_id]
        with rec.lock:
            self._require(rec, RepairStatus.BRANCH_PUBLISHED)
            assert rec.workspace is not None
            rev = rec.report.get("review", {})
            body = (
                f"Automated repair proposed by AutoFix AI for finding `{rec.finding_id}` "
                f"(approved by {rec.approved_by}).\n\n"
                f"**Root cause:** {rev.get('root_cause', '')}\n\n**Independent verification:** "
                f"{rev.get('verification', {}).get('verdict')} (reproduction fixed, existing tests and probes unchanged).\n\n"
                "Opened as a DRAFT. Review the diff; this tool never merges or deploys."
            )
            title = f"AutoFix: {rec.report.get('finding', {}).get('title', 'repair')[:120]}"
            try:
                rec.publication |= {
                    "pull_request": self.repos.create_pull_request(rec.workspace, title, body)
                }
            except GitError as exc:
                raise StateError(str(exc)) from exc
            rec.status = RepairStatus.PR_CREATED.value
        return rec


_manager: RepairManager | None = None


def get_repair_manager(settings: Settings) -> RepairManager:
    global _manager
    if _manager is None:
        _manager = RepairManager(settings)
    return _manager


def reset_repair_manager() -> None:
    global _manager
    _manager = None
