"""In-process scan manager (Phase 2). Each scan runs in its own thread with its own event loop,
which isolates the browser from the API process. Celery/Redis replaces this in a later phase.
Scan state is in memory and lost on restart; reports and evidence persist on disk.
"""

from __future__ import annotations

import asyncio
import json
import threading
import traceback
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.agents.functional_agent import FunctionalAgent
from app.config.settings import Settings
from app.evidence.store import EvidenceStore
from app.schemas import AgentStatus, Platform, ScanContext, ScanRequest, ScanStatus
from app.schemas.models import new_id
from app.schemas.web_scan import ScanStatusResponse, WebScanCreate
from app.security.target_guard import CheckedTarget, TargetPolicy, check_url
from app.tools.exploration import ExplorationState
from app.workers.workload_gate import get_gate

LIMITATIONS = [
    "All findings are SUSPECTED defects from browser observations; none are validated (AIBV is a later phase).",
    "Only same-origin pages are explored; external links are counted but not visited.",
    "Non-GET requests are blocked during exploration; forms/buttons that look destructive are never used.",
    "Screenshots mask password/hidden inputs, but visual content cannot be redacted pixel-by-pixel.",
    "DNS rebinding between the guard check and Chromium's own lookup is narrowed, not eliminated; use network isolation in production.",
]


def _iso() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class ScanRecord:
    scan_id: str
    options: WebScanCreate | None  # dropped after the scan so credentials do not linger
    target_url: str
    created_at: str = field(default_factory=_iso)
    started_at: str | None = None
    finished_at: str | None = None
    status: ScanStatus = ScanStatus.QUEUED
    cancel_event: threading.Event = field(default_factory=threading.Event)
    progress: dict[str, Any] = field(default_factory=dict)
    stop_reason: str | None = None
    error: str | None = None
    finding_count: int | None = None
    report_path: Path | None = None


class ScanManager:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.store = EvidenceStore(settings.evidence_dir)
        self.reports_dir = Path(settings.reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.scans: dict[str, ScanRecord] = {}
        self._sem = threading.BoundedSemaphore(max(1, settings.max_concurrent_scans))
        self._lock = threading.Lock()

    def policy(self) -> TargetPolicy:
        return TargetPolicy.from_settings(self.settings)

    def validate_target(self, url: str) -> CheckedTarget:
        return check_url(url, self.policy())  # raises TargetNotAllowed

    def create(self, options: WebScanCreate) -> ScanRecord:
        scan_id = new_id()
        rec = ScanRecord(scan_id=scan_id, options=options, target_url=options.target_url)
        with self._lock:
            self.scans[scan_id] = rec
        threading.Thread(
            target=self._thread_main, args=(rec,), name=f"scan-{scan_id[:8]}", daemon=True
        ).start()
        return rec

    def get(self, scan_id: str) -> ScanRecord | None:
        return self.scans.get(scan_id)

    def cancel(self, scan_id: str) -> ScanRecord | None:
        rec = self.scans.get(scan_id)
        if rec and rec.status in (ScanStatus.QUEUED, ScanStatus.RUNNING):
            rec.cancel_event.set()
        return rec

    def status(self, rec: ScanRecord) -> ScanStatusResponse:
        return ScanStatusResponse(
            scan_id=rec.scan_id,
            status=rec.status,
            target_url=rec.target_url,
            created_at=rec.created_at,
            started_at=rec.started_at,
            finished_at=rec.finished_at,
            progress=rec.progress,
            stop_reason=rec.stop_reason,
            error=rec.error,
            finding_count=rec.finding_count,
        )

    # ------------------------------------------------------------------ worker thread
    def _thread_main(self, rec: ScanRecord) -> None:
        while not self._sem.acquire(timeout=0.5):
            if rec.cancel_event.is_set():
                self._finish_cancelled_before_start(rec)
                return
        try:
            if rec.cancel_event.is_set():
                self._finish_cancelled_before_start(rec)
                return
            with get_gate().shared("a1_functional"):
                asyncio.run(self._run(rec))
        except Exception as exc:  # last resort: never leave a scan stuck in RUNNING
            rec.status, rec.error = ScanStatus.FAILED, f"{type(exc).__name__}: {exc}"
            rec.finished_at = _iso()
            traceback.print_exc()
            try:
                self._write_report(rec, rec.options, [], None)  # a failed scan still gets a (honest) report
            except Exception:
                traceback.print_exc()
        finally:
            rec.options = None
            self._sem.release()

    def _finish_cancelled_before_start(self, rec: ScanRecord) -> None:
        rec.status, rec.stop_reason, rec.finished_at = ScanStatus.CANCELLED, "cancelled", _iso()
        rec.options = None
        self._write_report(rec, None, [], None)

    async def _run(self, rec: ScanRecord) -> None:
        opts = rec.options
        assert opts is not None
        rec.status, rec.started_at = ScanStatus.RUNNING, _iso()

        def on_progress(st: ExplorationState) -> None:
            rec.progress = {
                "pages_visited": len(st.pages_visited),
                "actions": len(st.actions),
                "skipped": len(st.skipped),
                "blocked_requests": len(st.blocked_requests),
            }

        request = ScanRequest(
            platform=Platform.WEB,
            target_url=opts.target_url,
            project_id=opts.project_id or "unlinked",
            authorization_id=opts.authorization_id or "unlinked",
        )
        ctx = ScanContext(scan_id=rec.scan_id, request=request, status=ScanStatus.RUNNING)
        agent = FunctionalAgent(
            options=opts,
            policy=self.policy(),
            store=self.store,
            is_cancelled=rec.cancel_event.is_set,
            on_progress=on_progress,
        )
        result = await agent.run(ctx)
        eng = agent.engine
        rec.stop_reason = eng.state.stop_reason if eng else None
        if result.status == AgentStatus.FAILED:
            rec.status, rec.error = ScanStatus.FAILED, result.error
        elif rec.cancel_event.is_set() or rec.stop_reason == "cancelled":
            rec.status = ScanStatus.CANCELLED
        else:
            rec.status = ScanStatus.COMPLETED
        rec.finding_count = len(result.findings)
        rec.finished_at = _iso()
        self._write_report(rec, opts, result.findings, eng, result)

    # ------------------------------------------------------------------ report
    def _write_report(self, rec: ScanRecord, opts, findings, eng, result=None) -> None:  # noqa: ANN001
        st = eng.state if eng else None
        report = {
            "report_version": 1,
            "scan_id": rec.scan_id,
            "status": rec.status.value,
            "stop_reason": rec.stop_reason,
            "error": rec.error,
            "target_url": rec.target_url,
            "created_at": rec.created_at,
            "started_at": rec.started_at,
            "finished_at": rec.finished_at,
            "configuration": None
            if opts is None
            else {
                "limits": opts.limits.model_dump(),
                "scenario_count": len(opts.scenarios),
                "test_account_used": opts.test_account is not None,  # credentials are never stored
                "allow_mutating_requests": opts.allow_mutating_requests,
                "expected_behavior": opts.expected_behavior,
            },
            "environment": eng.environment if eng else {},
            "summary": {
                "pages_visited": len(st.pages_visited) if st else 0,
                "actions": len(st.actions) if st else 0,
                "skipped_unsafe": len(st.skipped) if st else 0,
                "blocked_requests": len(st.blocked_requests) if st else 0,
                "external_links_not_visited": len(st.external_links) if st else 0,
                "findings": len(findings),
                "counters": eng.collector.counters if eng else {},
            },
            "findings": [json.loads(f.model_dump_json()) for f in findings],
            "pages": st.pages_visited if st else [],
            "action_history": [a.__dict__ for a in st.actions] if st else [],
            "skipped_actions": st.skipped if st else [],
            "blocked_requests": st.blocked_requests if st else [],
            "external_links": sorted(st.external_links) if st else [],
            "scenario_results": st.scenario_results if st else [],
            "evidence": [json.loads(e.model_dump_json()) for e in self.store.list(rec.scan_id)],
            "limitations": LIMITATIONS,
        }
        path = self.reports_dir / f"{rec.scan_id}.json"
        path.write_text(json.dumps(report, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        rec.report_path = path


_manager: ScanManager | None = None


def get_manager(settings: Settings) -> ScanManager:
    global _manager
    if _manager is None:
        _manager = ScanManager(settings)
    return _manager


def reset_manager() -> None:
    global _manager
    _manager = None
