"""In-process manager for HCI (A2) runs: one thread + event loop per run (same pattern as scans/orchestrator)."""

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
from app.evidence.store import EvidenceStore
from app.hci.engine import HciEngine, write_report
from app.hci.models import HciRequest
from app.llm import LLMProvider
from app.workers.workload_gate import get_gate


def _iso() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class HciRecord:
    run_id: str
    target_url: str
    created_at: str = field(default_factory=_iso)
    status: str = "queued"  # queued|running|completed|failed|cancelled
    finished_at: str | None = None
    error: str | None = None
    summary: dict[str, Any] = field(default_factory=dict)
    report_path: Path | None = None
    cancel_event: threading.Event = field(default_factory=threading.Event)


class HciManager:
    def __init__(self, settings: Settings, provider: LLMProvider | None = None) -> None:
        self.settings, self._provider = settings, provider
        self.runs: dict[str, HciRecord] = {}
        self.store = EvidenceStore(settings.evidence_dir)
        self._sem = threading.BoundedSemaphore(max(1, settings.max_concurrent_scans))

    def create(self, req: HciRequest, provider: LLMProvider | None) -> HciRecord:
        rec = HciRecord(run_id=str(uuid4()), target_url=req.target_url)
        self.runs[rec.run_id] = rec
        threading.Thread(
            target=self._main, args=(rec, req, provider), daemon=True, name=f"hci-{rec.run_id[:8]}"
        ).start()
        return rec

    def get(self, run_id: str) -> HciRecord | None:
        return self.runs.get(run_id)

    def cancel(self, run_id: str) -> HciRecord | None:
        rec = self.runs.get(run_id)
        if rec and rec.status in ("queued", "running"):
            rec.cancel_event.set()
        return rec

    def _main(self, rec: HciRecord, req: HciRequest, provider: LLMProvider | None) -> None:
        while not self._sem.acquire(timeout=0.5):
            if rec.cancel_event.is_set():
                rec.status, rec.finished_at = "cancelled", _iso()
                return
        try:
            rec.status = "running"
            engine = HciEngine(
                self.settings, provider=provider, store=self.store, is_cancelled=rec.cancel_event.is_set
            )
            with get_gate().shared("a2_hci"):
                report = asyncio.run(engine.run(req, scan_id=rec.run_id))
            rec.report_path = write_report(self.settings, report)
            rec.status, rec.error, rec.summary = (
                report["status"],
                report.get("error"),
                report.get("summary", {}),
            )
        except Exception as exc:  # noqa: BLE001
            rec.status, rec.error = "failed", f"{type(exc).__name__}: {exc}"[:300]
            traceback.print_exc()
        finally:
            rec.finished_at = _iso()
            self._sem.release()


_manager: HciManager | None = None


def get_hci_manager(settings: Settings) -> HciManager:
    global _manager
    if _manager is None:
        _manager = HciManager(settings)
    return _manager


def reset_hci_manager() -> None:
    global _manager
    _manager = None
