"""In-process manager for performance (A4) runs: one thread + event loop per run. Target authorization and quota are checked BEFORE the run is accepted
(API answers 403/429 immediately). The measurement itself runs under the EXCLUSIVE workload gate: it waits (bounded) until no other AutoFix scan is running and
blocks new ones until it ends, so functional/HCI/security workloads cannot disturb the numbers."""

from __future__ import annotations

import asyncio
import threading
import traceback
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from app.appsec.quota import Lease, QuotaExceeded
from app.config.settings import Settings
from app.evidence.store import EvidenceStore
from app.llm import LLMProvider
from app.perf.engine import PerfEngine, get_perf_quota, write_report
from app.perf.models import PerfRequest
from app.security.target_guard import CheckedTarget, TargetNotAllowed, TargetPolicy, acheck_url
from app.workers.workload_gate import GateBusy, get_gate


def _iso() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class PerfRecord:
    run_id: str
    target_url: str
    created_at: str = field(default_factory=_iso)
    status: str = "queued"  # queued|running|completed|failed|cancelled|timed_out|rejected|unavailable
    finished_at: str | None = None
    error: str | None = None
    summary: dict[str, Any] = field(default_factory=dict)
    report_path: Path | None = None
    cancel_event: threading.Event = field(default_factory=threading.Event)


class PerfManager:
    def __init__(self, settings: Settings, provider: LLMProvider | None = None) -> None:
        self.settings, self._provider = settings, provider
        self.runs: dict[str, PerfRecord] = {}
        self.store = EvidenceStore(settings.evidence_dir)

    async def preauthorize(self, req: PerfRequest) -> tuple[CheckedTarget, Lease]:
        """Raises PermissionError (attestation), TargetNotAllowed or QuotaExceeded. On success the caller owns the lease."""
        if not req.attestation:
            raise PermissionError("attestation must be true: you must be authorized to test this target")
        policy = TargetPolicy.from_settings(self.settings)
        target = await acheck_url(req.target_url, policy)
        for u in req.pages:
            await acheck_url(u, policy)
        return target, get_perf_quota(self.settings).acquire(target.host)

    def create(
        self, req: PerfRequest, pre: tuple[CheckedTarget, Lease], provider: LLMProvider | None
    ) -> PerfRecord:
        rec = PerfRecord(run_id=str(uuid4()), target_url=req.target_url)
        self.runs[rec.run_id] = rec
        threading.Thread(
            target=self._main, args=(rec, req, pre, provider), daemon=True, name=f"perf-{rec.run_id[:8]}"
        ).start()
        return rec

    def get(self, run_id: str) -> PerfRecord | None:
        return self.runs.get(run_id)

    def cancel(self, run_id: str) -> PerfRecord | None:
        rec = self.runs.get(run_id)
        if rec and rec.status in ("queued", "running"):
            rec.cancel_event.set()
        return rec

    def _main(
        self,
        rec: PerfRecord,
        req: PerfRequest,
        pre: tuple[CheckedTarget, Lease],
        provider: LLMProvider | None,
    ) -> None:
        target, lease = pre
        try:
            with get_gate().exclusive("a4_performance", self.settings.perf_gate_wait_seconds) as cond:
                rec.status = "running"
                engine = PerfEngine(
                    self.settings, provider=provider, store=self.store, is_cancelled=rec.cancel_event.is_set
                )
                report = asyncio.run(
                    engine.run(req, scan_id=rec.run_id, preauth=(target, lease), conditions=cond)
                )
            rec.report_path = write_report(self.settings, report)
            rec.status, rec.error, rec.summary = (
                report["status"],
                report.get("error"),
                report.get("summary", {}),
            )
        except GateBusy as exc:
            rec.status, rec.error = "rejected", exc.reason
        except (
            TargetNotAllowed,
            QuotaExceeded,
        ) as exc:  # pragma: no cover - checked before the thread starts
            rec.status, rec.error = "rejected", str(exc)
        except Exception as exc:  # noqa: BLE001
            rec.status, rec.error = "failed", f"{type(exc).__name__}: {exc}"[:300]
            traceback.print_exc()
        finally:
            lease.release()  # idempotent
            rec.finished_at = _iso()


_manager: PerfManager | None = None


def get_perf_manager(settings: Settings) -> PerfManager:
    global _manager
    if _manager is None:
        _manager = PerfManager(settings)
    return _manager


def reset_perf_manager() -> None:
    global _manager
    _manager = None
