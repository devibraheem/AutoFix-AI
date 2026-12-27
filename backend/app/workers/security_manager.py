"""In-process manager for security (A3) runs: one thread + event loop per run. Authorization and quota are checked BEFORE the run is
accepted (so the API can answer 403/429 immediately); the quota lease is released by the engine when the run ends."""

from __future__ import annotations

import asyncio
import threading
import traceback
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from app.appsec.authorization import authorize_scan
from app.appsec.engine import SecurityEngine, write_report
from app.appsec.models import SecurityRequest
from app.appsec.quota import Lease, get_quota
from app.config.settings import Settings
from app.evidence.store import EvidenceStore
from app.llm import LLMProvider
from app.security.target_guard import CheckedTarget, TargetPolicy
from app.workers.workload_gate import get_gate


def _iso() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class SecurityRecord:
    run_id: str
    target_url: str
    created_at: str = field(default_factory=_iso)
    status: str = "queued"  # queued|running|completed|failed|cancelled|timed_out|rejected
    finished_at: str | None = None
    error: str | None = None
    summary: dict[str, Any] = field(default_factory=dict)
    report_path: Path | None = None
    cancel_event: threading.Event = field(default_factory=threading.Event)


class SecurityManager:
    def __init__(self, settings: Settings, provider: LLMProvider | None = None) -> None:
        self.settings, self._provider = settings, provider
        self.runs: dict[str, SecurityRecord] = {}
        self.store = EvidenceStore(settings.evidence_dir)
        self.secret = settings.security_ownership_secret or uuid4().hex

    async def preauthorize(self, req: SecurityRequest) -> tuple[CheckedTarget, dict[str, Any], Lease]:
        """Raises ScanNotAuthorized / QuotaExceeded. On success the caller owns the lease."""
        policy = TargetPolicy.from_settings(self.settings)
        target, decision = await authorize_scan(req, policy, self.secret)
        return target, decision, get_quota(self.settings).acquire(target.host)

    def create(
        self,
        req: SecurityRequest,
        pre: tuple[CheckedTarget, dict[str, Any], Lease],
        provider: LLMProvider | None,
    ) -> SecurityRecord:
        rec = SecurityRecord(run_id=str(uuid4()), target_url=req.target_url)
        self.runs[rec.run_id] = rec
        threading.Thread(
            target=self._main, args=(rec, req, pre, provider), daemon=True, name=f"sec-{rec.run_id[:8]}"
        ).start()
        return rec

    def get(self, run_id: str) -> SecurityRecord | None:
        return self.runs.get(run_id)

    def cancel(self, run_id: str) -> SecurityRecord | None:
        rec = self.runs.get(run_id)
        if rec and rec.status in ("queued", "running"):
            rec.cancel_event.set()
        return rec

    def _main(
        self,
        rec: SecurityRecord,
        req: SecurityRequest,
        pre: tuple[CheckedTarget, dict[str, Any], Lease],
        provider: LLMProvider | None,
    ) -> None:
        lease = pre[2]
        try:
            rec.status = "running"
            engine = SecurityEngine(
                self.settings,
                provider=provider,
                store=self.store,
                is_cancelled=rec.cancel_event.is_set,
                ownership_secret=self.secret,
            )
            with get_gate().shared("a3_security"):
                report = asyncio.run(engine.run(req, scan_id=rec.run_id, preauth=pre))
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
            lease.release()  # idempotent
            rec.finished_at = _iso()


_manager: SecurityManager | None = None


def get_security_manager(settings: Settings) -> SecurityManager:
    global _manager
    if _manager is None:
        _manager = SecurityManager(settings)
    return _manager


def reset_security_manager() -> None:
    global _manager
    _manager = None
