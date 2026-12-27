"""In-process manager for orchestrator runs (own thread + event loop per run, like ScanManager)."""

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
from app.llm import LLMProvider, build_provider
from app.orchestrator import OrchestratorRunCreate, OrchestratorRunner
from app.workers.workload_gate import get_gate


def _iso() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class RunRecord:
    run_id: str
    target_url: str
    created_at: str = field(default_factory=_iso)
    status: str = "queued"  # queued|running|completed|cancelled|failed
    finished_at: str | None = None
    stop_reason: str | None = None
    error: str | None = None
    planner: str = "heuristic"
    cancel_event: threading.Event = field(default_factory=threading.Event)
    report_path: Path | None = None
    summary: dict[str, Any] = field(default_factory=dict)


class OrchestratorManager:
    def __init__(
        self, settings: Settings, provider: LLMProvider | None = None, *, provider_factory=build_provider
    ) -> None:  # noqa: ANN001
        self.settings = settings
        self._provider = provider
        self._factory = provider_factory
        self.runs: dict[str, RunRecord] = {}
        self._sem = threading.BoundedSemaphore(max(1, settings.max_concurrent_scans))

    def provider_for(self, req: OrchestratorRunCreate) -> LLMProvider | None:
        """Raises LLMNotConfigured when an LLM provider is configured but unusable (e.g. missing key)."""
        if not req.use_llm:
            return None
        return self._provider if self._provider is not None else self._factory(self.settings)

    def create(self, req: OrchestratorRunCreate, provider: LLMProvider | None) -> RunRecord:
        rec = RunRecord(
            run_id=str(uuid4()), target_url=req.target_url, planner="llm" if provider else "heuristic"
        )
        self.runs[rec.run_id] = rec
        threading.Thread(
            target=self._main, args=(rec, req, provider), daemon=True, name=f"orch-{rec.run_id[:8]}"
        ).start()
        return rec

    def get(self, run_id: str) -> RunRecord | None:
        return self.runs.get(run_id)

    def cancel(self, run_id: str) -> RunRecord | None:
        rec = self.runs.get(run_id)
        if rec and rec.status in ("queued", "running"):
            rec.cancel_event.set()
        return rec

    def _main(self, rec: RunRecord, req: OrchestratorRunCreate, provider: LLMProvider | None) -> None:
        while not self._sem.acquire(timeout=0.5):
            if rec.cancel_event.is_set():
                rec.status, rec.stop_reason, rec.finished_at = "cancelled", "cancelled", _iso()
                return
        try:
            rec.status = "running"
            runner = OrchestratorRunner(
                self.settings, provider=provider, is_cancelled=rec.cancel_event.is_set
            )
            from app.schemas import AgentId

            perf = (
                AgentId.A4_PERFORMANCE in req.selected_agents
            )  # an orchestrated run that measures performance runs ALONE
            with (
                get_gate().exclusive("orchestrator+a4", self.settings.perf_gate_wait_seconds)
                if perf
                else get_gate().shared("orchestrator")
            ):
                report = asyncio.run(runner.run(req, scan_id=rec.run_id))
            rec.status, rec.stop_reason = report["status"], report["stop_reason"]
            rec.error, rec.summary = report.get("error"), report["summary"]
            rec.report_path = Path(report["report_path"])
        except Exception as exc:
            rec.status, rec.error = "failed", f"{type(exc).__name__}: {exc}"
            traceback.print_exc()
        finally:
            rec.finished_at = _iso()
            self._sem.release()


_manager: OrchestratorManager | None = None


def get_orchestrator_manager(settings: Settings) -> OrchestratorManager:
    global _manager
    if _manager is None:
        _manager = OrchestratorManager(settings)
    return _manager


def reset_orchestrator_manager() -> None:
    global _manager
    _manager = None
