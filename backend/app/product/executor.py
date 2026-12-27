"""Scan execution (runs inside a Celery worker, or a thread in inline mode) and persistence of real results into Supabase.

Progress comes from real events: the orchestrator's streamed graph states (node log with durations, findings so far). Nothing is estimated or invented:
an agent that did not run is `skipped` with the reason, one that cannot run was already rejected when the scan was created."""

from __future__ import annotations

import asyncio
import time
import traceback
from collections.abc import Callable
from pathlib import Path
from typing import Any

from app.config.settings import Settings
from app.evidence.store import EvidenceStore
from app.product import agents as ag
from app.product.db import Supa
from app.product.service import ProductService, now_iso
from app.research.aibv.types import Expectations
from app.workers.workload_gate import GateBusy, get_gate

NODE_AGENT = {
    "security": "a3_security",
    "hci": "a2_hci",
    "performance": "a4_performance",
    "validate": "a5_validation",
}
CONTENT_TYPE = {
    "screenshot": "image/png",
    "dom": "text/html",
    "log": "application/json",
    "trace": "application/json",
    "report": "application/json",
    "har": "application/json",
}
EVIDENCE_KINDS = {"screenshot", "dom", "har", "log", "video", "report", "trace"}


class Tracker:
    """Turns orchestrator graph states into per-agent progress cards, events and `scans.progress` updates."""

    def __init__(self, svc: ProductService, row: dict[str, Any], agents: list[str]) -> None:
        self.svc, self.row, self.scan_id, self.owner = svc, row, row["id"], row["owner_id"]
        self.cards: dict[str, dict[str, Any]] = {
            a: {
                "agent_id": a,
                "state": "queued",
                "started_at": None,
                "finished_at": None,
                "duration_seconds": None,
                "findings_count": None,
                "detail": None,
            }
            for a in agents
        }
        self.step: str | None = None
        self.seen = 0
        self.last = 0.0
        self.ran: set[str] = set()

    def start(self, first: str = "a1_functional") -> None:
        if first in self.cards:
            self.cards[first].update(state="running", started_at=now_iso())
        from app.product.service import Events

        Events.add(self.svc.db, self.owner, self.scan_id, "started", "scan started", None)
        self.flush(force=True)

    def flush(self, force: bool = False) -> None:
        if not force and time.monotonic() - self.last < 1.0:
            return
        self.last = time.monotonic()
        self.svc.db.update(
            "scans",
            {"id": f"eq.{self.scan_id}"},
            {"progress": {"agents": list(self.cards.values()), "current_step": self.step}},
        )

    def on_state(self, st: dict[str, Any]) -> None:
        from app.product import queueing
        from app.product.service import Events

        queueing.heartbeat(self.svc.s, self.scan_id)

        log = st.get("node_log") or []
        new, self.seen = log[self.seen :], len(log)
        findings = st.get("findings") or []
        for e in new:
            a = NODE_AGENT.get(e["node"], "a1_functional")
            c = self.cards.get(a)
            if c is None:
                continue
            self.ran.add(a)
            if c["state"] == "queued":
                c.update(state="running", started_at=e["ts"])
            c["duration_seconds"] = round((c["duration_seconds"] or 0) + float(e.get("seconds", 0)), 2)
            self.step = e["node"]
            Events.add(
                self.svc.db,
                self.owner,
                self.scan_id,
                "node",
                f"{e['node']} finished in {e.get('seconds', 0)}s",
                a,
            )
        for a, c in self.cards.items():
            if a in ("a1_functional", "a2_hci", "a3_security", "a4_performance"):
                c["findings_count"] = sum(1 for f in findings if f.get("source_agent") == a)
        if new:
            self.flush()

    def finalize(self, report: dict[str, Any], status: str) -> dict[str, Any]:
        end = now_iso()
        errors_by_node: dict[str, int] = {}
        for er in report.get("errors", []):
            errors_by_node[er.get("node", "")] = errors_by_node.get(er.get("node", ""), 0) + 1
        for a, c in self.cards.items():
            if a in self.ran or (a == "a1_functional" and c["state"] == "running"):
                nodes = [n for n, ag_ in NODE_AGENT.items() if ag_ == a] or [
                    "init",
                    "observe",
                    "plan",
                    "execute",
                    "analyze",
                ]
                nerr = sum(errors_by_node.get(n, 0) for n in nodes)
                c.update(
                    state="completed" if status != "failed" else "failed",
                    finished_at=end,
                    detail=(f"{nerr} tool error(s) during this agent's steps" if nerr else None),
                )
            elif c["state"] == "queued":
                why = {
                    "a5_validation": "no finding required validation",
                    "a2_hci": "the plan did not reach the HCI step within the budget",
                    "a3_security": "the plan did not reach the security step (or authorization was refused)",
                    "a4_performance": "the plan did not reach the performance step within the budget",
                }.get(a, "not executed")
                if status == "cancelled":
                    why = "scan cancelled before this agent ran"
                c.update(state="skipped", detail=why)
        return {"agents": list(self.cards.values()), "current_step": None}


def _expectations(req: dict[str, Any]) -> Expectations:
    eb = req.get("expected_behavior") or {}
    return Expectations(
        expected_statuses={k: list(v) for k, v in (eb.get("expected_statuses") or {}).items()},
        allowed_console_substrings=list(eb.get("allowed_console_substrings") or []),
    )


def persist_results(
    svc: ProductService,
    row: dict[str, Any],
    findings: list[dict[str, Any]],
    evidence_items: list[dict[str, Any]],
    read_bytes: Callable[[str], bytes | None],
    decisions: list[dict[str, Any]],
    titles: dict[str, str] | None = None,
) -> None:
    """Writes findings, private evidence files + rows and AIBV trace rows. Evidence referenced by a finding but not uploaded is dropped from the finding (never dangling)."""
    owner, scan_id, db = row["owner_id"], row["id"], svc.db
    uploaded: dict[str, dict[str, Any]] = {}
    for ev in evidence_items:
        data = read_bytes(ev["evidence_id"])
        if data is None:
            continue
        kind = ev["kind"] if ev["kind"] in EVIDENCE_KINDS else "log"
        ext = {"screenshot": "png", "dom": "html"}.get(kind, "json" if kind != "video" else "mp4")
        path = f"{owner}/{scan_id}/{ev['evidence_id']}.{ext}"
        db.upload("evidence", path, data, CONTENT_TYPE.get(kind, "application/octet-stream"))
        uploaded[ev["evidence_id"]] = {
            "id": ev["evidence_id"],
            "kind": kind,
            "storage_path": path,
            "sha256": ev.get("sha256"),
            "metadata": ev.get("metadata") or {},
            "captured_at": ev.get("captured_at") or now_iso(),
        }
    first_finding: dict[str, str] = {}
    rows = []
    for f in findings:
        ids = [e for e in f.get("evidence_ids", []) if e in uploaded]
        for e in ids:
            first_finding.setdefault(e, f["finding_id"])
        rows.append(
            {
                "id": f["finding_id"],
                "owner_id": owner,
                "scan_id": scan_id,
                "title": f["title"][:500],
                "description": f.get("description", ""),
                "category": f["category"],
                "source_agent": f["source_agent"],
                "severity": f["severity"],
                "confidence": round(float(f["confidence"]), 3),
                "affected_resource": f["affected_resource"],
                "evidence_ids": ids,
                "reproduction": f.get("reproduction") or {},
                "validation_status": f.get("validation_status", "unvalidated"),
                "repair_eligible": bool(f.get("repair_eligible")),
            }
        )
    if rows:
        db.insert("findings", rows)
    if uploaded:
        db.insert(
            "evidence",
            [
                {**u, "owner_id": owner, "scan_id": scan_id, "finding_id": first_finding.get(u["id"])}
                for u in uploaded.values()
            ],
        )
    vrows = []
    for d in decisions:
        for st in d.get("trace", []):
            vrows.append(
                {
                    "owner_id": owner,
                    "finding_id": d["finding_id"],
                    "scan_id": scan_id,
                    "description": st["selected"],
                    "test_id": st["selected"],
                    "diagnostic_gain": float(st["gain"]),
                    "estimated_cost": float(st["cost"]) or 1.0,
                    "previous_attempts": int(st["attempts_before"]),
                    "outcome": st["outcome"],
                    "decision": d["decision"],
                    "rationale": d.get("stop_reason"),
                    "executed_at": now_iso(),
                    "trace": st,
                    "phase": st.get("phase"),
                    "seq": st.get("index"),
                }
            )
    if vrows:
        db.insert("validation_tests", vrows)


def slim_report(report: dict[str, Any], decisions: list[dict[str, Any]]) -> dict[str, Any]:
    keep: dict[str, Any] = {
        k: report.get(k)
        for k in (
            "report_version",
            "scan_id",
            "status",
            "error",
            "stop_reason",
            "objective",
            "target_url",
            "started_at",
            "finished_at",
            "authorization",
            "agents",
            "planner",
            "budget",
            "usage",
            "execution_cost",
            "summary",
            "limitations",
            "performance",
            "device",
            "apk",
            "cleanup",
            "validation",
        )
        if k in report
    }
    keep["validation_decisions"] = [
        {
            k: d.get(k)
            for k in (
                "finding_id",
                "decision",
                "repair_eligible",
                "remaining_hypotheses",
                "stop_reason",
                "tests_executed",
                "total_cost",
                "assumptions",
                "evidence_level",
                "tests",
            )
        }
        for d in decisions
    ]
    return keep


def run_web_scan(settings: Settings, scan_id: str, svc: ProductService | None = None) -> str:
    from app.orchestrator import OrchestratorRunCreate, OrchestratorRunner
    from app.orchestrator.models import AuthorizationEvidence
    from app.schemas import AgentId

    svc = svc or default_service(settings)
    row = svc.claim(scan_id)
    if row is None:
        return "skipped"  # already claimed, finished or cancelled: redelivered tasks are idempotent
    agents = row["enabled_agents"]
    tracker = Tracker(svc, row, agents)
    tracker.start()
    req = row.get("request") or {}
    status, error, report = "failed", None, {}
    try:
        provider = None
        use_llm = False
        if settings.llm_provider and settings.llm_provider != "none":
            try:
                from app.llm import build_provider

                provider, use_llm = build_provider(settings), True
            except Exception:  # noqa: BLE001 - LLMNotConfigured: heuristic planner
                provider, use_llm = None, False
        sec = req.get("security_authorization")
        create = OrchestratorRunCreate(
            target_url=row["target"],
            attestation=True,
            objective=req.get("objective")
            or "Explore the application, find functional defects and validate them.",
            selected_agents=[
                AgentId(a)
                for a in agents
                if a in {x.value for x in AgentId} and a not in ("a6_repair", "a7_verification")
            ],
            use_llm=use_llm,
            security_authorization=AuthorizationEvidence(**sec) if sec else None,
        )
        runner = OrchestratorRunner(
            settings,
            provider=provider,
            is_cancelled=lambda: svc.is_cancelled(scan_id),
            expectations=_expectations(req),
            on_state=tracker.on_state,
        )
        gate = (
            get_gate().exclusive("product:a4", settings.perf_gate_wait_seconds)
            if "a4_performance" in agents
            else get_gate().shared("product")
        )
        with gate:
            report = asyncio.run(runner.run(create, scan_id=scan_id))
        status, error = report["status"], report.get("error")
        store = EvidenceStore(settings.evidence_dir)
        findings = report.get("findings", [])
        decisions = report.get("validation_decisions", [])
        persist_results(
            svc,
            row,
            findings,
            report.get("evidence", []),
            lambda eid: p.read_bytes() if (p := store.path_for(scan_id, eid)) else None,
            decisions,
        )
        rows = [
            {
                "id": f["finding_id"],
                "category": f["category"],
                "validation_status": f.get("validation_status", "unvalidated"),
            }
            for f in findings
        ]
        counts = svc.counts(scan_id, rows)
        from app.product.service import Events, audit

        Events.add(svc.db, row["owner_id"], scan_id, status, f"scan {status}: {len(findings)} finding(s)")
        audit(
            svc.db,
            row["owner_id"],
            f"scan.{status}",
            "scan",
            scan_id,
            {"findings": len(findings)},
            actor="system",
        )
        svc.finish(
            scan_id, status, error, tracker.finalize(report, status), counts, slim_report(report, decisions)
        )
        for a, c in tracker.cards.items():
            svc.db.update(
                "agent_runs",
                {"scan_id": f"eq.{scan_id}", "agent_id": f"eq.{a}"},
                {
                    "status": {"completed": "succeeded", "failed": "failed", "skipped": "skipped"}.get(
                        c["state"], "idle"
                    ),
                    "started_at": c["started_at"],
                    "finished_at": c["finished_at"],
                    "findings_count": c["findings_count"],
                    "detail": c["detail"],
                    "error": error if c["state"] == "failed" else None,
                },
            )
        return status
    except GateBusy as exc:  # transient: put the scan back in the queue so the Celery task retries it
        svc.db.update(
            "scans", {"id": f"eq.{scan_id}", "status": "eq.running"}, {"status": "queued", "started_at": None}
        )
        return "busy" if exc else "busy"
    except PermissionError as exc:
        error = f"not authorized: {exc}"
    except Exception as exc:  # noqa: BLE001
        error = f"{type(exc).__name__}: {exc}"
        traceback.print_exc()
    from app.product.service import Events

    Events.add(svc.db, row["owner_id"], scan_id, "failed", f"scan failed: {error}")
    svc.finish(scan_id, "failed", error, tracker.finalize(report or {}, "failed"), None)
    return "failed"


_svc: ProductService | None = None


def default_service(settings: Settings) -> ProductService:
    global _svc
    if _svc is None:
        from app.workers.android_jobs import get_queue

        _svc = ProductService(settings, Supa(settings), get_queue())
    return _svc


def reset_default_service() -> None:
    global _svc
    _svc = None


def evidence_dir(settings: Settings) -> Path:
    return Path(settings.evidence_dir)


__all__ = ["run_web_scan", "persist_results", "default_service", "Tracker", "ag"]
