"""Connects the Android worker protocol (api/android.py) to the product data model: worker presence, live progress from real worker events, evidence
upload and persistence of the final report. A scan on a device that is not available is rejected at creation; a worker failure is a failed scan, never a faked success."""

from __future__ import annotations

import base64
import threading
from typing import Any

from app.config.settings import Settings
from app.product.db import eq
from app.product.executor import default_service, persist_results, slim_report
from app.product.service import Events, audit, now_iso

_pending: dict[str, dict[str, tuple[bytes, dict[str, Any]]]] = {}
_lock = threading.Lock()
AGENT_BY_PREFIX = {"a1_functional", "a2_hci", "a3_security", "a4_performance", "a5_validation"}
MAX_EVIDENCE_BYTES = 8 * 1024 * 1024


def on_worker(
    settings: Settings, worker_id: str, environment: dict[str, Any], device: dict[str, Any]
) -> None:
    svc = default_service(settings)
    svc.db.insert(
        "android_workers",
        {
            "worker_id": worker_id,
            "last_seen": now_iso(),
            "android_version": device.get("android_version"),
            "device_model": device.get("model"),
            "device_kind": device.get("kind"),
            "device_state": device.get("state"),
            "environment": environment,
        },
        upsert="worker_id",
    )


def submit(
    settings: Settings, scan_row: dict[str, Any], apk_sha256: str, agents: list[str], user_id: str
) -> None:
    svc = default_service(settings)
    short = {
        "a1_functional": "a1",
        "a2_hci": "a2",
        "a3_security": "a3",
        "a4_performance": "a4",
        "a5_validation": "a5",
    }
    svc.q.submit(
        {
            "job_id": scan_row["id"],
            "apk_sha256": apk_sha256,
            "attestation": True,
            "agents": [short[a] for a in agents if a in short],
            "scenarios": [],
            "test_data": {},
            "timeout_seconds": settings.android_job_timeout_seconds,
            "owner_id": user_id,
        }
    )


def _card(progress: dict[str, Any], agent: str) -> dict[str, Any] | None:
    return next((c for c in progress.get("agents", []) if c["agent_id"] == agent), None)


def on_event(settings: Settings, job_id: str, worker_id: str, phase: str, message: str) -> None:
    svc = default_service(settings)
    rows = svc.db.select("scans", {"id": eq(job_id)}, columns="id,owner_id,status,progress")
    if not rows or rows[0]["status"] in ("completed", "failed", "cancelled"):
        return
    row = rows[0]
    prog = row.get("progress") or {"agents": []}
    if row["status"] == "queued":
        svc.db.update(
            "scans",
            {"id": eq(job_id), "status": eq("queued")},
            {"status": "running", "started_at": now_iso()},
        )
        Events.add(svc.db, row["owner_id"], job_id, "started", f"worker {worker_id} started the scan")
    agent, _, state = phase.partition(":")
    if agent in AGENT_BY_PREFIX:
        c = _card(prog, agent)
        if c is not None:
            if state == "start":
                c.update(state="running", started_at=now_iso())
            elif state == "done":
                c.update(state="completed", finished_at=now_iso())
                if message.startswith("findings="):
                    c["findings_count"] = int(message.split("=")[1])
                if c["started_at"]:
                    from datetime import datetime

                    c["duration_seconds"] = round(
                        (
                            datetime.fromisoformat(c["finished_at"]) - datetime.fromisoformat(c["started_at"])
                        ).total_seconds(),
                        1,
                    )
        prog["current_step"] = phase
        svc.db.update("scans", {"id": eq(job_id)}, {"progress": prog})
        Events.add(svc.db, row["owner_id"], job_id, "agent", f"{agent} {state} {message}".strip(), agent)
    elif agent == "device":
        Events.add(svc.db, row["owner_id"], job_id, "device", f"device selected: {message}")
    svc.db.update(
        "android_workers",
        {"worker_id": eq(worker_id)},
        {"current_scan_id": job_id, "current_phase": phase, "last_seen": now_iso()},
    )


def store_evidence(
    job_id: str, evidence_id: str, kind: str, sha256: str | None, metadata: dict[str, Any], data_b64: str
) -> None:
    data = base64.b64decode(data_b64, validate=True)
    if len(data) > MAX_EVIDENCE_BYTES:
        raise ValueError("evidence item too large")
    with _lock:
        _pending.setdefault(job_id, {})[evidence_id] = (
            data,
            {"evidence_id": evidence_id, "kind": kind, "sha256": sha256, "metadata": metadata},
        )


def on_result(settings: Settings, job_id: str, worker_id: str, report: dict[str, Any]) -> None:
    svc = default_service(settings)
    rows = svc.db.select("scans", {"id": eq(job_id)})
    if not rows or rows[0]["status"] in ("completed", "failed", "cancelled"):
        return
    row = rows[0]
    status = report.get("status", "failed")
    with _lock:
        pend = _pending.pop(job_id, {})
    findings = report.get("findings", []) if isinstance(report.get("findings"), list) else []
    prog = row.get("progress") or {"agents": []}
    final = {"completed": "completed", "cancelled": "cancelled"}.get(status, "failed")
    err = report.get("error") or (None if final == "completed" else f"worker reported status {status}")
    agents_rep = report.get("agents", {})
    for c in prog.get("agents", []):
        if c["state"] in ("queued", "running"):
            key = c["agent_id"].split("_")[0]
            r = agents_rep.get(key, {})
            if r.get("status") == "skipped":
                c.update(state="skipped", detail=r.get("reason"))
            elif final == "completed":
                c.update(
                    state="completed" if c["state"] == "running" else "skipped",
                    detail=None if c["state"] == "running" else "not executed",
                )
            else:
                c.update(state="failed" if c["state"] == "running" else "skipped", detail=err)
            c["finished_at"] = now_iso()
    try:
        decisions = [
            {
                "finding_id": v["finding_id"],
                "decision": v["decision"],
                "evidence_level": v.get("evidence_level"),
                "stop_reason": v.get("stop_reason"),
                "tests": v.get("tests", []),
                "trace": [],
            }
            for v in report.get("validation", [])
        ]
        persist_results(
            svc,
            row,
            findings,
            [m for _, m in pend.values()],
            lambda eid: pend[eid][0] if eid in pend else None,
            decisions,
        )
        counts = (
            svc.counts(
                job_id,
                [
                    {
                        "id": f["finding_id"],
                        "category": f["category"],
                        "validation_status": f.get("validation_status", "unvalidated"),
                    }
                    for f in findings
                ],
            )
            if final != "failed" or findings
            else None
        )
        svc.finish(job_id, final, err, prog, counts, slim_report(report, decisions))
    except Exception as exc:  # noqa: BLE001
        svc.finish(
            job_id,
            "failed",
            f"could not store the worker result: {type(exc).__name__}: {str(exc)[:200]}",
            prog,
            None,
        )
        final = "failed"
    Events.add(svc.db, row["owner_id"], job_id, final, f"Android scan {final}" + (f": {err}" if err else ""))
    audit(
        svc.db,
        row["owner_id"],
        f"scan.{final}",
        "scan",
        job_id,
        {"findings": len(findings), "platform": "android"},
        actor="system",
    )
    svc.db.update(
        "android_workers", {"worker_id": eq(worker_id)}, {"current_scan_id": None, "current_phase": None}
    )
