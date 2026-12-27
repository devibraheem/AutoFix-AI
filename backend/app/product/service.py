"""Product service: projects, authorizations, scan creation (dependency rules, authorization, idempotency, queue routing), progress and audit."""

from __future__ import annotations

import threading
import time
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from fastapi import HTTPException

from app.config.settings import Settings
from app.product import agents as ag
from app.product.auth import AuthUser
from app.product.db import Supa, SupabaseError, eq, is_uuid
from app.security.target_guard import TargetNotAllowed, TargetPolicy, acheck_url
from app.workers.android_jobs import AndroidJobQueue

QUEUE_FOR = {"performance": "performance", "security": "security", "web": "web", "repair": "repair"}
FINAL = ("completed", "failed", "cancelled")


def now_iso() -> str:
    return datetime.now(UTC).isoformat()


def queue_name(agents: list[str]) -> str:
    """Separate workloads: performance measurements, security scans and general web scans never share a queue."""
    if "a4_performance" in agents:
        return "performance"
    if "a3_security" in agents:
        return "security"
    return "web"


class Events:
    """Monotonic per-scan event sequence (unique(scan_id, seq) in the database; a conflict is retried with the next number)."""

    _seq: dict[str, int] = {}
    _lock = threading.Lock()

    @classmethod
    def add(
        cls, db: Supa, owner_id: str, scan_id: str, type_: str, message: str, agent_id: str | None = None
    ) -> None:
        for _ in range(4):
            with cls._lock:
                if scan_id not in cls._seq:
                    last = db.select(
                        "scan_events", {"scan_id": eq(scan_id)}, columns="seq", order="seq.desc", limit=1
                    )
                    cls._seq[scan_id] = int(last[0]["seq"]) if last else 0
                cls._seq[scan_id] += 1
                seq = cls._seq[scan_id]
            try:
                db.insert(
                    "scan_events",
                    {
                        "owner_id": owner_id,
                        "scan_id": scan_id,
                        "seq": seq,
                        "type": type_,
                        "message": message[:500],
                        "agent_id": agent_id,
                    },
                )
                return
            except SupabaseError as exc:
                if exc.status != 409:
                    raise
                with cls._lock:
                    cls._seq.pop(scan_id, None)


def audit(
    db: Supa,
    owner_id: str | None,
    action: str,
    entity_type: str | None = None,
    entity_id: str | None = None,
    details: dict[str, Any] | None = None,
    actor: str | None = None,
) -> None:
    try:
        db.insert(
            "audit_logs",
            {
                "owner_id": owner_id,
                "actor": actor or (f"user:{owner_id}" if owner_id else "system"),
                "action": action,
                "entity_type": entity_type,
                "entity_id": entity_id,
                "details": details or {},
            },
        )
    except SupabaseError:  # auditing must never break the request, but the failure is not silent
        import logging

        logging.getLogger("autofix.audit").warning("audit log write failed for %s", action)


def initial_progress(agents: list[str]) -> dict[str, Any]:
    return {
        "agents": [
            {
                "agent_id": a,
                "state": "queued",
                "started_at": None,
                "finished_at": None,
                "duration_seconds": None,
                "findings_count": None,
                "detail": None,
            }
            for a in agents
        ],
        "current_step": None,
    }


def scan_view(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "project_id": row["project_id"],
        "platform": row["platform"],
        "target": row["target"],
        "status": row["status"],
        "enabled_agents": row.get("enabled_agents") or [],
        "created_at": row["created_at"],
        "started_at": row.get("started_at"),
        "finished_at": row.get("finished_at"),
        "error": row.get("error"),
        "progress": row.get("progress") or {"agents": [], "current_step": None},
        "counts": row.get("counts"),
    }


class ProductService:
    def __init__(self, settings: Settings, db: Supa, android_queue: AndroidJobQueue) -> None:
        self.s, self.db, self.q = settings, db, android_queue

    # ---------------------------------------------------------------- ownership helpers (reads use the user's token: RLS)
    def own(self, user: AuthUser, table: str, id_: str, *, what: str) -> dict[str, Any]:
        if not is_uuid(id_):
            raise HTTPException(status_code=404, detail=f"{what} not found")
        rows = self.db.select(table, {"id": eq(id_), "owner_id": eq(user.id)}, token=user.token)
        if not rows:
            raise HTTPException(status_code=404, detail=f"{what} not found")
        return rows[0]

    def android_online(self) -> bool:
        return bool(self.q.snapshot()["worker_online"])

    # ---------------------------------------------------------------- scan creation
    async def create_scan(
        self, user: AuthUser, body: dict[str, Any]
    ) -> tuple[dict[str, Any], list[str], bool]:
        project = self.own(user, "projects", body["project_id"], what="project")
        platform = body["platform"]
        if project["platform"] != platform:
            raise HTTPException(
                status_code=400,
                detail=f"project platform is {project['platform']}, scan platform is {platform}",
            )
        if not body.get("attestation"):
            raise HTTPException(
                status_code=400, detail="attestation is required: you must be authorized to test this target"
            )
        key = body.get("idempotency_key")
        if key:
            hit = self.db.select(
                "scans", {"idempotency_key": eq(key), "owner_id": eq(user.id)}, token=user.token
            )
            if hit:
                return hit[0], [], False  # idempotent replay: the existing scan, nothing is queued twice
        selected = list(dict.fromkeys(body.get("agents") or []))
        unknown = [a for a in selected if a not in ag.SPECS]
        if unknown or not selected:
            raise HTTPException(status_code=400, detail=f"unknown or empty agent selection: {unknown}")
        full, auto = ag.dependency_closure(selected)
        if len(full) > self.s.product_scan_max_agents:
            raise HTTPException(status_code=400, detail="too many agents")
        status = ag.platform_status(self.s, self.android_online())
        for a in full:
            spec = ag.SPECS[a]
            if spec.started_from_repair_center:
                raise HTTPException(
                    status_code=409,
                    detail=f"{spec.name} is started from the Repair Center after findings are validated; it cannot be part of a scan",
                )
            ok, why = status[a][platform]
            if not ok:
                raise HTTPException(
                    status_code=409, detail=f"{spec.name} is unavailable on {platform}: {why}"
                )
        target = str(body["target"])
        if platform == "web":
            try:
                checked = await acheck_url(target, TargetPolicy.from_settings(self.s))
            except TargetNotAllowed as exc:
                raise HTTPException(status_code=403, detail=f"target not allowed: {exc.reason}") from exc
            auth_type, auth_value = "web_host", urlsplit(target).netloc.lower()
            target = target if checked else target
        else:
            apk = self.db.select("apks", {"owner_id": eq(user.id), "sha256": eq(target)}, token=user.token)
            if not apk:
                raise HTTPException(status_code=404, detail="APK not found: upload it first (POST /apks)")
            if not self.android_online():
                raise HTTPException(
                    status_code=409,
                    detail="no Android worker is online: the scan was not created (it is rejected, never simulated)",
                )
            auth_type, auth_value = "android_package", apk[0]["package"]
        authz = self._authorization(user, project["id"], auth_type, auth_value)
        request = {k: body.get(k) for k in ("objective", "expected_behavior", "security_authorization")} | {
            "agents": full
        }
        row = self.db.insert(
            "scans",
            {
                "owner_id": user.id,
                "project_id": project["id"],
                "authorization_id": authz["id"],
                "platform": platform,
                "target": target,
                "status": "queued",
                "enabled_agents": full,
                "idempotency_key": key,
                "request": request,
                "progress": initial_progress(full),
            },
        )[0]
        self.db.insert(
            "agent_runs",
            [{"owner_id": user.id, "scan_id": row["id"], "agent_id": a, "status": "queued"} for a in full],
        )
        audit(
            self.db,
            user.id,
            "scan.create",
            "scan",
            row["id"],
            {"platform": platform, "agents": full, "auto_added": auto},
        )
        Events.add(self.db, user.id, row["id"], "queued", f"scan queued with agents: {', '.join(full)}")
        return row, auto, True

    def _authorization(self, user: AuthUser, project_id: str, ttype: str, value: str) -> dict[str, Any]:
        rows = self.db.select(
            "target_authorizations",
            {
                "project_id": eq(project_id),
                "owner_id": eq(user.id),
                "target_type": eq(ttype),
                "target_value": eq(value),
                "revoked_at": "is.null",
            },
            token=user.token,
        )
        now = datetime.now(UTC)
        for r in rows:
            if (
                not r.get("expires_at")
                or datetime.fromisoformat(r["expires_at"].replace("Z", "+00:00")) > now
            ):
                return r
        return self.db.insert(
            "target_authorizations",
            {
                "owner_id": user.id,
                "project_id": project_id,
                "target_type": ttype,
                "target_value": value,
                "statement": f"Attested by the account owner in the scan request ({now.isoformat()}): authorized to test {value}.",
            },
        )[0]

    # ---------------------------------------------------------------- state changes (service role, after ownership was checked)
    def claim(self, scan_id: str) -> dict[str, Any] | None:
        """Compare-and-set queued -> running: makes task execution idempotent (a redelivered task finds the scan already claimed)."""
        rows = self.db.update(
            "scans",
            {"id": eq(scan_id), "status": eq("queued")},
            {"status": "running", "started_at": now_iso()},
        )
        return rows[0] if rows else None

    def finish(
        self,
        scan_id: str,
        status: str,
        error: str | None,
        progress: dict[str, Any],
        counts: dict[str, Any] | None,
        report: dict[str, Any] | None = None,
    ) -> None:
        patch: dict[str, Any] = {
            "status": status,
            "finished_at": now_iso(),
            "error": error,
            "progress": progress,
            "counts": counts,
        }
        if report is not None:
            patch["report"] = report
        self.db.update("scans", {"id": eq(scan_id), "status": "in.(queued,running)"}, patch)

    def is_cancelled(self, scan_id: str, _cache: dict[str, tuple[float, bool]] = {}) -> bool:  # noqa: B006
        t, v = _cache.get(scan_id, (0.0, False))
        if time.monotonic() - t < 1.5:
            return v
        rows = self.db.select("scans", {"id": eq(scan_id)}, columns="status")
        v = bool(rows) and rows[0]["status"] == "cancelled"
        _cache[scan_id] = (time.monotonic(), v)
        return v

    def counts(self, scan_id: str, findings: list[dict[str, Any]]) -> dict[str, Any]:
        c = {
            k: sum(1 for f in findings if f["category"] == k)
            for k in ("functional", "runtime_error", "ux", "security", "performance")
        }
        c["confirmed"] = sum(1 for f in findings if f["validation_status"] == "confirmed_bug")
        c["false_alarms"] = sum(
            1
            for f in findings
            if f["validation_status"] in ("agent_error", "environment_failure", "expected_behavior")
        )
        fixed = (
            self.db.select(
                "verification_runs",
                {"finding_id": f"in.({','.join(f['id'] for f in findings)})", "fixed": eq("true")},
                columns="id",
            )
            if findings
            else []
        )
        c["verified_repairs"] = len(fixed)
        return c
