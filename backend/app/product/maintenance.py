"""Interrupted-job recovery and data retention."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from app.config.settings import Settings
from app.product import queueing
from app.product.db import Supa, eq
from app.product.service import Events, audit, now_iso


def delete_scan_files(db: Supa, owner_id: str, scan_id: str) -> int:
    n = 0
    for bucket in ("evidence", "reports"):
        paths = db.list_prefix(bucket, f"{owner_id}/{scan_id}")
        db.remove(bucket, paths)
        n += len(paths)
    return n


def recover_interrupted(settings: Settings, db: Supa | None = None, min_age_seconds: int = 120) -> int:
    """Scans that are `running` but whose worker stopped reporting (no heartbeat) are marked failed with an explicit reason; they are never left running forever
    and never reported as completed. Android scans are recovered against the in-memory job queue (a backend restart loses it)."""
    from app.workers.android_jobs import get_queue

    db = db or Supa(settings)
    n = 0
    q = get_queue()
    for row in db.select(
        "scans",
        {"status": "in.(running,queued)"},
        columns="id,owner_id,platform,status,started_at,created_at,progress",
    ):
        age = datetime.now(UTC) - datetime.fromisoformat(
            (row.get("started_at") or row["created_at"]).replace("Z", "+00:00")
        )
        if age < timedelta(seconds=min_age_seconds):
            continue
        if row["platform"] == "android":
            rec = q.get(row["id"])
            if rec is not None and rec.status not in (
                "completed",
                "failed",
                "cancelled",
                "timed_out",
                "rejected",
                "device_unavailable",
            ):
                continue
            reason = "interrupted: the backend restarted or the worker job record was lost"
        else:
            if row["status"] == "queued" or queueing.alive(settings, row["id"]):
                continue
            reason = "interrupted: the worker running this scan stopped reporting (crashed or was shut down)"
        prog = row.get("progress") or {"agents": []}
        for c in prog.get("agents", []):
            if c["state"] in ("running", "queued"):
                c.update(
                    state="failed" if c["state"] == "running" else "skipped",
                    detail=reason,
                    finished_at=now_iso(),
                )
        db.update(
            "scans",
            {"id": eq(row["id"]), "status": "in.(running,queued)"},
            {"status": "failed", "finished_at": now_iso(), "error": reason, "progress": prog},
        )
        Events.add(db, row["owner_id"], row["id"], "failed", reason)
        audit(
            db,
            row["owner_id"],
            "scan.recovered_as_failed",
            "scan",
            row["id"],
            {"reason": reason},
            actor="system",
        )
        n += 1
    return n


def purge_expired(settings: Settings, db: Supa | None = None) -> int:
    """Data retention: deletes finished scans (and their private files) older than the owner's retention_days."""
    db = db or Supa(settings)
    n = 0
    for p in db.select("profiles", columns="id,retention_days"):
        cutoff = (datetime.now(UTC) - timedelta(days=int(p["retention_days"]))).isoformat()
        for s in db.select(
            "scans",
            {
                "owner_id": eq(p["id"]),
                "created_at": f"lt.{cutoff}",
                "status": "in.(completed,failed,cancelled)",
            },
            columns="id",
        ):
            from app.product.repairs import cleanup_for_rows

            cleanup_for_rows(
                settings, db.select("repairs", {"scan_id": eq(s["id"])}, columns="id,workspace_path")
            )
            delete_scan_files(db, p["id"], s["id"])
            db.delete("scans", {"id": eq(s["id"])})
            audit(
                db,
                p["id"],
                "scan.purged_by_retention",
                "scan",
                s["id"],
                {"retention_days": p["retention_days"]},
                actor="system",
            )
            n += 1
    return n


def recover_interrupted_repairs(
    settings: Settings, db: Supa | None = None, min_age_seconds: int = 120
) -> int:
    """Repair runs stuck in `running` whose worker stopped heartbeating are marked failed (never left running, never reported as verified)."""
    db = db or Supa(settings)
    n = 0
    for row in db.select("repairs", {"status": eq("running")}, columns="id,owner_id,started_at,created_at"):
        age = datetime.now(UTC) - datetime.fromisoformat(
            (row.get("started_at") or row["created_at"]).replace("Z", "+00:00")
        )
        if age < timedelta(seconds=min_age_seconds) or queueing.alive(settings, row["id"]):
            continue
        reason = "interrupted: the worker running this repair stopped reporting (crashed or was shut down)"
        db.update(
            "repairs",
            {"id": eq(row["id"]), "status": eq("running")},
            {"status": "failed", "reason": reason, "finished_at": now_iso()},
        )
        audit(
            db,
            row["owner_id"],
            "repair.recovered_as_failed",
            "repair",
            row["id"],
            {"reason": reason},
            actor="system",
        )
        n += 1
    return n


def expire_repair_workspaces(settings: Settings, db: Supa | None = None, days: int = 7) -> int:
    """A verified patch waiting for approval keeps a temporary clone on the worker; after `days` it is removed (the diff stays, publication then needs a re-run)."""
    from app.product.repairs import cleanup_workspace

    db = db or Supa(settings)
    cutoff = (datetime.now(UTC) - timedelta(days=days)).isoformat()
    rows = db.select(
        "repairs",
        {"workspace_path": "not.is.null", "finished_at": f"lt.{cutoff}"},
        columns="id,workspace_path",
    )
    for r in rows:
        cleanup_workspace(settings, r)
        db.update("repairs", {"id": eq(r["id"])}, {"workspace_path": None})
    return len(rows)
