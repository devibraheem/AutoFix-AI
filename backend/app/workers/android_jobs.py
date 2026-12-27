"""Job queue between the backend and the external Android worker.

The worker connects OUT to the backend (HTTPS) and leases jobs; nothing on the developer's computer (adb, Appium, device) is reachable from the network.
At most ONE job is leased/running at a time (one physical device, one scan at a time); a lease that is not renewed in time is expired (timeout) and a
cancel request reaches the worker through its next event call.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any

from app.schemas.models import new_id

LEASE_SECONDS = 60  # renewed by every worker event call
MAX_QUEUED = 20


class QueueFull(Exception):
    pass


@dataclass
class JobRecord:
    job_id: str
    job: dict[str, Any]
    status: str = "queued"  # queued | leased | running | completed | failed | cancelled | timed_out | rejected | device_unavailable
    created_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    lease_expires: float = 0.0
    worker_id: str = ""
    cancel_requested: bool = False
    events: list[dict[str, Any]] = field(default_factory=list)
    report: dict[str, Any] | None = None
    error: str = ""


class AndroidJobQueue:
    def __init__(self, clock: Any = time.time) -> None:
        self._jobs: dict[str, JobRecord] = {}
        self._lock = threading.Lock()
        self.clock = clock
        self.worker: dict[str, Any] = {}

    def submit(self, job: dict[str, Any]) -> JobRecord:
        with self._lock:
            if sum(1 for j in self._jobs.values() if j.status == "queued") >= MAX_QUEUED:
                raise QueueFull("too many queued Android scans")
            rec = JobRecord(job_id=job.get("job_id") or new_id(), job=job)
            rec.job["job_id"] = rec.job_id
            self._jobs[rec.job_id] = rec
            return rec

    def get(self, job_id: str) -> JobRecord | None:
        with self._lock:
            self._expire()
            return self._jobs.get(job_id)

    def _expire(self) -> None:
        now = self.clock()
        for j in self._jobs.values():
            if j.status in ("leased", "running") and j.lease_expires < now:
                j.status, j.error, j.finished_at = (
                    "timed_out",
                    "the worker stopped reporting (lease expired)",
                    now,
                )

    def lease(self, worker_id: str) -> JobRecord | None:
        with self._lock:
            self._expire()
            if any(j.status in ("leased", "running") for j in self._jobs.values()):
                return None  # one scan at a time on the single device
            for j in sorted(self._jobs.values(), key=lambda x: x.created_at):
                if j.status == "queued":
                    j.status, j.worker_id, j.lease_expires = "leased", worker_id, self.clock() + LEASE_SECONDS
                    return j
            return None

    def event(self, job_id: str, worker_id: str, event: dict[str, Any]) -> JobRecord | None:
        with self._lock:
            j = self._jobs.get(job_id)
            if j is None or j.worker_id != worker_id or j.status not in ("leased", "running"):
                return None
            j.status, j.lease_expires = "running", self.clock() + LEASE_SECONDS
            j.events.append({"at": self.clock(), **{k: event[k] for k in ("phase", "message") if k in event}})
            del j.events[:-200]
            return j

    def complete(self, job_id: str, worker_id: str, report: dict[str, Any]) -> bool:
        with self._lock:
            j = self._jobs.get(job_id)
            if j is None or j.worker_id != worker_id or j.status not in ("leased", "running"):
                return False
            j.report, j.finished_at = report, self.clock()
            st = str(report.get("status", "completed"))
            j.status = (
                st
                if st in ("completed", "failed", "cancelled", "rejected", "device_unavailable", "timed_out")
                else "completed"
            )
            j.error = str(report.get("error", ""))
            return True

    def cancel(self, job_id: str) -> JobRecord | None:
        with self._lock:
            j = self._jobs.get(job_id)
            if j is None:
                return None
            if j.status == "queued":
                j.status, j.finished_at = "cancelled", self.clock()
            elif j.status in ("leased", "running"):
                j.cancel_requested = True
            return j

    def hello(self, worker_id: str, info: dict[str, Any]) -> None:
        with self._lock:
            self.worker = {"worker_id": worker_id, "last_seen": self.clock(), **info}

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            self._expire()
            w = dict(self.worker)
            online = bool(w) and self.clock() - w.get("last_seen", 0) < 90
            return {
                "worker_online": online,
                "worker": w,
                "queued": sum(1 for j in self._jobs.values() if j.status == "queued"),
                "running": sum(1 for j in self._jobs.values() if j.status in ("leased", "running")),
            }


_queue: AndroidJobQueue | None = None


def get_queue() -> AndroidJobQueue:
    global _queue
    if _queue is None:
        _queue = AndroidJobQueue()
    return _queue
