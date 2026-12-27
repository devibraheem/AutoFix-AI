"""Background Simple Scans: a whole-site crawl takes minutes, longer than a browser request should wait.

A job runs in a thread of this server process and keeps only a small progress record in memory (no report data, no pictures). The finished report is saved
by the caller exactly as before. Limits: one running job per user, a few overall, finished records forgotten after an hour.
Limitation: records live in this process, so a server restart loses running jobs, and several server processes would not see each other's jobs
(a shared store such as Redis would be needed for that)."""

from __future__ import annotations

import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

MAX_RUNNING_TOTAL = 6
KEEP_SECONDS = 3600


class Cancelled(Exception):
    pass


class JobRefused(Exception):
    pass


@dataclass
class Job:
    id: str
    owner: str
    url: str
    status: str = "running"  # running | done | failed | cancelled
    phase: str = "starting"
    pages_done: int = 0
    pages_found: int = 0
    current_url: str | None = None
    started: float = field(default_factory=time.time)
    ended: float | None = None
    result: dict[str, Any] | None = None
    error: str | None = None
    cancel: threading.Event = field(default_factory=threading.Event)
    stages: list[dict[str, Any]] = field(default_factory=list)  # unified scan: one entry per pipeline stage
    scan_id: str | None = None  # the saved scan record, known as soon as the first stage finished
    crew: Any = None  # a CrewRun while the AI crew works (live trace)
    coverage: dict[str, Any] = field(default_factory=dict)  # live crawl counters for the dashboard
    crawl_id: str | None = None  # the saved crawl (can be continued)
    retests: list[dict[str, Any]] = field(default_factory=list)  # A7's live work list (pending/running/completed/failed)

    def view(self) -> dict[str, Any]:
        v: dict[str, Any] = {
            "id": self.id,
            "status": self.status,
            "phase": self.phase,
            "pages_done": self.pages_done,
            "pages_found": self.pages_found,
            "current_url": self.current_url,
            "elapsed_seconds": round((self.ended or time.time()) - self.started, 1),
        }
        if self.coverage:
            v["coverage"] = dict(self.coverage)
        if self.retests:
            v["retests"] = list(self.retests)
        if self.crawl_id:
            v["crawl_id"] = self.crawl_id
        if self.stages:
            v["stages"] = [dict(x) for x in self.stages]
            v["scan_id"] = self.scan_id
        if self.status == "done":
            v["scan"] = self.result
        if self.error:
            v["error"] = self.error
        return v


_jobs: dict[str, Job] = {}
_lock = threading.Lock()


def _forget_old() -> None:
    now = time.time()
    for k in [k for k, j in _jobs.items() if j.ended and now - j.ended > KEEP_SECONDS]:
        del _jobs[k]


def start(owner: str, url: str, runner: Callable[[Any], dict[str, Any]]) -> Job:
    """`runner(progress)` does the scan and returns what the page should show. It may raise; the error text is kept on the job."""
    with _lock:
        _forget_old()
        running = [j for j in _jobs.values() if j.status == "running"]
        if any(j.owner == owner for j in running):
            raise JobRefused("you already have a scan running; wait for it to finish or stop it")
        if len(running) >= MAX_RUNNING_TOTAL:
            raise JobRefused("the server is busy with other scans, try again in a few minutes")
        job = Job(id=uuid.uuid4().hex, owner=owner, url=url)
        _jobs[job.id] = job

    class Progress:
        """Callable passed to the scan. Stopping before the first page is read cancels the scan; stopping later makes the crawler stop
        and the scan finish with the pages read so far (the report says it is partial)."""

        def __call__(self, phase: str, done: int, found: int, current: str | None) -> None:
            if job.cancel.is_set() and phase == "starting":
                raise Cancelled
            job.phase, job.pages_done, job.pages_found, job.current_url = phase, done, found, current

        def stopped(self) -> bool:
            return job.cancel.is_set()

        def stats(self, counters: dict[str, Any]) -> None:
            job.coverage = counters

    progress = Progress()
    progress.job = job  # type: ignore[attr-defined]  # the unified scan reads and fills the stage list

    def work() -> None:
        try:
            job.result = runner(progress)
            job.status = "done"
        except Cancelled:
            job.status = "cancelled"
        except Exception as exc:  # noqa: BLE001 - the user sees a short reason, details stay in the server log
            job.status, job.error = "failed", f"the scan could not be completed ({type(exc).__name__})"
        finally:
            job.ended = time.time()

    threading.Thread(target=work, name=f"safescan-{job.id[:8]}", daemon=True).start()
    return job


def get(owner: str, job_id: str) -> Job | None:
    with _lock:
        j = _jobs.get(job_id)
    return j if j and j.owner == owner else None
