"""Saved crawls: checkpoint and resume (Phase A).

A crawl is a `crawl_jobs` row. While it runs, the pages already read are appended to `crawl_pages` and the list of addresses still waiting is saved in
`crawl_jobs.state`, at most every few seconds (and always at the end). If the server stops, the time budget ends or the user stops the scan, the job keeps its
status (`interrupted` / `partial` / `stopped`) and `load` returns everything needed to CONTINUE: nothing already read is requested again.

`CrawlSink` is the small interface `crawl()` uses, so the crawler is tested without a database (`MemorySink`) and with one (`CrawlStore`)."""

from __future__ import annotations

import dataclasses
import time
from typing import Any, Protocol

from app.product.db import Supa, eq
from app.safescan.crawl import CrawledPage
from app.safescan.html_checks import Page

CHECKPOINT_SECONDS = 5.0
_PAGE_FIELDS = {f.name for f in dataclasses.fields(Page)}
_CP_FIELDS = {f.name for f in dataclasses.fields(CrawledPage)}


def page_to_dict(cp: CrawledPage) -> dict[str, Any]:
    return dataclasses.asdict(cp)  # tuples become lists; `page_from_dict` turns them back


def page_from_dict(d: dict[str, Any]) -> CrawledPage:
    d = {k: v for k, v in d.items() if k in _CP_FIELDS}
    p = d.get("page")
    if p is not None:
        p = {k: v for k, v in p.items() if k in _PAGE_FIELDS}
        p["anchors"] = [tuple(a) for a in p.get("anchors", [])]
        d["page"] = Page(**p)
    d["hops"] = [tuple(h) for h in d.get("hops", [])]
    return CrawledPage(**d)


class CrawlSink(Protocol):
    def checkpoint(self, state: dict[str, Any], new_pages: list[CrawledPage], counters: dict[str, Any], *, force: bool = False) -> None: ...


class MemorySink:
    """Same behaviour as the database store, in memory (tests)."""

    def __init__(self) -> None:
        self.state: dict[str, Any] = {}
        self.pages: list[CrawledPage] = []
        self.counters: dict[str, Any] = {}
        self.checkpoints = 0

    def checkpoint(self, state: dict[str, Any], new_pages: list[CrawledPage], counters: dict[str, Any], *, force: bool = False) -> None:  # noqa: ARG002
        self.state, self.counters = state, counters
        self.pages.extend(new_pages)
        self.checkpoints += 1


class CrawlStore:
    def __init__(self, db: Supa, owner_id: str, job_id: str, *, segments: int = 1) -> None:
        self.db, self.owner_id, self.job_id, self.segments = db, owner_id, job_id, segments
        self._buffer: list[CrawledPage] = []
        self._last = 0.0

    # ------------------------------------------------------------------ create / load
    @classmethod
    def create(cls, db: Supa, owner_id: str, url: str) -> CrawlStore:
        row = db.insert("crawl_jobs", {"owner_id": owner_id, "url": url, "status": "running"})[0]
        return cls(db, owner_id, row["id"])

    @classmethod
    def load(cls, db: Supa, owner_id: str, job_id: str) -> tuple[CrawlStore, dict[str, Any], list[CrawledPage], str]:
        """Returns (store, saved state, pages already read, url). Raises LookupError when the job is not this user's, ValueError when it is still running."""
        rows = db.select("crawl_jobs", {"id": eq(job_id), "owner_id": eq(owner_id)})
        if not rows:
            raise LookupError("crawl not found")
        job = rows[0]
        if job["status"] == "running":
            raise ValueError("this crawl is still running")
        pages: list[CrawledPage] = []
        last = 0
        while True:
            chunk = db.select("crawl_pages", {"job_id": eq(job_id), "id": f"gt.{last}"}, columns="id,data", order="id.asc", limit=500)
            if not chunk:
                break
            pages.extend(page_from_dict(c["data"]) for c in chunk)
            last = chunk[-1]["id"]
        seg = int(job.get("segments") or 1) + 1
        db.update("crawl_jobs", {"id": eq(job_id)}, {"status": "running", "segments": seg, "error": None, "heartbeat_at": _now()})
        return cls(db, owner_id, job_id, segments=seg), job.get("state") or {}, pages, job["url"]

    # ------------------------------------------------------------------ progress
    def checkpoint(self, state: dict[str, Any], new_pages: list[CrawledPage], counters: dict[str, Any], *, force: bool = False) -> None:
        self._buffer.extend(new_pages)
        if not force and time.monotonic() - self._last < CHECKPOINT_SECONDS:
            return
        self._last = time.monotonic()
        buf = self._buffer
        while buf:  # a chunk leaves the buffer only after it is saved, so a failed write loses nothing
            chunk = buf[:25]
            self.db.insert("crawl_pages", [{"job_id": self.job_id, "owner_id": self.owner_id, "data": page_to_dict(p)} for p in chunk])
            del buf[:25]
        self.db.update(
            "crawl_jobs",
            {"id": eq(self.job_id)},
            {"state": state, "counters": counters, "pages_saved": counters.get("crawled", 0), "heartbeat_at": _now(), "updated_at": _now()},
        )

    def finish(self, status: str, error: str | None = None, safe_scan_id: str | None = None) -> None:
        patch: dict[str, Any] = {"status": status, "error": error, "updated_at": _now(), "heartbeat_at": _now()}
        if safe_scan_id:
            patch["safe_scan_id"] = safe_scan_id
        self.db.update("crawl_jobs", {"id": eq(self.job_id)}, patch)


def mark_interrupted(db: Supa) -> int:
    """At server start: every crawl still `running` was running in a process that no longer exists."""
    rows = db.update("crawl_jobs", {"status": eq("running")}, {"status": "interrupted", "error": "the server stopped while this crawl was running; it can be continued", "updated_at": _now()})
    return len(rows)


def _now() -> str:
    from datetime import UTC, datetime

    return datetime.now(UTC).isoformat()
