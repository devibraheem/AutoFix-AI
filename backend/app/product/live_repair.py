"""A6 and A7 on a LIVE site, when no source code is available (the normal case for a URL scan).

A6 (fix proposal): for each finding the agents reported, an LLM (when a model is configured) or a rule table writes concrete fix advice through the same
`repair.suggest` the Repair Center uses. It is advice: nothing is applied and nothing is claimed to work.
A7 (live re-test): the finding is checked AGAIN against the live site with a read-only request that goes through the public-internet guard (SSRF rules,
GET only, no body):
    * HTTP failures (broken link / route / asset): is the URL still answering with an error?
    * passive security weaknesses (headers, server banner, CORS): does the same `observe` rule that confirmed it still see it?
    * design problems found by A2: the page is measured AGAIN in a real browser (3 screen sizes) and the same check is looked for (slow: runs in the queue, at most MAX_BROWSER_RETESTS per scan).
Everything else (clicks, speed measured by Lighthouse) cannot be re-tested here; A7 says so and gives the reason instead of a verdict.
Every re-test goes through `RetestQueue`: each item is Pending / Running / Completed / Failed, a transient network error is retried with a growing pause, and requests to the same
host are spaced so a re-test never hammers the site. The queue state is pushed to the job so the page shows it live.
With source code, `unified.run_repairs` goes further (real patch + independent verification in a sandbox)."""

from __future__ import annotations

import asyncio
import functools
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urljoin, urlsplit

from app.appsec.confirm import observe
from app.appsec.crawler import ResponseRecord
from app.appsec.remeasure import SEC_VERIFIABLE
from app.config.settings import Settings
from app.evidence.redaction import Redactor
from app.llm import LLMConfig, ManagedLLM, build_provider
from app.llm.errors import LLMNotConfigured
from app.orchestrator.sanitize import sanitize_untrusted
from app.repair.suggest import suggest
from app.safescan.fetch import Deadline, fetch_page
from app.safescan.guard import PublicPolicy

MAX_FINDINGS = 8
MAX_BROWSER_RETESTS = 3
RETRIES = 2  # extra tries after a transient error
BACKOFF_SECONDS = 1.5
HOST_INTERVAL_SECONDS = 1.0
_SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _env(f: dict[str, Any]) -> dict[str, Any]:
    return (f.get("reproduction") or {}).get("environment") or {}


def retest_design(f: dict[str, Any], settings: Settings) -> dict[str, Any]:
    """A7 for an A2 (design) finding: measure the same page again in a real browser and look for the same check."""
    from app.hci.remeasure import PAGE_LEVEL
    from app.safescan.design import run_design_review

    h = _env(f).get("hci") or {}
    page = f.get("affected_resource") or ""
    method = "measure the page again in a real browser at 3 screen sizes and look for the same check"
    if not page.startswith(("http://", "https://")) or not h.get("check_id"):
        return {"method": method, "outcome": "not_retestable", "detail": "the finding has no page address or check to measure again"}
    res = run_design_review(page, settings, pages=[page], max_seconds=120)
    if res.get("status") != "completed":
        return {"method": method, "outcome": "error", "detail": f"the page could not be measured again: {res.get('error') or res.get('status')}"}
    sel = "" if h["check_id"] in PAGE_LEVEL else h.get("selector", "")
    hit = [x for x in res["findings"] if x["check_id"] == h["check_id"] and x["class"] != "uncertain" and (not sel or x["selector"] == sel)]
    return {
        "method": method,
        "outcome": "still_reproducible" if hit else "not_reproduced",
        "detail": f"still measured: {hit[0]['detail'][:200]}" if hit else "the same check did not find this problem in the new measurement",
    }


def _kind(f: dict[str, Any]) -> str:
    env = _env(f)
    if env.get("hci"):
        return "browser"
    if env.get("performance"):
        return "lighthouse"
    return "http"


def _transient(r: dict[str, Any]) -> bool:
    return r.get("outcome") == "error" and "guard" not in str(r.get("detail", ""))


class RetestQueue:
    """A7's work list. `items` is what the page shows; `run` works through it one by one."""

    def __init__(self, on_update: Callable[[list[dict[str, Any]]], None] | None = None, sleep: Callable[[float], None] = time.sleep) -> None:
        self.items: list[dict[str, Any]] = []
        self._on = on_update
        self._sleep = sleep
        self._last: dict[str, float] = {}

    def add(self, finding_id: str, title: str, kind: str) -> dict[str, Any]:
        it = {"finding_id": finding_id, "title": title, "kind": kind, "status": "pending", "attempts": 0, "outcome": None, "detail": None}
        self.items.append(it)
        self._push()
        return it

    def _push(self) -> None:
        if self._on:
            self._on([dict(i) for i in self.items])

    def _space(self, host: str) -> None:
        wait = HOST_INTERVAL_SECONDS - (time.monotonic() - self._last.get(host, 0.0))
        if wait > 0:
            self._sleep(wait)
        self._last[host] = time.monotonic()

    def run(self, item: dict[str, Any], fn: Callable[[], dict[str, Any]], host: str, stopped: Callable[[], bool]) -> dict[str, Any]:
        item["status"] = "running"
        self._push()
        result: dict[str, Any] = {"method": None, "outcome": "error", "detail": "not run"}
        for attempt in range(RETRIES + 1):
            if stopped():
                result = {"method": None, "outcome": "error", "detail": "stopped by you"}
                break
            item["attempts"] = attempt + 1
            self._space(host)
            try:
                result = fn()
            except Exception as exc:  # noqa: BLE001
                result = {"method": None, "outcome": "error", "detail": f"{type(exc).__name__}: {str(exc)[:160]}"}
            if not _transient(result) or attempt == RETRIES:
                break
            item["detail"] = f"try {attempt + 1} failed ({result['detail'][:80]}); trying again"
            self._push()
            self._sleep(BACKOFF_SECONDS * (attempt + 1))
        item["status"] = "failed" if result["outcome"] == "error" else "completed"
        item["outcome"], item["detail"] = result["outcome"], result["detail"]
        self._push()
        return result


def retest_live(f: dict[str, Any], base_url: str, policy: PublicPolicy | None = None) -> dict[str, Any]:
    """A7 without source code. Returns {method, outcome, detail}; outcome is still_reproducible | not_reproduced | not_retestable | error."""
    env = _env(f)
    sig = env.get("signature") or {}
    kind = env.get("kind") or sig.get("kind")
    sec = env.get("security") or {}
    resource = sig.get("resource_url") or f.get("affected_resource") or ""
    url = urljoin(base_url, resource) if resource else ""
    if kind in ("http_error", "api_error", "resource_error") and (sig.get("method") or "GET").upper() in ("GET", "HEAD"):
        method = "GET the failing address again"
        check = "http"
    elif sec.get("wtype") in SEC_VERIFIABLE and not str(sec.get("wtype")).startswith("cookie."):
        method = f"GET the page again and apply the same rule that found it ({sec['wtype']})"
        check = "sec"
    else:
        return {
            "method": None,
            "outcome": "not_retestable",
            "detail": "A7 checks a problem by repeating the request that found it. This one was found by a real browser (a click, the page layout or a speed measurement), "
            "so repeating a request cannot show it again. It was NOT re-tested in this scan, and that is not a failure. "
            f"What A5 concluded earlier: '{f.get('validation_status', 'unvalidated')}'. After you apply a fix, scan again to compare.",
        }
    if not url.startswith(("http://", "https://")):
        return {"method": method, "outcome": "not_retestable", "detail": "the finding has no web address to re-request"}
    res = fetch_page(url, policy, timeout=10.0, max_bytes=300_000, deadline=Deadline(25.0))
    if res.blocked:
        return {"method": method, "outcome": "error", "detail": f"refused by the public-internet guard: {res.blocked}"}
    if check == "http":
        if res.status is None:
            return {"method": method, "outcome": "still_reproducible", "detail": f"no answer: {res.error or 'connection failed'}"}
        bad = res.status >= 400
        return {
            "method": method,
            "outcome": "still_reproducible" if bad else "not_reproduced",
            "detail": f"the address answered {res.status} now" + ("" if bad else "; it may have been fixed or the failure may be intermittent"),
        }
    if res.status is None:
        return {"method": method, "outcome": "error", "detail": f"the page could not be read: {res.error or 'no answer'}"}
    rec = ResponseRecord(url=res.final_url or url, status=res.status, headers=list(res.headers), body=res.body.decode("utf-8", "replace")[:100_000])
    present, why = observe(str(sec["wtype"]), rec, "")
    return {
        "method": method,
        "outcome": "still_reproducible" if present else "not_reproduced",
        "detail": f"still observed: {why}" if present else "the weakness is not observed in the live response now",
    }


def _evidence(f: dict[str, Any], redactor: Redactor) -> list[str]:
    rep = f.get("reproduction") or {}
    parts = [f.get("description", "")]
    if rep.get("actual"):
        parts.append(f"actual: {rep['actual']}")
    if rep.get("steps"):
        parts.append("steps: " + " | ".join(map(str, rep["steps"])))
    return [sanitize_untrusted(p, 1500, redactor)[0] for p in parts if p]


def run_live_fixes(
    settings: Settings,
    rows: list[dict[str, Any]],
    base_url: str,
    stopped: Callable[[], bool],
    *,
    policy: PublicPolicy | None = None,
    provider: Any = None,
    on_queue: Callable[[list[dict[str, Any]]], None] | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """A6 proposals + A7 live re-tests for the worst findings of the agents' run."""
    rows = sorted((r for r in rows if r.get("severity") != "info"), key=lambda r: _SEV.get(r.get("severity", "info"), 4))
    chosen, left = rows[:MAX_FINDINGS], rows[MAX_FINDINGS:]
    try:
        prov = provider or build_provider(settings, fallback=True)
    except LLMNotConfigured:
        prov = None
    llm = ManagedLLM(prov, LLMConfig.from_settings(settings), is_cancelled=stopped) if prov else None
    redactor = Redactor()
    items: list[dict[str, Any]] = []
    queue = RetestQueue(on_queue, sleep)
    host = urlsplit(base_url).netloc
    slots = {r["id"]: queue.add(r["id"], r["title"], _kind(r)) for r in chosen}
    browser_used = 0
    for r in chosen:
        if stopped():
            break
        f = {
            "title": r["title"],
            "description": r.get("description", ""),
            "reproduction": r.get("reproduction") or {},
            "validation_status": r.get("validation_status", "unvalidated"),
            "affected_resource": r.get("affected_resource", ""),
        }
        try:
            a6 = asyncio.run(suggest(f, _evidence(f, redactor), llm, redactor))
        except Exception as exc:  # noqa: BLE001 - reported, the other findings go on
            a6 = {"source": "error", "summary": f"{type(exc).__name__}: {str(exc)[:160]}", "fixes": []}
        slot = slots[r["id"]]
        if slot["kind"] == "browser" and browser_used >= MAX_BROWSER_RETESTS:
            a7 = {"method": None, "outcome": "not_retestable", "detail": f"only the {MAX_BROWSER_RETESTS} most severe design problems are measured again per scan (each takes a real browser run); this one was not re-tested"}
            slot.update(status="completed", outcome="not_retestable", detail=a7["detail"])
            queue._push()  # noqa: SLF001
        elif slot["kind"] == "browser":
            browser_used += 1
            a7 = queue.run(slot, functools.partial(retest_design, f, settings), host, stopped)
        else:
            a7 = queue.run(slot, functools.partial(retest_live, f, base_url, policy), host, stopped)
        items.append(
            {
                "finding_id": r["id"],
                "title": r["title"],
                "category": r["category"],
                "severity": r["severity"],
                "validation_status": r.get("validation_status", "unvalidated"),
                "a6": a6,
                "a7": a7,
            }
        )
    return {
        "mode": "live",
        "host": urlsplit(base_url).netloc,
        "items": items,
        "queue": [dict(i) for i in queue.items],
        "not_covered": len(left),
        "note": "A6 text is advice, not an applied or tested change. A7 re-checks the live site with read-only requests; it cannot prove that a fix works until you apply one and scan again.",
    }
