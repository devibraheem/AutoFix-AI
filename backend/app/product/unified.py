"""The ONE scan. A single job runs every part of AutoFix on a URL and leaves one report.

Level 1 (every public URL, read-only: one GET per page, nothing clicked, typed or submitted):
    crawl + analysers  ->  rendered-page check (browser, JavaScript on)  ->  verification of every finding  ->  A2 design/usability (read-only)
Level 3 (only when Level 2 ran AND the user gave the site's source code and attested to being allowed to modify it): A6 proposes a patch for each AIBV-confirmed
defect, A7 re-tests it independently; the result waits for the user's approval. Nothing is merged or deployed.
Level 2 (only when the user attests authorization AND the server policy accepts the host; the existing `scans` pipeline, unchanged):
    orchestrator (LLM planner or heuristic fallback) -> A1 explore -> A5 AIBV validation -> A2 -> A3 security -> A4 performance
Crew (LLM, over the findings of BOTH levels): Planner -> Investigator -> Skeptic -> Reporter.

Every stage is recorded in `report["pipeline"]` as completed / skipped (with the reason) / failed (with the reason). Nothing is simulated: a stage that
could not run says so. The database rule that a `scans` row needs an active authorization is NOT touched: a scan without authorization only has a
`safe_scans` row, and Level 2 adds the linked `scans` row.
"""

from __future__ import annotations

import asyncio
import copy
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from fastapi import HTTPException

from app.config.settings import Settings
from app.product import agents as ag
from app.product import live_repair, visitor_safety
from app.product import repairs as rp
from app.product.auth import AuthUser
from app.product.db import eq
from app.product.service import ProductService, audit
from app.safescan import jobs as safe_jobs
from app.safescan import run_safe_scan
from app.safescan.browser_check import browser_recheck, run_browser_check
from app.safescan.crawl_store import CrawlStore
from app.safescan.crew import CrewRun, run_crew
from app.safescan.design import pick_pages, run_design_review
from app.safescan.guard import PublicPolicy
from app.safescan.scan import Findings, summarize
from app.safescan.verify import verify_report

PIPELINE_VERSION = "unified-1"
ACTIVE_OFF = "switched off by the server setting ACTIVE_AGENTS_ENABLED=false: the orchestrator agents (they browse the site, click safe controls and run passive security and speed measurements) did not run. The read-only checks (visitor-data, scam signs, browser, design, AI crew) still ran."
MAX_REPAIRS = 3  # repairs started per scan (each one clones, builds and tests the source)
REPAIR_WAIT_SECONDS = 1200.0  # how long one repair is waited for
REPAIR_POLL_SECONDS = 3.0
DEEP_AGENTS = ["a1_functional", "a2_hci", "a3_security", "a4_performance", "a5_validation"]

STAGES: list[tuple[str, str, str, str]] = [
    ("crawl", "Crawler and page analysers", "read_only", "Reads the site page by page and checks trust, security headers, accessibility, privacy and content."),
    ("browser", "Rendered page check", "read_only", "Opens pages in a real browser with JavaScript on (no clicks, no typing)."),
    ("verify", "Finding verification", "read_only", "Reads the affected places again and marks each finding confirmed, suspected or needs review."),
    ("orchestrator", "Orchestrator + A1 + A5 + A2 + A3 + A4", "authorized", "LLM-planned exploration, AIBV validation, design, passive security and Lighthouse performance."),
    ("repair", "A6 Repair + A7 Verification", "authorized", "A6 writes a fix proposal for each finding and A7 re-tests it on the live site. With your source code, A6 also patches a copy and A7 verifies it in a sandbox. Never merges or deploys."),
    ("design", "A2 design and usability (read-only)", "read_only", "Measures contrast, text size, tap targets, overflow and focus at three screen sizes."),
    ("crew", "AI crew (Planner, Investigator, Skeptic, Reporter)", "read_only", "Four LLM agents analyse the findings of every level and are checked by the Skeptic."),
]


class Pipeline:
    """The stage list shown live (job.stages) and saved with the report (report["pipeline"])."""

    def __init__(self, job: Any | None) -> None:
        self.rows: list[dict[str, Any]] = [
            {
                "id": sid,
                "name": name,
                "level": level,
                "does": does,
                "status": "pending",
                "detail": None,
                "seconds": None,
            }
            for sid, name, level, does in STAGES
        ]
        self._t: dict[str, float] = {}
        if job is not None:
            job.stages = self.rows  # the job view reads this list

    def get(self, sid: str) -> dict[str, Any]:
        return next(r for r in self.rows if r["id"] == sid)

    def start(self, sid: str, detail: str | None = None) -> None:
        self._t[sid] = time.perf_counter()
        r = self.get(sid)
        r["status"], r["detail"] = "running", detail

    def done(self, sid: str, status: str, detail: str | None = None) -> None:
        r = self.get(sid)
        r["status"], r["detail"] = status, detail
        if sid in self._t:
            r["seconds"] = round(time.perf_counter() - self._t[sid], 1)

    def skip(self, sid: str, why: str) -> None:
        self.done(sid, "skipped", why)

    def snapshot(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.rows]


# ---------------------------------------------------------------------------------------------------- applying stage results to the report
def apply_browser(report: dict[str, Any], res: dict[str, Any]) -> dict[str, Any]:
    keep = [x for x in report.get("findings", []) if x.get("agent") != "browser"]
    f = Findings()
    f.items = keep
    for it in res["findings"]:
        f.add(
            it["id"], it["category"], it["severity"], it["title"], it["detail"], it["evidence"],
            agent="browser", pages=it["pages"], locations=it["locations"],
        )
    n = len([x for x in f.items if x["agent"] == "browser"])
    agents = [
        {
            **a,
            "status": "completed",
            "findings": n,
            "detail": f"{len(res['pages'])} page(s) opened with JavaScript on",
            "checks": ["console errors", "script errors", "failed files", "broken images", "content built by JavaScript"],
        }
        if a["id"] == "browser"
        else a
        for a in report.get("agents", [])
    ]
    browser = {k: res[k] for k in ("pages", "skipped", "js_links", "js_links_total", "seconds")}
    return {
        **report,
        "findings": f.items,
        "summary": summarize(f.items, forced_strong=bool((report.get("reputation") or {}).get("listed"))),
        "agents": agents,
        "browser": browser,
    }


def apply_design(report: dict[str, Any], design: dict[str, Any]) -> dict[str, Any]:
    design = {k: v for k, v in design.items() if k != "_shots"}  # pictures are never stored
    ok = design["status"] == "completed"
    agents = [
        {
            **a,
            "status": "completed" if ok else "failed",
            "findings": len(design["findings"]),
            "detail": f"{len(design['pages'])} page(s) opened at 3 screen sizes" if ok else design.get("error"),
            "checks": ["contrast", "text size", "tap targets", "overflow", "overlaps", "keyboard focus", "labels", "heading structure"],
        }
        if a["id"] == "hci"
        else a
        for a in report.get("agents", [])
    ]
    return {**report, "design": design, "agents": agents}


def _deep_findings(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The orchestrator's findings in the shape of the unified report (every field comes from the saved `findings` rows)."""
    out = []
    for r in rows:
        res = r.get("affected_resource") or ""
        out.append(
            {
                "id": f"deep-{r['id']}",
                "category": r["category"],
                "severity": r["severity"],
                "title": r["title"],
                "detail": r.get("description") or "",
                "evidence": {
                    "affected_resource": res,
                    "confidence": r.get("confidence"),
                    "validation_status": r.get("validation_status"),
                    "repair_eligible": bool(r.get("repair_eligible")),
                    "evidence_ids": r.get("evidence_ids") or [],
                    "wtype": (((r.get("reproduction") or {}).get("environment") or {}).get("security") or {}).get("wtype"),
                },
                "agent": r["source_agent"],
                "level": "authorized",
                "pages": [res] if res.startswith("http") else [],
                "locations": [],
                "locations_total": 0,
                "scan_finding_id": r["id"],
            }
        )
    return out


def deep_section(scan: dict[str, Any], findings: list[dict[str, Any]], skipped: dict[str, str]) -> dict[str, Any]:
    cards = {c["agent_id"]: c for c in (scan.get("progress") or {}).get("agents", [])}
    agents: list[dict[str, Any]] = []
    for a in DEEP_AGENTS:
        if a in skipped:
            agents.append({"agent_id": a, "state": "skipped", "detail": skipped[a], "findings_count": None})
        else:
            c = cards.get(a) or {}
            agents.append(
                {
                    "agent_id": a,
                    "state": c.get("state", "skipped"),
                    "detail": c.get("detail"),
                    "findings_count": sum(1 for f in findings if f["agent"] == a),
                    "duration_seconds": c.get("duration_seconds"),
                }
            )
    return {
        "scan_id": scan["id"],
        "status": scan["status"],
        "error": scan.get("error"),
        "counts": scan.get("counts"),
        "agents": agents,
        "findings": len(findings),
    }


def _ensure_project(svc: ProductService, user: AuthUser, host: str) -> dict[str, Any]:
    name = f"Scan: {host}"[:200]
    rows = svc.db.select("projects", {"owner_id": eq(user.id), "name": eq(name), "platform": eq("web")}, token=user.token)
    if rows:
        return rows[0]
    return svc.db.insert("projects", {"owner_id": user.id, "name": name, "platform": "web"})[0]


def _run_orchestrator(
    settings: Settings,
    svc: ProductService,
    user: AuthUser,
    url: str,
    security_authorization: dict[str, Any] | None,
    objective: str | None,
    run_scan: Callable[[Settings, str, ProductService], str],
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, str], str | None]:
    """Creates the linked `scans` row through the normal service (attestation, server host policy, dependency rules) and runs it.
    Returns (scan row, deep findings, agents skipped with reason, refusal reason). A refusal means Level 2 did not run."""
    status = ag.platform_status(settings, False)
    skipped = {a: status[a]["web"][1] for a in DEEP_AGENTS if not status[a]["web"][0]}
    if not settings.deep_security_enabled:
        skipped["a3_security"] = "switched off for now: the scan's security view is the read-only visitor-data check (what the site asks visitors for and whether it is sent safely)"
    agents = [a for a in DEEP_AGENTS if a not in skipped]
    if "a1_functional" not in agents:
        return None, [], skipped, "the functional agent is not available on this server"
    project = _ensure_project(svc, user, urlsplit(url).netloc.lower())
    if security_authorization is None and "a3_security" in agents:
        # No ownership proof is asked for: the scan form states that the user accepts the Terms. A3 records this as a documented authorization
        # (recorded, not verified; the report says so) and stays passive (GET only, scope-restricted egress).
        security_authorization = {
            "basis": "documented_authorization",
            "reference": "scan submitted through the Auto Detect & Fix scan form; account Terms accepted by the user (not independently verified)",
            "authorized_by": user.email or "account owner",
            "scope_domains": [urlsplit(url).hostname or ""],
        }
    body: dict[str, Any] = {
        "project_id": project["id"],
        "platform": "web",
        "target": url,
        "attestation": True,
        "agents": agents,
        "objective": objective,
        "security_authorization": security_authorization,
    }
    try:
        row, _auto, _new = asyncio.run(svc.create_scan(user, body))
    except HTTPException as exc:
        return None, [], skipped, f"not started: {exc.detail}"
    run_scan(settings, row["id"], svc)
    scan = svc.db.select("scans", {"id": eq(row["id"])})[0]
    found = svc.db.select("findings", {"scan_id": eq(row["id"])}, order="created_at.asc")
    return scan, _deep_findings(found), skipped, None


def _repair_result(svc: ProductService, user: AuthUser, f: dict[str, Any], row: dict[str, Any]) -> dict[str, Any]:
    ver = svc.db.select("verification_runs", {"repair_id": eq(row["id"])}, order="created_at.desc")
    v = ver[0] if ver else None
    return {
        "finding_id": f["id"],
        "title": f["title"],
        "repair_id": row["id"],
        "scan_id": row["scan_id"],
        "status": row["status"],
        "reason": row.get("reason") or None,
        "explanation": row.get("explanation") or None,
        "changed_files": row.get("changed_files") or [],
        "diff": (row.get("diff") or "")[:20000],
        "verification": (
            {"verdict": v.get("verdict"), "fixed": bool(v.get("fixed")), "notes": v.get("notes"), "details": v.get("details")} if v else None
        ),
        "needs_approval": row["status"] == "awaiting_approval",
    }


def _wait_repair(svc: ProductService, repair_id: str, stopped: Callable[[], bool]) -> dict[str, Any]:
    deadline = time.monotonic() + REPAIR_WAIT_SECONDS
    row = svc.db.select("repairs", {"id": eq(repair_id)})[0]
    while row["status"] in rp.ACTIVE and time.monotonic() < deadline:
        if stopped():
            svc.db.update("repairs", {"id": eq(repair_id), "status": "in.(queued,running)"}, {"status": "cancelled", "reason": "stopped by you"})
        time.sleep(REPAIR_POLL_SECONDS)
        row = svc.db.select("repairs", {"id": eq(repair_id)})[0]
    return row


def run_repairs(
    settings: Settings,
    svc: ProductService,
    user: AuthUser,
    deep: list[dict[str, Any]],
    cfg: dict[str, Any],
    stopped: Callable[[], bool],
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """A6 + A7 over the AIBV-confirmed findings of the orchestrator run. Returns (results, skipped-with-reason). Uses the normal Repair Center path
    (`start_repair`: attestation, authorised repository, capability, security-change confirmation), so no rule is bypassed."""
    body = rp.RepairStart(source=cfg["source"], app=cfg["app"], attestation=True, security_change_approved=cfg["security_change_approved"])
    results: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    for d in deep:
        row = svc.db.select("findings", {"id": eq(d["scan_finding_id"])})[0]
        if not row.get("repair_eligible"):
            skipped.append({"finding": d["title"], "reason": "not confirmed as a defect by AIBV (A5), so it is not repaired automatically"})
        elif row["category"] == "security" and not cfg["security_change_approved"]:
            skipped.append({"finding": d["title"], "reason": "security-related change: tick \"allow security patches\" to let A6 try it"})
        elif len(results) >= MAX_REPAIRS:
            skipped.append({"finding": d["title"], "reason": f"limit of {MAX_REPAIRS} repairs per scan reached"})
        elif stopped():
            skipped.append({"finding": d["title"], "reason": "stopped by you"})
        else:
            try:
                rep = rp.start_repair(svc, settings, user, row, False, body)
            except HTTPException as exc:
                skipped.append({"finding": d["title"], "reason": f"not started: {exc.detail}"})
                continue
            results.append(_repair_result(svc, user, d, _wait_repair(svc, rep["id"], stopped)))
    return results, skipped


# ---------------------------------------------------------------------------------------------------- the pipeline
def run_unified(
    settings: Settings,
    svc: ProductService,
    user: AuthUser,
    url: str,
    *,
    authorized: bool,
    progress: Any,
    security_authorization: dict[str, Any] | None = None,
    objective: str | None = None,
    policy: PublicPolicy | None = None,
    run_scan: Callable[[Settings, str, ProductService], str] | None = None,
    repair: dict[str, Any] | None = None,
    resume_crawl_id: str | None = None,
) -> dict[str, Any]:
    """Runs everything and returns the scan view for the page. `progress` is the callable made by safescan.jobs (it carries the job)."""
    from app.api.v1 import _safe_scan_view  # the same view the page already knows
    from app.product.executor import run_web_scan

    job = getattr(progress, "job", None)
    pl = Pipeline(job)
    stopped: Callable[[], bool] = getattr(progress, "stopped", lambda: False)

    # ------------------------------------------------------------------ crawl + analysers (always)
    pl.start("crawl")
    store: CrawlStore | None = None
    resume: tuple[dict[str, Any], list[Any]] | None = None
    try:
        if resume_crawl_id:
            store, saved_state, saved_pages, url = CrawlStore.load(svc.db, user.id, resume_crawl_id)
            resume = (saved_state, saved_pages)
        else:
            store = CrawlStore.create(svc.db, user.id, url)
    except (LookupError, ValueError):
        raise
    except Exception:  # noqa: BLE001 - saving the crawl is an extra; the scan still runs without it
        store, resume = None, None
    if job is not None and store is not None:
        job.crawl_id = store.job_id
    try:
        report = run_safe_scan(url, settings, policy=policy, progress=progress, crawl_sink=store, crawl_resume=resume)
    except BaseException as exc:
        if store is not None:
            try:
                store.finish("failed", error=f"{type(exc).__name__}: {str(exc)[:160]}")
            except Exception:  # noqa: BLE001
                pass
        raise
    report["pipeline_version"] = PIPELINE_VERSION
    cov = (report.get("crawl") or {}).get("coverage") or {}
    crawl_status = "completed" if cov.get("complete") else ("stopped" if stopped() else "partial")
    if report["status"] != "completed":
        crawl_status = "failed"
    report["authorized"] = authorized
    readable = report["status"] == "completed"
    pl.done("crawl", "completed" if readable else "failed", None if readable else report.get("error") or "the page could not be read")
    row = svc.db.insert(
        "safe_scans",
        {
            "owner_id": user.id,
            "url": report["url"],
            "final_url": report["final_url"],
            "status": report["status"],
            "level": report["summary"]["level"],
            "report": {**report, "pipeline": pl.snapshot()},
        },
    )[0]
    scan_id = row["id"]
    if job is not None:
        job.scan_id = scan_id
    if store is not None:
        try:
            store.finish(crawl_status, error=None if crawl_status != "failed" else report.get("error"), safe_scan_id=scan_id)
        except Exception:  # noqa: BLE001
            pass
        report["crawl_job"] = {"id": store.job_id, "status": crawl_status, "resumable": crawl_status in ("partial", "stopped"), "resumed": resume is not None}
        svc.db.update("safe_scans", {"id": eq(scan_id)}, {"report": {**report, "pipeline": pl.snapshot()}})
    audit(svc.db, user.id, "scan.create", "safe_scan", scan_id, {"host": urlsplit(report["url"]).netloc[:100], "authorized": authorized})

    def save(extra: dict[str, Any] | None = None, **cols: Any) -> None:
        nonlocal report
        if extra:
            report = {**report, **extra}
        report["pipeline"] = pl.snapshot()
        patch = {
            "status": report["status"],
            "level": report["summary"]["level"],
            "report": report,
            **cols,
        }
        svc.db.update("safe_scans", {"id": eq(scan_id), "owner_id": eq(user.id)}, patch)

    def set_phase(text: str) -> None:
        if job is not None:
            job.phase = text

    if not readable:
        for sid, *_ in STAGES[1:]:
            pl.skip(sid, "the page could not be read")
        save()
        return _safe_scan_view(svc.db.select("safe_scans", {"id": eq(scan_id)})[0])

    # ------------------------------------------------------------------ rendered-page check (always)
    if stopped():
        for sid, *_ in STAGES[1:]:
            pl.skip(sid, "stopped by you")
        save()
        return _safe_scan_view(svc.db.select("safe_scans", {"id": eq(scan_id)})[0])
    set_phase("browser")
    pl.start("browser")
    try:
        res = run_browser_check(report, settings)
        if res["status"] == "completed":
            report = apply_browser(report, res)
            pl.done("browser", "completed", f"{len(res['pages'])} page(s) opened with JavaScript on")
        else:
            pl.done("browser", "skipped" if res["status"] == "skipped" else "failed", res.get("error"))
    except Exception as exc:  # noqa: BLE001 - a failed stage is reported, the scan goes on
        pl.done("browser", "failed", f"{type(exc).__name__}: {str(exc)[:160]}")
    save()

    # ------------------------------------------------------------------ verification of the Level 1 findings (always)
    set_phase("verify")
    pl.start("verify")
    try:
        rep2 = copy.deepcopy(report)
        summary = verify_report(
            rep2,
            timeout=settings.safe_scan_timeout_seconds,
            max_seconds=settings.safe_scan_verify_seconds,
            browser_recheck=lambda pages: browser_recheck(rep2, pages),
        )
        rep2["verification"] = summary
        report = rep2
        pl.done("verify", "completed", ", ".join(f"{k}: {v}" for k, v in (summary.get("counts") or {}).items()) or None)
    except Exception as exc:  # noqa: BLE001
        pl.done("verify", "failed", f"{type(exc).__name__}: {str(exc)[:160]}")
    save()

    # ------------------------------------------------------------------ Level 2: orchestrator and the agents (only when authorized)
    deep_covers_a2 = False
    deep_found: list[dict[str, Any]] = []
    if not settings.active_agents_enabled:
        pl.skip("orchestrator", ACTIVE_OFF)
    elif not authorized:
        pl.skip("orchestrator", "needs your authorization: tick \"I am authorized to test this website\". Without it only read-only checks run.")
    elif stopped():
        pl.skip("orchestrator", "stopped by you")
    else:
        set_phase("orchestrator")
        pl.start("orchestrator")
        try:
            scan, dfind, dskipped, refused = _run_orchestrator(
                settings, svc, user, report["final_url"] or report["url"], security_authorization, objective, run_scan or run_web_scan
            )
        except Exception as exc:  # noqa: BLE001
            scan, dfind, dskipped, refused = None, [], {}, f"{type(exc).__name__}: {str(exc)[:160]}"
        if scan is None:
            pl.done("orchestrator", "skipped", refused)
        else:
            deep = deep_section(scan, dfind, dskipped)
            report = {**report, "findings": [*report["findings"], *dfind], "deep": deep}
            deep_found = dfind
            deep_covers_a2 = any(a["agent_id"] == "a2_hci" and a["state"] == "completed" for a in deep["agents"])
            ok = scan["status"] == "completed"
            pl.done("orchestrator", "completed" if ok else ("skipped" if scan["status"] == "cancelled" else "failed"),
                    f"{len(dfind)} finding(s); scan {scan['status']}" + (f": {scan['error']}" if scan.get("error") else ""))
            save(scan_id=scan["id"])
            audit(svc.db, user.id, "scan.deep_linked", "safe_scan", scan_id, {"scan": scan["id"], "status": scan["status"]})
    save()

    # ------------------------------------------------------------------ A6 repair + A7 verification (on the agents' findings)
    if not settings.active_agents_enabled:
        pl.skip("repair", ACTIVE_OFF)
    elif not authorized:
        pl.skip("repair", "needs your authorization (see the orchestrator stage)")
    elif not deep_found:
        pl.skip("repair", "the agents did not run or found nothing to work on")
    elif stopped():
        pl.skip("repair", "stopped by you")
    else:
        set_phase("repair")
        pl.start("repair")
        parts: list[str] = []
        try:
            rows = [svc.db.select("findings", {"id": eq(d["scan_finding_id"])})[0] for d in deep_found]
            fixes = live_repair.run_live_fixes(
                settings, rows, report["final_url"] or report["url"], stopped, policy=policy,
                on_queue=(lambda q: setattr(job, "retests", q)) if job is not None else None,
            )
            report = {**report, "fixes": fixes}
            out = [i["a7"]["outcome"] for i in fixes["items"]]
            parts.append(f"{len(fixes['items'])} fix proposal(s) by A6; A7 re-tested {sum(o in ('still_reproducible', 'not_reproduced') for o in out)} on the live site ({out.count('still_reproducible')} still reproducible)")
            if repair is not None:
                results, rskipped = run_repairs(settings, svc, user, deep_found, repair, stopped)
                report = {**report, "repairs": {"results": results, "skipped": rskipped, "note": "Nothing was merged or deployed. A verified patch waits for your approval."}}
                parts.append(f"source-code repair: {', '.join(r['status'] for r in results) or 'none attempted'}")
            pl.done("repair", "completed", "; ".join(parts))
        except Exception as exc:  # noqa: BLE001
            pl.done("repair", "failed", f"{type(exc).__name__}: {str(exc)[:160]}")
        save()

    # ------------------------------------------------------------------ A2 read-only design review (when the orchestrator's A2 did not run)
    if deep_covers_a2:
        pl.skip("design", "covered by A2 in the orchestrator run")
    elif stopped():
        pl.skip("design", "stopped by you")
    else:
        set_phase("design")
        pl.start("design")
        try:
            pages = pick_pages(report, settings.safe_scan_design_pages)
            design = run_design_review(
                report.get("final_url") or report["url"], settings, pages=pages,
                max_seconds=60 + 30 * max(1, len(pages)), with_shots=False,
            )
            report = apply_design(report, design)
            ok = design["status"] == "completed"
            pl.done("design", "completed" if ok else "failed",
                    f"{len(design['pages'])} page(s) at 3 screen sizes, {len(design['findings'])} finding(s)" if ok else design.get("error"))
        except Exception as exc:  # noqa: BLE001
            pl.done("design", "failed", f"{type(exc).__name__}: {str(exc)[:160]}")
        save()

    # ------------------------------------------------------------------ the visitor's view: "is my data safe here?" (from the findings above)
    try:
        report = {**report, "visitor_safety": visitor_safety.build(report)}
    except Exception:  # noqa: BLE001 - an extra summary must never stop the scan
        pass
    save()

    # ------------------------------------------------------------------ AI crew over the findings of every level
    if stopped():
        pl.skip("crew", "stopped by you")
    else:
        set_phase("crew")
        pl.start("crew")
        run = CrewRun()
        if job is not None:
            job.crew = run
        try:
            result = run_crew(copy.deepcopy(report), settings, run)
            report = {**report, "crew": result}
            st = result.get("status")
            pl.done("crew", "completed" if st in ("completed", "partial") else "skipped" if st == "unavailable" else "failed",
                    result.get("reason") or (f"status: {st}" if st != "completed" else None))
        except Exception as exc:  # noqa: BLE001
            pl.done("crew", "failed", f"{type(exc).__name__}: {str(exc)[:160]}")
        save()

    set_phase("done")
    final = svc.db.select("safe_scans", {"id": eq(scan_id)})[0]
    audit(svc.db, user.id, "scan.finish", "safe_scan", scan_id, {"stages": {r["id"]: r["status"] for r in pl.rows}})
    return _safe_scan_view(final)


def start_unified(
    settings: Settings,
    svc: ProductService,
    user: AuthUser,
    url: str,
    *,
    authorized: bool,
    security_authorization: dict[str, Any] | None = None,
    objective: str | None = None,
    policy: PublicPolicy | None = None,
    run_scan: Callable[[Settings, str, ProductService], str] | None = None,
    repair: dict[str, Any] | None = None,
    resume_crawl_id: str | None = None,
) -> safe_jobs.Job:
    def runner(progress: Any) -> dict[str, Any]:
        return run_unified(
            settings, svc, user, url,
            authorized=authorized, progress=progress,
            security_authorization=security_authorization, objective=objective,
            policy=policy, run_scan=run_scan, repair=repair, resume_crawl_id=resume_crawl_id,
        )

    return safe_jobs.start(user.id, url, runner)
