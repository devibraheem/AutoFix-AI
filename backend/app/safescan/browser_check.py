"""Rendered-page check for the Simple Scan: opens pages in a real browser WITH JavaScript and records what the plain download cannot see.

Same safety as the design review: HciBrowser (egress proxy + public-address policy, GET/HEAD only, other hosts' private addresses refused),
nothing is clicked, typed or submitted. What it records, per page:
  * console errors and uncaught script errors (message, script address, line)
  * resources that failed to load (same-site files that returned an error, or could not be fetched)
  * images that did not load (with the element's selector and, from the network log, why)
  * how much text the browser shows compared with the plain download: pages whose content is built by JavaScript, and pages that stay empty
  * same-site links that only exist after JavaScript ran (counted and listed, not crawled further)
Requests we refuse ourselves (private addresses, non-GET) are NOT reported as the site's faults."""

from __future__ import annotations

import asyncio
import re
import tempfile
import time
from typing import Any
from urllib.parse import urlsplit

from playwright.async_api import Error as PlaywrightError

from app.config.settings import Settings
from app.evidence.redaction import Redactor
from app.evidence.store import EvidenceStore
from app.hci.browser import HciBrowser
from app.safescan.crawl import norm_url, site_key
from app.safescan.design import PublicWebPolicy, pick_pages
from app.safescan.perpage import loc
from app.safescan.scan import Findings
from app.security.target_guard import TargetNotAllowed, acheck_url

MAX_PAGES_HARD = 60


def _policy() -> PublicWebPolicy:
    return PublicWebPolicy()  # never built from request data (tests replace this function)


_SCAN_JS = r"""async () => {
  // scroll once so images that load lazily get their turn
  const h = document.documentElement.scrollHeight;
  for (let y = 0; y < Math.min(h, 12000); y += 700) { window.scrollTo(0, y); await new Promise(r => setTimeout(r, 80)); }
  window.scrollTo(0, 0);
  await new Promise(r => setTimeout(r, 300));
  const sel = (e) => {
    const t = e.tagName.toLowerCase();
    if (e.id && /^[A-Za-z][\w-]*$/.test(e.id)) return t + '#' + e.id;
    const s = e.getAttribute('src');
    if (s && s.length < 300 && !s.includes('"') && !s.includes('\\')) return t + '[src="' + s + '"]';
    return null;
  };
  const imgs = Array.from(document.images).filter(i => i.complete && i.naturalWidth === 0 && (i.currentSrc || i.getAttribute('src')))
    .slice(0, 20).map(i => {
      const r = i.getBoundingClientRect();
      return { src: i.currentSrc || i.getAttribute('src'), selector: sel(i), alt: i.getAttribute('alt') || '',
               outer: i.outerHTML.slice(0, 240),
               x: r.left + scrollX, y: r.top + scrollY, w: r.width, h: r.height };
    });
  const links = Array.from(document.querySelectorAll('a[href]')).map(a => a.href).filter(u => u.startsWith('http'));
  return { text: (document.body ? document.body.innerText : '').trim().length, imgs, links: Array.from(new Set(links)).slice(0, 2000) };
}"""

_STYLE_OR_SCRIPT = {"stylesheet", "script", "font", "fetch", "xhr", "image", "media"}


def _short(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}{p.path}"[:200]


async def _check_page(
    ctx: Any, url: str, host_key: str, static_links: set[str], budget_ms: int
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "url": url,
        "ok": False,
        "error": None,
        "console": [],
        "page_errors": [],
        "failed": [],
        "images": [],
        "text_chars": 0,
        "new_links": [],
        "status": None,
    }
    pg = await ctx.new_page()
    statuses: dict[str, int] = {}

    def on_console(m: Any) -> None:
        if m.type == "error" and len(out["console"]) < 15:
            where = m.location or {}
            out["console"].append(
                {
                    "text": m.text[:300],
                    "url": _short(where.get("url", "")) if where.get("url") else None,
                    "line": where.get("lineNumber"),
                }
            )

    def on_pageerror(e: Any) -> None:
        if len(out["page_errors"]) < 10:
            out["page_errors"].append({"text": str(e)[:300]})

    def on_failed(r: Any) -> None:
        err = (r.failure or "")[:80]
        if (
            "BLOCKED_BY_CLIENT" in err or "ERR_ABORTED" in err
        ):  # our own policy or a navigation that replaced the request
            return
        if len(out["failed"]) < 40:
            out["failed"].append(
                {"url": _short(r.url), "type": r.resource_type, "reason": err or "failed", "status": None}
            )

    def on_response(r: Any) -> None:
        req = r.request
        statuses[r.url] = r.status
        if r.status >= 400 and req.resource_type != "document" and len(out["failed"]) < 40:
            out["failed"].append(
                {
                    "url": _short(r.url),
                    "type": req.resource_type,
                    "reason": f"HTTP {r.status}",
                    "status": r.status,
                }
            )

    pg.on("console", on_console)
    pg.on("pageerror", on_pageerror)
    pg.on("requestfailed", on_failed)
    pg.on("response", on_response)
    try:
        resp = await pg.goto(url, wait_until="domcontentloaded", timeout=budget_ms)
        out["status"] = resp.status if resp else None
        if resp is None or resp.status >= 400:
            out["error"] = f"HTTP {resp.status if resp else '?'}"
            return out
        try:
            await pg.wait_for_load_state("networkidle", timeout=4000)
        except PlaywrightError:
            pass
        data = await pg.evaluate(_SCAN_JS)
        out["ok"] = True
        out["text_chars"] = data["text"]
        out["images"] = data["imgs"]
        for img in out["images"]:
            full = img["src"]
            img["status"] = statuses.get(full)
        mine = [norm_url(u) for u in data["links"] if site_key(urlsplit(u).hostname or "") == host_key]
        out["new_links"] = sorted({u for u in mine if u not in static_links})[:50]
    except PlaywrightError as exc:
        out["error"] = str(exc).split("\n")[0][:140]
    finally:
        await pg.close()
    return out


def _why_image(img: dict[str, Any], failed: list[dict[str, Any]]) -> str:
    for f in failed:
        if f["type"] == "image" and f["url"] == _short(img["src"]):
            return (
                f"the image address answered {f['reason']}"
                if f["status"]
                else f"the image could not be fetched ({f['reason']})"
            )
    return "the browser could not decode the file (the file may be empty, damaged or not an image)"


def build_findings(rows: list[dict[str, Any]], static_words: dict[str, int]) -> Findings:
    f = Findings()
    for r in rows:
        if not r["ok"]:
            continue
        u = r["url"]
        if r["page_errors"]:
            f.add(
                "js_uncaught_errors",
                "usability",
                "medium",
                "A script on the page crashed with an uncaught error",
                "An uncaught JavaScript error stops the rest of that script, so buttons, menus or content that depend on it may not work.",
                [e["text"] for e in r["page_errors"][:6]],
                agent="browser",
                pages=[u],
                locations=[
                    loc(u, "page", f"Uncaught error in this page's script: {e['text']}")
                    for e in r["page_errors"]
                ],
            )
        if r["console"]:
            f.add(
                "js_console_errors",
                "usability",
                "low",
                "The page logs errors in the browser console",
                "Console errors are raised by the site's own scripts or by files that failed to load. They are the first place to look when something on the page does not work.",
                [e["text"] for e in r["console"][:6]],
                agent="browser",
                pages=[u],
                locations=[
                    loc(
                        u,
                        "source" if e["url"] and e["line"] else "page",
                        f"Console error: {e['text']}",
                        line=e["line"],
                        url=e["url"],
                    )
                    for e in r["console"]
                ],
            )
        site_failed = [x for x in r["failed"] if x["type"] in _STYLE_OR_SCRIPT]
        if site_failed:
            hard = any(x["type"] in ("stylesheet", "script") for x in site_failed)
            f.add(
                "failed_resources",
                "usability",
                "medium" if hard else "low",
                "Files the page needs did not load",
                "Missing style sheets or scripts change how the page looks or works; missing images and fonts leave gaps.",
                [{"url": x["url"], "type": x["type"], "problem": x["reason"]} for x in site_failed[:10]],
                agent="browser",
                pages=[u],
                locations=[
                    loc(
                        u,
                        "page",
                        f"This page asks for a {x['type']} that failed: {x['reason']}",
                        url=x["url"],
                        snippet=x["url"],
                    )
                    for x in site_failed
                ],
            )
        if r["images"]:
            f.add(
                "broken_images",
                "usability",
                "medium",
                "Images on the page did not load",
                "The picture is missing for visitors: the address is wrong, the file was removed, or the file is damaged.",
                [{"src": i["src"], "why": _why_image(i, r["failed"])} for i in r["images"][:8]],
                agent="browser",
                pages=[u],
                locations=[
                    loc(
                        u,
                        "element",
                        f"This image did not load: {_why_image(i, r['failed'])}.",
                        snippet=i["outer"],
                        selector=i["selector"],
                        url=i["src"],
                    )
                    for i in r["images"]
                ],
            )
        before = static_words.get(u, 0)
        if r["text_chars"] < 40:
            f.add(
                "empty_after_render",
                "usability",
                "medium",
                "The page shows (almost) no text in a real browser",
                "After scripts ran the page still has nearly no visible text: it may be blank, stuck loading, or blocked for automated visitors.",
                [{"page": u, "visible_characters": r["text_chars"]}],
                agent="browser",
                pages=[u],
                locations=[
                    loc(
                        u,
                        "page",
                        f"Only {r['text_chars']} characters of text were visible after the page finished loading.",
                    )
                ],
            )
        elif before < 200 and r["text_chars"] >= 400:
            f.add(
                "content_built_by_script",
                "content",
                "info",
                "Some pages build their content with JavaScript",
                "The plain download of these pages holds almost no text; what visitors see appears only after scripts run. Search engines and tools that do not run scripts see less. This scan checked the rendered text, but the page source checks (headers, source lines) refer to the plain download.",
                [{"page": u, "text_in_download": before, "text_in_browser": r["text_chars"]}],
                agent="browser",
                pages=[u],
                locations=[
                    loc(
                        u,
                        "page",
                        f"The download holds about {before} characters of text; the browser shows {r['text_chars']}.",
                    )
                ],
            )
    return f


async def _run(
    report: dict[str, Any], settings: Settings, pages: list[str], max_seconds: int
) -> dict[str, Any]:
    policy = _policy()
    start = time.monotonic()
    home = report.get("final_url") or report["url"]
    host_key = site_key(urlsplit(home).hostname or "")
    static_links = {norm_url(r["url"]) for r in report.get("pages", [])}
    rows: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    with tempfile.TemporaryDirectory(prefix="autofix-bc-") as tmp:
        target = await acheck_url(home, policy)
        async with HciBrowser(
            scan_id="bc",
            target=target,
            policy=policy,
            store=EvidenceStore(tmp),
            redactor=Redactor(),
            nav_timeout_ms=14000,
        ) as b:
            for u in pages:
                if time.monotonic() - start > max_seconds:
                    skipped.append({"page": u, "reason": "time limit reached"})
                    continue
                try:
                    if (await acheck_url(u, policy)).origin != target.origin:
                        skipped.append({"page": u, "reason": "a different address than the entered site"})
                        continue
                except TargetNotAllowed as exc:
                    skipped.append({"page": u, "reason": exc.reason})
                    continue
                ctx = await b._context("desktop")
                try:
                    rows.append(await _check_page(ctx, u, host_key, static_links, 14000))
                finally:
                    await ctx.close()
    return {"rows": rows, "skipped": skipped}


def choose_pages(report: dict[str, Any], limit: int) -> list[str]:
    """Pages that need JavaScript first (their content cannot be judged without a browser), then the crawl order."""
    limit = max(1, min(limit, MAX_PAGES_HARD))
    first = [r["url"] for r in report.get("pages", []) if r.get("js_required") and r.get("ok")]
    rest = pick_pages(report, limit)
    out: list[str] = []
    for u in [*first, *rest]:
        if u not in out:
            out.append(u)
    return out[:limit]


def run_browser_check(
    report: dict[str, Any], settings: Settings, *, limit: int | None = None
) -> dict[str, Any]:
    """Synchronous wrapper (the API runs it in a worker thread). Returns
    {status, error, pages: [...], findings: [finding dicts], skipped, js_links: [...], seconds}."""
    pages = choose_pages(report, limit or settings.safe_scan_browser_pages)
    if not pages:
        return {
            "status": "skipped",
            "error": "no readable page to open",
            "pages": [],
            "findings": [],
            "skipped": [],
            "js_links": [],
            "seconds": 0,
        }
    t0 = time.monotonic()
    try:
        res = asyncio.run(_run(report, settings, pages, 40 + 12 * len(pages)))
    except TargetNotAllowed as exc:
        return {
            "status": "failed",
            "error": exc.reason,
            "pages": [],
            "findings": [],
            "skipped": [],
            "js_links": [],
            "seconds": 0,
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "status": "failed",
            "error": re.sub(r"\s+", " ", str(exc))[:160],
            "pages": [],
            "findings": [],
            "skipped": [],
            "js_links": [],
            "seconds": 0,
        }
    static_words = {r["url"]: int(r.get("text_chars") or 0) for r in report.get("pages", [])}
    f = build_findings(res["rows"], static_words)
    new_links = sorted({u for r in res["rows"] for u in r["new_links"]})
    return {
        "status": "completed",
        "error": None,
        "seconds": round(time.monotonic() - t0, 1),
        "pages": [
            {
                "url": r["url"],
                "ok": r["ok"],
                "error": r["error"],
                "status": r["status"],
                "console_errors": len(r["console"]),
                "script_errors": len(r["page_errors"]),
                "failed_files": len(r["failed"]),
                "broken_images": len(r["images"]),
                "text_chars": r["text_chars"],
                "links_only_after_script": len(r["new_links"]),
            }
            for r in res["rows"]
        ],
        "findings": f.items,
        "skipped": res["skipped"],
        "js_links": new_links[:100],
        "js_links_total": len(new_links),
    }


def browser_recheck(report: dict[str, Any], pages: list[str]) -> set[tuple[str, str]]:
    """Opens `pages` once more and returns {(finding id, page)} that the same checks raise again."""
    res = asyncio.run(_run(report, Settings(), pages, 40 + 12 * len(pages)))
    static_words = {r["url"]: int(r.get("text_chars") or 0) for r in report.get("pages", [])}
    found = build_findings(res["rows"], static_words)
    return {(it["id"], p) for it in found.items for p in it["pages"]}
