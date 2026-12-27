"""Pictures for security findings: opens the page in a browser (read-only, same guard as the design review), finds the element a finding points at
and draws a red box around it. Pictures are made in a temporary folder, returned in the response only, and never stored.

Only things that are visible on the page can be pictured (a form, an image loaded over http, a link, a frame). A missing header, a cookie or a line of script
has nothing to circle, so those findings keep their written place (page, header, line) and get no picture. Nothing is clicked, typed or submitted."""

from __future__ import annotations

import asyncio
import tempfile
import time
from typing import Any
from urllib.parse import urlsplit

from playwright.async_api import Error as PlaywrightError

from app.config.settings import Settings
from app.evidence.redaction import Redactor
from app.evidence.store import EvidenceStore
from app.hci.browser import HciBrowser
from app.safescan.design import PublicWebPolicy, _crop_with_boxes
from app.security.target_guard import TargetNotAllowed, acheck_url

_SEV = {"high": 3, "critical": 3, "medium": 2, "low": 1, "info": 0}
MAX_PAGES = 20
MAX_PICTURES = 60

_BOX_JS = """(sel) => {
  let els; try { els = Array.from(document.querySelectorAll(sel)).slice(0, 3); } catch (e) { return []; }
  return els.map(e => {
    const r = e.getBoundingClientRect();
    return { x: r.left + window.scrollX, y: r.top + window.scrollY, w: r.width, h: r.height,
             shown: r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== 'hidden' };
  }).filter(b => b.shown);
}"""


def wanted(findings: list[dict[str, Any]]) -> dict[str, list[tuple[int, int, dict[str, Any]]]]:
    """page -> [(finding index, location index, location)] for locations that point at an element a browser can find."""
    by_page: dict[str, list[tuple[int, int, dict[str, Any]]]] = {}
    order = sorted(range(len(findings)), key=lambda i: -_SEV.get(findings[i]["severity"], 0))
    count = 0
    for fi in order:
        for li, loc in enumerate(findings[fi].get("locations") or []):
            if loc.get("kind") == "element" and loc.get("selector") and count < MAX_PICTURES * 2:
                by_page.setdefault(loc["page"], []).append((fi, li, loc))
                count += 1
    return by_page


async def _run(
    report: dict[str, Any], by_page: dict[str, Any], settings: Settings, max_seconds: int
) -> dict[str, Any]:
    policy = PublicWebPolicy()
    start = time.monotonic()
    home = report.get("final_url") or report["url"]
    out: dict[str, Any] = {"shots": [], "pages_visited": 0, "skipped": []}
    with tempfile.TemporaryDirectory(prefix="autofix-sec-") as tmp:
        store = EvidenceStore(tmp)
        target = await acheck_url(home, policy)
        async with HciBrowser(
            scan_id="sec",
            target=target,
            policy=policy,
            store=store,
            redactor=Redactor(),
            nav_timeout_ms=12000,
        ) as b:
            for page_url in list(by_page)[:MAX_PAGES]:
                if time.monotonic() - start > max_seconds or len(out["shots"]) >= MAX_PICTURES:
                    out["skipped"].append({"page": page_url, "reason": "time or picture limit reached"})
                    continue
                try:
                    if (await acheck_url(page_url, policy)).origin != target.origin:
                        out["skipped"].append(
                            {"page": page_url, "reason": "a different address than the entered site"}
                        )
                        continue
                except TargetNotAllowed as exc:
                    out["skipped"].append({"page": page_url, "reason": exc.reason})
                    continue
                ctx = await b._context("desktop")
                try:
                    pg = await ctx.new_page()
                    resp = await pg.goto(page_url, wait_until="domcontentloaded", timeout=12000)
                    if resp is None or resp.status >= 400:
                        out["skipped"].append(
                            {"page": page_url, "reason": f"HTTP {resp.status if resp else '?'}"}
                        )
                        continue
                    try:
                        await pg.wait_for_load_state("networkidle", timeout=3000)
                    except PlaywrightError:
                        pass
                    await pg.wait_for_timeout(300)
                    out["pages_visited"] += 1
                    height = int(await pg.evaluate("Math.min(document.documentElement.scrollHeight, 3000)"))
                    width = pg.viewport_size["width"] if pg.viewport_size else 1280
                    png: bytes | None = None
                    for fi, li, loc in by_page[page_url]:
                        boxes = await pg.evaluate(_BOX_JS, loc["selector"])
                        if not boxes:
                            continue
                        if png is None:
                            masks = [
                                pg.locator(
                                    "input:not([type=checkbox]):not([type=radio]):not([type=submit]):not([type=button])"
                                ),
                                pg.locator("textarea"),
                            ]
                            png = await pg.screenshot(
                                full_page=True,
                                clip={"x": 0, "y": 0, "width": width, "height": height},
                                mask=masks,
                                animations="disabled",
                                timeout=8000,
                            )
                        shot = _crop_with_boxes(png, boxes)
                        if shot:
                            out["shots"].append(
                                {"finding": fi, "location": li, "viewport": "desktop", **shot}
                            )
                except PlaywrightError as exc:
                    out["skipped"].append({"page": page_url, "reason": str(exc).split("\n")[0][:120]})
                finally:
                    await ctx.close()
    return out


def run_security_evidence(
    report: dict[str, Any], settings: Settings, *, max_seconds: int = 150
) -> dict[str, Any]:
    """Synchronous wrapper (the API runs it in a worker thread). Returns {"shots": [{finding, location, image, boxes}], "pages_visited", "skipped", "pictured"}."""
    by_page = wanted(report.get("findings", []))
    if not by_page:
        return {"shots": [], "pages_visited": 0, "skipped": [], "candidates": 0}
    if urlsplit(report.get("final_url") or report["url"]).scheme not in ("http", "https"):
        return {"shots": [], "pages_visited": 0, "skipped": [], "candidates": 0}
    try:
        res = asyncio.run(_run(report, by_page, settings, max_seconds))
    except TargetNotAllowed as exc:
        res = {"shots": [], "pages_visited": 0, "skipped": [{"page": report["url"], "reason": exc.reason}]}
    res["candidates"] = sum(len(v) for v in by_page.values())
    return res
