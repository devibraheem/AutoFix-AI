"""Issue viewer data: one page of a finished Simple Scan, opened in a browser, with the REAL position of every issue that points at an element.

The page is loaded read-only (same guard as the other browser steps), photographed in full (text fields masked), and for every stored location that has a
CSS selector the element's box is measured in the live page. Nothing is drawn at a guessed place: an issue whose element cannot be found on the page
(removed, hidden, built differently in the browser) is listed as "not found on the page", not given a random box. Issues that have nothing to circle
(a missing header, a cookie, a line of script) are listed separately with their written place. The picture is returned once and never stored."""

from __future__ import annotations

import asyncio
import base64
import re
import tempfile
import threading
from typing import Any

from playwright.async_api import Error as PlaywrightError

from app.evidence.redaction import Redactor
from app.evidence.store import EvidenceStore
from app.hci.browser import HciBrowser
from app.safescan.design import PublicWebPolicy
from app.security.target_guard import TargetNotAllowed, acheck_url

MAX_HEIGHT = 5000
MAX_MARKERS = 80
_SEV = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_SLOTS = threading.BoundedSemaphore(2)

_BOX_JS = """(sel) => {
  let els; try { els = Array.from(document.querySelectorAll(sel)).slice(0, 3); } catch (e) { return []; }
  return els.map(e => {
    const r = e.getBoundingClientRect();
    return { x: r.left + window.scrollX, y: r.top + window.scrollY, w: r.width, h: r.height,
             shown: r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== 'hidden' };
  }).filter(b => b.shown);
}"""


class Busy(Exception):
    pass


def _explain(msg: str) -> str:
    """A refusal by the site is the site's choice, not a fault of the scan: say so plainly."""
    m = re.search(r"HTTP (\d{3})", msg)
    if m and m.group(1) in ("401", "403", "429", "451"):
        return (
            f"The site refused our automated browser (HTTP {m.group(1)}). Many sites do this to block bots, even though the same page "
            "was readable as plain HTML. No picture can be made, but every issue found on this page is listed below with its exact place."
        )
    if "Timeout" in msg or "took too long" in msg:
        return "The page took too long to load in the browser, so no picture was made. The issues found on this page are listed below with their exact places."
    return msg


def _policy() -> PublicWebPolicy:
    return PublicWebPolicy()  # never built from request data (tests replace this function)


def candidates(report: dict[str, Any], page: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(things with a selector to look for, things that cannot be circled), most serious first."""
    elems: list[dict[str, Any]] = []
    plain: list[dict[str, Any]] = []
    findings = report.get("findings", [])
    for fi in sorted(range(len(findings)), key=lambda i: -_SEV.get(findings[i]["severity"], 0)):
        f = findings[fi]
        for li, loc in enumerate(f.get("locations") or []):
            if loc.get("page") != page:
                continue
            row = {
                "source": "finding",
                "finding": fi,
                "location": li,
                "id": f["id"],
                "title": f["title"],
                "severity": f["severity"],
                "kind": loc.get("kind"),
                "what": loc.get("what"),
                "selector": loc.get("selector"),
                "line": loc.get("line"),
            }
            (elems if loc.get("kind") == "element" and loc.get("selector") else plain).append(row)
    design = report.get("design") or {}
    for di, d in enumerate(design.get("findings", []) if design.get("status") == "completed" else []):
        if d.get("page") == page and d.get("selector"):
            elems.append(
                {
                    "source": "design",
                    "finding": di,
                    "location": 0,
                    "id": d.get("check_id"),
                    "title": d["title"],
                    "severity": {
                        "major": "medium",
                        "critical": "high",
                        "minor": "low",
                        "cosmetic": "low",
                    }.get(d["severity"], d["severity"]),
                    "kind": "element",
                    "what": d.get("detail"),
                    "selector": d["selector"],
                    "line": None,
                    "fix": d.get("fix"),
                }
            )
    return elems[:MAX_MARKERS], plain[:MAX_MARKERS]


async def _run(
    report: dict[str, Any], page: str, viewport: str, elems: list[dict[str, Any]]
) -> dict[str, Any]:
    policy = _policy()
    home = report.get("final_url") or report["url"]
    with tempfile.TemporaryDirectory(prefix="autofix-pv-") as tmp:
        target = await acheck_url(home, policy)
        if (await acheck_url(page, policy)).origin != target.origin:
            raise TargetNotAllowed("a different address than the entered site")
        async with HciBrowser(
            scan_id="pv",
            target=target,
            policy=policy,
            store=EvidenceStore(tmp),
            redactor=Redactor(),
            nav_timeout_ms=14000,
        ) as b:
            ctx = await b._context(viewport)
            try:
                pg = await ctx.new_page()
                resp = await pg.goto(page, wait_until="domcontentloaded", timeout=14000)
                if resp is None or resp.status >= 400:
                    raise PlaywrightError(f"the page answered HTTP {resp.status if resp else '?'}")
                try:
                    await pg.wait_for_load_state("networkidle", timeout=4000)
                except PlaywrightError:
                    pass
                await pg.wait_for_timeout(300)
                total = int(await pg.evaluate("document.documentElement.scrollHeight"))
                height = min(total, MAX_HEIGHT)
                width = pg.viewport_size["width"] if pg.viewport_size else 1280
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
                    type="jpeg",
                    quality=70,
                    timeout=10000,
                )
                for m in elems:
                    boxes = await pg.evaluate(_BOX_JS, m["selector"])
                    m["boxes"] = [
                        {k: round(v, 1) for k, v in bx.items() if k in ("x", "y", "w", "h")}
                        for bx in boxes
                        if bx["y"] < height
                    ]
            finally:
                await ctx.close()
    return {
        "width": width,
        "height": height,
        "page_height": total,
        "truncated": total > height,
        "image": "data:image/jpeg;base64," + base64.b64encode(png).decode(),
    }


def build_view(report: dict[str, Any], page: str, viewport: str = "desktop") -> dict[str, Any]:
    """Synchronous (the API runs it in a worker thread). Raises Busy when two views are already being made."""
    if viewport not in ("desktop", "mobile", "tablet"):
        raise ValueError("unknown viewport")
    elems, plain = candidates(report, page)
    if not _SLOTS.acquire(blocking=False):
        raise Busy("two page views are already being made; try again in a few seconds")
    try:
        everything = [*elems, *plain]  # without a picture every issue is still listed with its written place

        def failed(msg: str) -> dict[str, Any]:
            return {
                "status": "failed",
                "error": _explain(msg),
                "page": page,
                "viewport": viewport,
                "markers": [],
                "not_found": [],
                "unplaced": everything,
                "image": None,
            }

        try:
            shot = asyncio.run(asyncio.wait_for(_run(report, page, viewport, elems), 75))
        except TargetNotAllowed as exc:
            return failed(exc.reason)
        except TimeoutError:
            return failed("the page took too long to load")
        except Exception as exc:  # noqa: BLE001
            return failed(re.sub(r"\s+", " ", str(exc).split("\n")[0])[:160])
    finally:
        _SLOTS.release()
    markers: list[dict[str, Any]] = []
    missing: list[dict[str, Any]] = []
    for m in elems:
        if m.get("boxes"):
            markers.append({**m, "n": len(markers) + 1})
        else:
            missing.append(
                {
                    **m,
                    "boxes": [],
                    "reason": "the element was not found or not visible on the page when it was opened in the browser",
                }
            )
    return {
        "status": "ok",
        "error": None,
        "page": page,
        "viewport": viewport,
        **shot,
        "markers": markers,
        "not_found": missing,
        "unplaced": plain,
    }
