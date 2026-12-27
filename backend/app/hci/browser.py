"""Multi-viewport measurement browser for A2.

Safety stack identical to A1/orchestrator: every request goes through the policy egress proxy, main-frame
navigation stays on the authorized origin, only GET/HEAD are issued, nothing is clicked/typed/submitted (A2 only
reads layout, presses Tab and takes screenshots). Screenshots mask text inputs. Evidence goes to the shared store.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from playwright.async_api import Browser, BrowserContext, Page, async_playwright
from playwright.async_api import Error as PlaywrightError

from app.evidence.redaction import Redactor
from app.evidence.store import EvidenceStore
from app.hci.checks import UIDefect, run_checks, split_stable
from app.hci.probe_js import FOCUS_JS, PROBE_JS
from app.hci.rubric import VIEWPORTS
from app.security.egress_proxy import BLOCK_HEADER, EgressProxy
from app.security.target_guard import (
    CheckedTarget,
    TargetNotAllowed,
    TargetPolicy,
    acheck_subresource,
    acheck_url,
)
from app.tools.exploration import RISKY_PATH, is_destructive, normalize_url

MAX_FOCUS_TABS = 10
SETTLE_MS = 350


@dataclass
class ViewportResult:
    name: str
    width: int
    height: int
    ok: bool = True
    error: str | None = None
    status: int | None = None
    probe: dict[str, Any] | None = None
    defects_stable: list[UIDefect] = field(default_factory=list)
    defects_unstable: list[UIDefect] = field(default_factory=list)
    extras: dict[str, Any] = field(default_factory=dict)
    screenshot_viewport: str | None = None  # evidence ids
    screenshot_full: str | None = None
    snapshot_evidence: str | None = None
    reused_screenshot: bool = False
    focus: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class PageMeasurement:
    url: str
    title: str = ""
    viewports: dict[str, ViewportResult] = field(default_factory=dict)
    links: list[str] = field(default_factory=list)


class HciBrowser:
    def __init__(
        self,
        *,
        scan_id: str,
        target: CheckedTarget,
        policy: TargetPolicy,
        store: EvidenceStore,
        redactor: Redactor,
        nav_timeout_ms: int = 12000,
    ) -> None:
        self.scan_id, self.target, self.policy, self.store, self.redactor = (
            scan_id,
            target,
            policy,
            store,
            redactor,
        )
        self.nav_timeout_ms = nav_timeout_ms
        self.blocked: list[dict[str, Any]] = []
        self.requests_made = 0

    async def __aenter__(self) -> HciBrowser:
        self._proxy = EgressProxy(
            self.policy, on_block=lambda i: self.blocked.append({"layer": "egress_proxy", **i})
        )
        port = await self._proxy.start()
        self._pw = await async_playwright().start()
        self._browser: Browser = await self._pw.chromium.launch(
            headless=True, proxy={"server": f"http://127.0.0.1:{port}", "bypass": "<-loopback>"}
        )
        return self

    async def __aexit__(self, *exc: object) -> None:
        for closer in (self._browser.close, self._pw.stop, self._proxy.stop):
            try:
                await closer()
            except Exception:
                pass

    async def _route(self, route) -> None:  # noqa: ANN001
        req = route.request
        url = req.url
        if url.split(":", 1)[0] in ("data", "blob", "about"):
            return await route.continue_()
        reason = None
        try:
            if req.is_navigation_request() and req.frame.parent_frame is None:
                if (await acheck_url(url, self.policy)).origin != self.target.origin:
                    reason = "out-of-scope navigation"
            else:
                await acheck_subresource(url, self.policy, self.target.origin)
        except TargetNotAllowed as exc:
            reason = exc.reason
        if reason is None and req.method not in ("GET", "HEAD"):
            reason = f"{req.method} blocked by safe-exploration policy"
        if reason:
            self.blocked.append(
                {"layer": "route", "url": self.redactor.url(url), "method": req.method, "reason": reason}
            )
            return await route.abort("blockedbyclient")
        self.requests_made += 1
        await route.continue_()

    async def _context(self, name: str) -> BrowserContext:
        v = VIEWPORTS[name]
        ctx = await self._browser.new_context(
            viewport={"width": int(v["width"]), "height": int(v["height"])},  # type: ignore[call-overload,arg-type]
            is_mobile=bool(v["mobile"]),
            has_touch=bool(v["mobile"]),
            device_scale_factor=1,
            accept_downloads=False,
            service_workers="block",
            permissions=[],
            reduced_motion="reduce",
        )
        ctx.set_default_timeout(6000)
        await ctx.route("**/*", self._route)
        ctx.on("page", lambda p: asyncio.ensure_future(p.close()) if len(ctx.pages) > 1 else None)
        return ctx

    # ------------------------------------------------------------------ evidence helpers
    def find_reusable_screenshot(self, url: str, name: str, w: int, h: int, full: bool = False) -> str | None:
        """Reuse a screenshot already in the shared store (A1 desktop capture or an earlier A2 run) for the same URL
        and viewport size instead of capturing again."""
        for ev in reversed(self.store.list(self.scan_id)):
            if ev.kind != "screenshot":
                continue
            m = ev.metadata
            vp = m.get("viewport") or {}
            if m.get("url") == self.redactor.url(url) and (
                (
                    m.get("source") == "hci"
                    and m.get("viewport_name") == name
                    and bool(m.get("full_page")) == full
                )
                or (
                    not full
                    and m.get("source") != "hci"
                    and name == "desktop"
                    and vp.get("width") == w
                    and vp.get("height") == h
                    and not m.get("full_page")
                )
            ):
                return ev.evidence_id
        return None

    async def _shot(self, page: Page, url: str, name: str, full: bool) -> str | None:
        try:
            masks = [
                page.locator(
                    "input:not([type=checkbox]):not([type=radio]):not([type=submit]):not([type=button])"
                ),
                page.locator("textarea"),
            ]
            kw: dict[str, Any] = {"timeout": 8000, "mask": masks, "animations": "disabled"}
            if full:
                h = int(await page.evaluate("Math.min(document.documentElement.scrollHeight, 3000)"))
                w = int(page.viewport_size["width"]) if page.viewport_size else 1280  # type: ignore[index]
                kw.update(full_page=True, clip={"x": 0, "y": 0, "width": w, "height": h})
            png = await page.screenshot(**kw)
            return self.store.add(
                self.scan_id,
                "screenshot",
                png,
                {
                    "source": "hci",
                    "url": self.redactor.url(url),
                    "viewport_name": name,
                    "full_page": full,
                    "viewport": page.viewport_size,
                    "masked": "text inputs and textareas",
                },
            ).evidence_id
        except Exception as exc:  # noqa: BLE001
            self.store.add(
                self.scan_id,
                "log",
                {"error": f"screenshot failed: {exc}"[:300]},
                {"source": "hci", "url": self.redactor.url(url), "log_type": "capture_error"},
            )
            return None

    # ------------------------------------------------------------------ measurement
    async def measure(
        self, url: str, viewports: list[str], *, discover_links: bool = False, capture: bool = True
    ) -> PageMeasurement:
        checked = await acheck_url(url, self.policy)
        if checked.origin != self.target.origin:
            raise TargetNotAllowed("scope", f"origin {checked.origin} is outside the authorized scope")
        pm = PageMeasurement(url=self.redactor.url(url))
        desktop_probe: dict[str, Any] | None = None
        order = sorted(
            viewports, key=lambda n: n != "desktop"
        )  # desktop first: other viewports compare against it
        for name in order:
            v = VIEWPORTS[name]
            vr = ViewportResult(name=name, width=int(v["width"]), height=int(v["height"]))  # type: ignore[call-overload]
            pm.viewports[name] = vr
            ctx = await self._context(name)
            try:
                page = await ctx.new_page()
                try:
                    resp = await page.goto(url, wait_until="domcontentloaded", timeout=self.nav_timeout_ms)
                except PlaywrightError as exc:
                    vr.ok, vr.error = False, str(exc).split("\n")[0][:200]
                    continue
                if resp is not None and BLOCK_HEADER.lower() in {k.lower() for k in resp.headers}:
                    vr.ok, vr.error = False, "navigation blocked by egress policy"
                    continue
                vr.status = resp.status if resp else None
                try:
                    await page.wait_for_load_state("networkidle", timeout=3000)
                except PlaywrightError:
                    pass
                if vr.status and vr.status >= 400:
                    vr.ok, vr.error = False, f"HTTP {vr.status}"
                    continue
                await page.wait_for_timeout(SETTLE_MS)
                pm.title = pm.title or (await page.title())[:120]
                p1 = await page.evaluate(PROBE_JS, {"max": 700, "specW": vr.width})
                await page.wait_for_timeout(SETTLE_MS)
                p2 = await page.evaluate(PROBE_JS, {"max": 700, "specW": vr.width})
                vr.probe = p2
                if discover_links and name == "desktop":
                    hrefs = await page.eval_on_selector_all(
                        "a[href]",
                        "els => els.map(a => ({h: a.href, t: (a.textContent||'').trim().slice(0,60)}))",
                    )
                    pm.links = self._same_origin_links(hrefs)
                if capture:
                    reuse = self.find_reusable_screenshot(url, name, vr.width, vr.height)
                    vr.reused_screenshot = reuse is not None
                    vr.screenshot_viewport = reuse or await self._shot(page, url, name, False)
                    if name in ("desktop", "mobile"):
                        vr.screenshot_full = self.find_reusable_screenshot(
                            url, name, vr.width, vr.height, True
                        ) or await self._shot(page, url, name, True)
                focus: list[dict[str, Any]] = []
                if name == "desktop":
                    focus = await self._focus_walk(page)
                    vr.focus = focus
                s_defects, extras = run_checks(name, vr.width, p1, focus, desktop_probe)
                d_defects, extras2 = run_checks(name, vr.width, p2, focus, desktop_probe)
                stable, unstable = split_stable(s_defects, d_defects)
                vr.defects_stable, vr.defects_unstable, vr.extras = stable, unstable, extras2
                if name == "desktop":
                    desktop_probe = p2
                vr.snapshot_evidence = self.store.add(
                    self.scan_id,
                    "log",
                    self.redactor.obj(
                        {
                            "url": url,
                            "viewport": name,
                            "doc": p2["doc"],
                            "headings": p2["headings"],
                            "navs": p2["navs"],
                            "element_count": len(p2["elements"]),
                            "elements": p2["elements"][:250],
                            "focus": focus,
                            "defects": [d.model_dump() for d in stable],
                        }
                    ),
                    {
                        "source": "hci",
                        "log_type": "hci_snapshot",
                        "url": self.redactor.url(url),
                        "viewport_name": name,
                    },
                ).evidence_id
            except PlaywrightError as exc:
                vr.ok, vr.error = False, str(exc).split("\n")[0][:200]
            finally:
                await ctx.close()
        return pm

    async def _focus_walk(self, page: Page) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        seen: set[int] = set()
        try:
            await page.evaluate(
                "document.activeElement && document.activeElement.blur && document.activeElement.blur()"
            )
            for _ in range(MAX_FOCUS_TABS):
                await page.keyboard.press("Tab")
                info = await page.evaluate(FOCUS_JS)
                if info is None:
                    continue
                if info["i"] in seen:
                    break
                seen.add(info["i"])
                out.append(info)
        except PlaywrightError:
            pass
        return out

    def _same_origin_links(self, hrefs: list[dict[str, str]]) -> list[str]:
        base = urlsplit(self.target.url)
        out: list[str] = []
        for h in hrefs:
            u = urlsplit(h["h"])
            if u.scheme not in ("http", "https") or (u.scheme, u.netloc.lower()) != (
                base.scheme,
                base.netloc.lower(),
            ):
                continue
            if RISKY_PATH.search(u.path) or is_destructive(h.get("t")):
                continue
            n = normalize_url(h["h"])
            if n not in out:
                out.append(n)
        return out
