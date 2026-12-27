"""Fresh-browser observation used by A5 (AIBV) for independent replay and clean-session retesting.

Independence: a brand-new Chromium process and context per call (no cookies/storage/cache from the scan),
all traffic through the policy proxy, safe methods only, and the claimed trigger control is RE-LOCATED by
its visible text - the original agent's selector/index is never reused.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from playwright.async_api import Error as PlaywrightError
from playwright.async_api import async_playwright

from app.security.egress_proxy import BLOCK_HEADER, EgressProxy
from app.security.target_guard import TargetNotAllowed, TargetPolicy, acheck_url
from app.tools.exploration import CLICKABLE, SAFE_METHODS, is_destructive


@dataclass
class ReplayObservation:
    page_status: int | None = None
    nav_error: str | None = None
    responses: list[dict[str, Any]] = field(default_factory=list)
    failures: list[dict[str, Any]] = field(default_factory=list)
    exceptions: list[str] = field(default_factory=list)
    console_errors: list[str] = field(default_factory=list)
    blocked: list[str] = field(default_factory=list)
    trigger_found: bool | None = None  # None: no trigger requested
    trigger_clicked: bool = False
    trigger_refused_unsafe: bool = False
    duration: float = 0.0


async def observe(
    url: str,
    policy: TargetPolicy,
    scope_origin: str,
    *,
    trigger_text: str | None = None,
    nav_timeout_ms: int = 8000,
    settle_ms: int = 700,
    pre_delay_s: float = 0.0,
    viewport: tuple[int, int] = (1280, 800),
    disable_cache: bool = False,
) -> ReplayObservation:
    obs = ReplayObservation()
    t0 = time.monotonic()
    proxy = EgressProxy(
        policy, on_block=lambda i: obs.blocked.append(f"{i['host']}:{i['port']} {i['reason']}")
    )
    port = await proxy.start()
    try:
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(
                headless=True, proxy={"server": f"http://127.0.0.1:{port}", "bypass": "<-loopback>"}
            )
            try:
                ctx = await browser.new_context(
                    viewport={"width": viewport[0], "height": viewport[1]},
                    accept_downloads=False,
                    service_workers="block",
                    permissions=[],
                )
                ctx.set_default_timeout(4000)

                async def route(r) -> None:  # noqa: ANN001
                    req = r.request
                    if req.url.split(":", 1)[0] in ("data", "blob", "about"):
                        await r.continue_()
                        return
                    if req.method not in SAFE_METHODS:
                        await r.abort("blockedbyclient")
                        return
                    if req.is_navigation_request() and req.frame.parent_frame is None:
                        try:
                            checked = await acheck_url(req.url, policy)
                        except TargetNotAllowed:
                            await r.abort("blockedbyclient")
                            return
                        if checked.origin != scope_origin:
                            await r.abort("blockedbyclient")
                            return
                    await r.continue_()

                await ctx.route("**/*", route)
                page = await ctx.new_page()
                if disable_cache:
                    cdp = await ctx.new_cdp_session(page)
                    await cdp.send("Network.enable")
                    await cdp.send("Network.setCacheDisabled", {"cacheDisabled": True})

                def on_response(resp) -> None:  # noqa: ANN001
                    if any(k.lower() == BLOCK_HEADER.lower() for k in resp.headers):
                        return
                    obs.responses.append(
                        {
                            "url": resp.url,
                            "status": resp.status,
                            "method": resp.request.method,
                            "resource_type": resp.request.resource_type,
                        }
                    )

                def on_failed(req) -> None:  # noqa: ANN001
                    f = req.failure or ""
                    if "ERR_BLOCKED_BY_CLIENT" in f or "ERR_ABORTED" in f or "ERR_TUNNEL" in f:
                        return
                    obs.failures.append({"url": req.url, "failure": f, "method": req.method})

                page.on("response", on_response)
                page.on("requestfailed", on_failed)
                page.on("pageerror", lambda e: obs.exceptions.append(getattr(e, "message", str(e))))
                page.on(
                    "console",
                    lambda m: (
                        obs.console_errors.append(m.text)
                        if m.type == "error" and not m.text.startswith("Failed to load resource")
                        else None
                    ),
                )
                page.on("dialog", lambda d: d.dismiss())
                if pre_delay_s:
                    import asyncio

                    await asyncio.sleep(pre_delay_s)
                try:
                    resp = await page.goto(url, wait_until="domcontentloaded", timeout=nav_timeout_ms)
                    obs.page_status = resp.status if resp else None
                    try:
                        await page.wait_for_load_state("networkidle", timeout=2000)
                    except PlaywrightError:
                        pass
                except PlaywrightError as exc:
                    obs.nav_error = str(exc).split("\n")[0][:200]
                if trigger_text is not None and obs.nav_error is None:
                    obs.trigger_found = False
                    cand = page.locator(CLICKABLE).filter(has_text=trigger_text)
                    n = await cand.count()
                    if n == 0:  # inputs carry their label in value, not text
                        cand = page.locator(f'input[value="{trigger_text}"]')
                        n = await cand.count()
                    if n:
                        el = cand.first
                        if await el.is_visible() and await el.is_enabled():
                            obs.trigger_found = True
                            if is_destructive(trigger_text):
                                obs.trigger_refused_unsafe = True  # never click a destructive-looking control
                            else:
                                try:
                                    await el.click(timeout=3000)
                                    obs.trigger_clicked = True
                                    await page.wait_for_timeout(settle_ms)
                                    try:
                                        await page.wait_for_load_state("networkidle", timeout=1500)
                                    except PlaywrightError:
                                        pass
                                except PlaywrightError:
                                    obs.trigger_found = False
                else:
                    await page.wait_for_timeout(settle_ms)
            finally:
                await browser.close()
    finally:
        await proxy.stop()
        obs.duration = time.monotonic() - t0
    return obs
