"""Step-by-step safe browser session used by the orchestrator (adaptive exploration).

Same safety stack as the crawler: policy proxy for all egress, same-origin main-frame navigation only, safe HTTP
methods only, destructive-looking controls never offered, redaction of everything stored. The session never
accepts a free-form URL or selector from callers: it only executes options IT offered in the last observation.
"""

from __future__ import annotations

import asyncio
import time
from collections import OrderedDict
from typing import Any
from urllib.parse import urlsplit

from playwright.async_api import Error as PlaywrightError
from playwright.async_api import Page, async_playwright

from app.evidence.collector import EvidenceCollector, Observation, Visit, now_iso
from app.evidence.redaction import Redactor
from app.evidence.store import EvidenceStore
from app.orchestrator.models import Option, PageObservation
from app.orchestrator.sanitize import sanitize_untrusted
from app.security.egress_proxy import BLOCK_HEADER, EgressProxy
from app.security.target_guard import (
    CheckedTarget,
    TargetNotAllowed,
    TargetPolicy,
    acheck_subresource,
    acheck_url,
)
from app.tools.exploration import (
    CLICKABLE,
    RISKY_PATH,
    SAFE_METHODS,
    discover_elements,
    is_destructive,
    normalize_url,
)

MAX_LINK_OPTIONS = 15
MAX_CONTROL_OPTIONS = 6


class ToolError(Exception):
    """A tool refused or failed. `code`: out_of_scope | unknown_option | not_actionable | navigation_failed | blocked."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class BrowserSession:
    def __init__(
        self,
        *,
        scan_id: str,
        target: CheckedTarget,
        policy: TargetPolicy,
        store: EvidenceStore,
        redactor: Redactor,
        nav_timeout_ms: int = 10000,
    ) -> None:
        self.scan_id, self.target, self.policy, self.redactor = scan_id, target, policy, redactor
        self.nav_timeout_ms = nav_timeout_ms
        self.collector = EvidenceCollector(scan_id, store, redactor)
        self.pages: list[dict[str, Any]] = []
        self.action_history: list[dict[str, Any]] = []
        self.blocked: list[dict[str, Any]] = []
        self.visited: set[str] = set()
        self.status_by_resource: dict[str, set[int]] = {}
        self.environment: dict[str, Any] = {}
        self._frontier: OrderedDict[str, dict[str, str]] = OrderedDict()
        self._path_to: dict[str, list[str]] = {}
        self._clicked: set[tuple[str, str]] = set()
        self._link_ids: dict[str, str] = {}
        self._control_ids: dict[str, tuple[int, str]] = {}
        self._last_visit: Visit | None = None
        self._last_status: int | None = None
        self._step = 0
        self._action_id = 0
        self._analyzed = 0
        self.dup_skipped = 0
        self._page: Page | None = None

    # ------------------------------------------------------------------ lifecycle
    async def __aenter__(self) -> BrowserSession:
        self._proxy = EgressProxy(self.policy, on_block=self._on_proxy_block)
        port = await self._proxy.start()
        self._pw = await async_playwright().start()
        self._browser = await self._pw.chromium.launch(
            headless=True, proxy={"server": f"http://127.0.0.1:{port}", "bypass": "<-loopback>"}
        )
        self._ctx = await self._browser.new_context(
            viewport={"width": 1280, "height": 800},
            accept_downloads=False,
            service_workers="block",
            permissions=[],
        )
        self._ctx.set_default_timeout(5000)
        await self._ctx.route("**/*", self._route)
        self._page = await self._ctx.new_page()
        self.collector.attach(self._page)

        async def _close_popup(p) -> None:  # noqa: ANN001
            try:
                await p.close()
            except Exception:
                pass

        self._ctx.on(
            "page", lambda p: asyncio.ensure_future(_close_popup(p)) if p is not self._page else None
        )

        self.environment = {
            "browser": "chromium",
            "browser_version": self._browser.version,
            "viewport": {"width": 1280, "height": 800},
        }
        return self

    async def __aexit__(self, *exc: object) -> None:
        for closer in (self._ctx.close, self._browser.close, self._pw.stop, self._proxy.stop):
            try:
                await closer()
            except Exception:
                pass

    def _on_proxy_block(self, info: dict) -> None:
        self.blocked.append(
            {
                "ts": now_iso(),
                "layer": "egress_proxy",
                "url": f"{info['host']}:{info['port']}",
                "method": info["method"],
                "reason": info["reason"],
            }
        )

    async def _route(self, route) -> None:  # noqa: ANN001
        req = route.request
        url = req.url
        if url.split(":", 1)[0] in ("data", "blob", "about"):
            await route.continue_()
            return
        reason = None
        try:
            if req.is_navigation_request() and req.frame.parent_frame is None:
                checked = await acheck_url(url, self.policy)
                if checked.origin != self.target.origin:
                    reason = f"out-of-scope navigation to {checked.origin}"
            else:
                await acheck_subresource(url, self.policy, self.target.origin)
        except TargetNotAllowed as exc:
            reason = exc.reason
        if reason is None and req.method not in SAFE_METHODS:
            reason = f"{req.method} request blocked by safe-exploration policy"
        if reason:
            self.collector.blocked_urls.add(url)
            self.blocked.append(
                {
                    "ts": now_iso(),
                    "layer": "route",
                    "url": self.redactor.url(url),
                    "method": req.method,
                    "reason": reason,
                }
            )
            await route.abort("blockedbyclient")
            return
        await route.continue_()

    # ------------------------------------------------------------------ helpers
    def _record(self, **kw: Any) -> dict[str, Any]:
        self._action_id += 1
        rec = {
            "action_id": self._action_id,
            "timestamp": now_iso(),
            "state_before": {},
            "state_after": {},
            "result": "ok",
            "detail": "",
            "url_after": "",
            **kw,
        }
        self.action_history.append(rec)
        return rec

    @property
    def frontier_size(self) -> int:
        return len(self._frontier)

    def report_view(self) -> dict[str, Any]:
        """Phase-2-shaped report so AIBV's action-trace verification can read this session's history."""
        return {
            "scan_id": self.scan_id,
            "target_url": self.target.url,
            "pages": self.pages,
            "action_history": self.action_history,
            "blocked_requests": self.blocked,
        }

    def new_observations(self) -> list[Observation]:
        obs = self.collector.observations[self._analyzed :]
        self._analyzed = len(self.collector.observations)
        return obs

    def _track_statuses(self, visit: Visit) -> None:
        for e in visit.network:
            if "status" in e and e.get("resource_type") in (
                "document",
                "xhr",
                "fetch",
                "script",
                "stylesheet",
                "image",
            ):
                self.status_by_resource.setdefault(urlsplit(e["url"]).path or "/", set()).add(
                    int(e["status"])
                )

    # ------------------------------------------------------------------ tools
    async def visit(self, url: str, via: list[str]) -> PageObservation:
        norm = normalize_url(url)
        try:
            checked = await acheck_url(url, self.policy)
        except TargetNotAllowed as exc:
            raise ToolError("out_of_scope", exc.reason) from exc
        if checked.origin != self.target.origin:
            raise ToolError("out_of_scope", f"origin {checked.origin} is outside the authorized scope")
        self._step += 1
        label = f"step-{self._step}-visit"
        path = list(via) or [f"Open {self.redactor.url(url)}"]
        self._path_to[norm] = path
        self._frontier.pop(norm, None)
        self.visited.add(norm)
        page = self._page
        assert page is not None
        status: int | None = None
        async with self.collector.visit(page, label, url, path) as visit:
            rec = self._record(
                type="navigate", page_url=self.redactor.url(url), target=self.redactor.url(url)
            )
            try:
                resp = await page.goto(url, wait_until="domcontentloaded", timeout=self.nav_timeout_ms)
                await self.collector.wait_idle(timeout_ms=2500)
            except PlaywrightError as exc:
                msg = str(exc).split("\n")[0][:200]
                rec["result"], rec["detail"] = "error", msg
                if "ERR_BLOCKED_BY_CLIENT" not in msg:
                    self.collector._add_obs(
                        Observation(
                            kind="nav_failure",
                            url=self.redactor.url(url),
                            page_url=self.redactor.url(url),
                            message=f"Navigation failed: {msg}",
                            extra={"attempts": 1},
                        )
                    )
                self.pages.append({"url": self.redactor.url(url), "status": None, "error": msg})
                self._last_visit, self._last_status = visit, None
                raise ToolError("navigation_failed", msg) from exc
            if resp is not None and BLOCK_HEADER.lower() in {k.lower() for k in resp.headers}:
                rec["result"], rec["detail"] = "blocked", "blocked by egress policy"
                self.pages.append({"url": self.redactor.url(url), "status": None, "blocked": True})
                raise ToolError("blocked", "navigation blocked by egress policy")
            status = resp.status if resp else None
            rec["detail"], rec["url_after"] = f"HTTP {status}", self.redactor.url(page.url)
            if status and status >= 400 and len(path) > 1:
                for o in visit.observations:
                    if o.kind == "http_error":
                        o.extra["referrer_path"] = path[-1]
            await self.collector.capture_page(page, label)
            self.pages.append(
                {"url": self.redactor.url(page.url), "status": status, "title": (await page.title())[:120]}
            )
        self._track_statuses(visit)
        self._last_visit, self._last_status = visit, status
        return await self._build_observation(visit, status, discover=bool(status and status < 400))

    async def click(self, option_id: str) -> PageObservation:
        if option_id not in self._control_ids:
            raise ToolError("unknown_option", f"'{option_id}' is not an offered control")
        index, text = self._control_ids[option_id]
        page = self._page
        assert page is not None
        page_url = self.redactor.url(page.url)
        norm = normalize_url(page.url)
        self._clicked.add((norm, text))
        self._step += 1
        label = f"step-{self._step}-click"
        path = [*self._path_to.get(norm, [f"Open {page_url}"]), f"Click '{text}'"]
        before = await self.collector.state_snapshot(page)
        async with self.collector.visit(page, label, page.url, path) as visit:
            rec = self._record(
                type="click",
                page_url=page_url,
                target=self.redactor.text(text),
                state_before={k: before.get(k) for k in ("url", "dom_hash")},
            )
            self.collector.trigger = {"type": "click", "text": self.redactor.text(text), "page_url": page_url}
            try:
                await page.locator(CLICKABLE).nth(index).click(timeout=3000)
                await self.collector.wait_idle()
            except PlaywrightError as exc:
                rec["result"], rec["detail"] = "error", str(exc).split("\n")[0][:200]
                self.collector._add_obs(
                    Observation(
                        kind="interaction_error",
                        url=page_url,
                        page_url=page_url,
                        message=f"Click on '{self.redactor.text(text)}' failed: {rec['detail'][:120]}",
                        extra={"control": self.redactor.text(text), "path": path},
                    )
                )
            finally:
                self.collector.trigger = None
            after = await self.collector.state_snapshot(page)
            rec["state_after"] = {k: after.get(k) for k in ("url", "dom_hash")}
            rec["url_after"] = after.get("url", "")
            changed_url = after.get("url") != before.get("url")
            changed_dom = after.get("dom_hash") != before.get("dom_hash")
            if rec["result"] == "ok":
                rec["detail"] = (
                    "navigated"
                    if changed_url
                    else ("page content changed" if changed_dom else "no visible effect")
                )
                if rec["detail"] == "no visible effect":
                    rec["result"] = "no_visible_effect"
            if changed_url:
                n2 = normalize_url(page.url)
                self.visited.add(n2)
                self._frontier.pop(n2, None)
                self._path_to[n2] = path
                self.pages.append({"url": self.redactor.url(page.url), "status": None, "via": "click"})
            if changed_url or changed_dom:  # identical state would only duplicate evidence
                await self.collector.capture_page(page, label)
        self._track_statuses(visit)
        self._last_visit = visit
        return await self._build_observation(visit, self._last_status, discover=True)

    async def observe(self) -> PageObservation:
        if self._last_visit is None:
            raise ToolError("not_actionable", "no page has been visited yet")
        return await self._build_observation(
            self._last_visit, self._last_status, discover=self._last_status is None or self._last_status < 400
        )

    # ------------------------------------------------------------------ observation building
    async def _build_observation(self, visit: Visit, status: int | None, discover: bool) -> PageObservation:
        page = self._page
        assert page is not None
        flags: list[str] = []
        skipped = 0
        self._control_ids = {}
        controls: list[tuple[int, str]] = []
        if discover:
            try:
                disc = await discover_elements(page)
            except PlaywrightError:
                disc = {"links": [], "clickables": [], "forms": []}
            for link in disc["links"]:
                href = link["href"]
                sp = urlsplit(href)
                if sp.scheme not in ("http", "https") or link["raw"].strip().lower().startswith(
                    "javascript:"
                ):
                    continue
                if f"{sp.scheme}://{sp.netloc.lower()}" != self.target.origin or link["download"]:
                    continue
                if is_destructive(link["text"]) or RISKY_PATH.search(sp.path):
                    skipped += 1
                    continue
                n = normalize_url(href)
                if n in self.visited:
                    self.dup_skipped += (
                        1  # already explored: evidence is reused, the page is not scanned again
                    )
                if n not in self.visited and n not in self._frontier:
                    self._frontier[n] = {
                        "url": href,
                        "text": link["text"],
                        "found_on": self.redactor.url(page.url),
                    }
            cur = normalize_url(page.url)
            for el in disc["clickables"]:
                label = el["text"] or el["id"] or el["name"] or el["tag"]
                if el["disabled"] or not el["visible"] or (cur, label) in self._clicked:
                    continue
                if is_destructive(
                    el["text"], el["id"], el["name"], el["cls"], el["aria"], el["data"], el["form_action"]
                ):
                    skipped += 1
                    continue
                if el["in_form"] and el["form_method"] != "get":
                    skipped += 1
                    continue
                if el["in_form"] and any(
                    f["has_password"] for f in disc["forms"] if f["method"] == el["form_method"]
                ):
                    skipped += 1
                    continue
                controls.append((el["index"], label))
        options: list[Option] = []
        self._link_ids = {}
        for i, info in enumerate(list(self._frontier.values())[:MAX_LINK_OPTIONS], 1):
            txt, f = sanitize_untrusted(info["text"] or info["url"], 60, self.redactor)
            flags += f
            oid = f"L{i}"
            self._link_ids[oid] = info["url"]
            options.append(
                Option(
                    id=oid,
                    kind="link",
                    text=txt,
                    url=self.redactor.url(info["url"]),
                    found_on=info["found_on"],
                )
            )
        for i, (index, label) in enumerate(controls[:MAX_CONTROL_OPTIONS], 1):
            txt, f = sanitize_untrusted(label, 60, self.redactor)
            flags += f
            oid = f"C{i}"
            self._control_ids[oid] = (index, label)
            options.append(Option(id=oid, kind="control", text=txt, found_on=self.redactor.url(page.url)))
        try:
            body = await page.evaluate("document.body ? document.body.innerText : ''")
            title = (await page.title())[:120]
        except PlaywrightError:
            body, title = "", ""
        excerpt, f = sanitize_untrusted(body, 700, self.redactor)
        flags += f
        title, f = sanitize_untrusted(title, 80, self.redactor)
        flags += f
        cons = []
        for e in visit.console:
            if e.get("type") in ("error", "pageerror"):
                t, f = sanitize_untrusted(str(e.get("text", "")), 160, self.redactor)
                flags += f
                cons.append(t)
        failed = []
        for e in visit.network:
            if "failure" in e or (e.get("status") or 0) >= 400:
                t, f = sanitize_untrusted(
                    f"{e.get('method', '')} {e['url']} {e.get('failure') or e.get('status')}",
                    160,
                    self.redactor,
                )
                flags += f
                failed.append(t)
        state = await self.collector.state_snapshot(page)
        return PageObservation(
            step=self._step,
            url=self.redactor.url(page.url),
            title=title,
            status=status,
            text_excerpt=excerpt,
            options=options,
            skipped_unsafe=skipped,
            console_errors=cons[:5],
            failed_requests=failed[:5],
            evidence_ids=list(visit.evidence_ids),
            dom_hash=str(state.get("dom_hash", "")),
            injection_flags=sorted(set(flags)),
            blocked_requests=len(self.blocked),
            more_links=max(0, len(self._frontier) - MAX_LINK_OPTIONS),
        )

    def parent_path(self) -> list[str]:
        """Human-readable steps that led to the page currently shown (used for reproduction steps)."""
        if self._page is None:
            return []
        return list(
            self._path_to.get(normalize_url(self._page.url), [f"Open {self.redactor.url(self.target.url)}"])
        )

    def link_url(self, option_id: str) -> str:
        if option_id not in self._link_ids:
            raise ToolError("unknown_option", f"'{option_id}' is not an offered link")
        return self._link_ids[option_id]

    def link_text(self, option_id: str) -> str:
        url = self._link_ids.get(option_id, "")
        info = self._frontier.get(normalize_url(url), {})
        return info.get("text", "") or url

    def started_at(self) -> float:
        return time.monotonic()
