"""Common exploration engine (Playwright). Reused by later agents (HCI, security, performance).

Safety layers, in order:
1. Network layer (context.route): main-frame navigation must stay on the scan origin and pass the
   authorization/SSRF guard on every hop (including redirects); subresources must be public;
   non-GET/HEAD/OPTIONS requests are aborted unless explicitly allowed.
2. Element policy: destructive-looking controls, non-GET forms, password forms and risky links are
   never clicked/submitted; they are recorded as skipped actions with the reason.
3. Budgets: max pages / actions / retries / seconds, plus cooperative cancellation.
"""

from __future__ import annotations

import asyncio
import re
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urldefrag, urlencode, urljoin, urlsplit, urlunsplit

from playwright.async_api import Error as PlaywrightError
from playwright.async_api import TimeoutError as PlaywrightTimeout
from playwright.async_api import async_playwright

from app.evidence.collector import EvidenceCollector, Observation, now_iso
from app.evidence.redaction import REDACTED, Redactor
from app.evidence.store import EvidenceStore
from app.schemas.web_scan import ExplorationLimits, Scenario, TestAccount
from app.security.egress_proxy import BLOCK_HEADER, EgressProxy
from app.security.target_guard import (
    CheckedTarget,
    TargetNotAllowed,
    TargetPolicy,
    acheck_subresource,
    acheck_url,
)

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
DESTRUCTIVE = re.compile(
    r"(?i)\b(delete|remove|destroy|erase|drop|wipe|clear[ _-]?all|deactivate|close[ _-]?account|"
    r"cancel[ _-]?(subscription|order|account|plan)|unsubscribe|buy|purchase|pay|payment|checkout|"
    r"place[ _-]?order|order[ _-]?now|confirm[ _-]?order|donate|send|post|publish|transfer|withdraw|"
    r"subscribe|sign[ _-]?out|log[ _-]?out|logout|signout|reset|revoke|terminate|ban|block|apply|submit[ _-]?order)\b"
)
RISKY_PATH = re.compile(
    r"(?i)/(logout|signout|log-out|sign-out|delete|remove|destroy|unsubscribe|checkout|pay)(/|\?|$|[-_])"
)
CLICKABLE = "button, [role=button], input[type=button], input[type=submit], input[type=reset]"


class StopExploration(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class ActionRecord:
    action_id: int
    type: str  # navigate|click|submit_form|fill|press|wait|login|skip
    timestamp: str
    page_url: str
    target: str = ""
    result: str = "ok"  # ok|error|skipped|no_visible_effect|blocked
    detail: str = ""
    url_after: str = ""
    state_before: dict[str, Any] = field(default_factory=dict)
    state_after: dict[str, Any] = field(default_factory=dict)


@dataclass
class ExplorationState:
    started_at: str = field(default_factory=now_iso)
    finished_at: str | None = None
    stop_reason: str | None = None
    pages_visited: list[dict[str, Any]] = field(default_factory=list)
    actions: list[ActionRecord] = field(default_factory=list)
    skipped: list[dict[str, Any]] = field(default_factory=list)
    blocked_requests: list[dict[str, Any]] = field(default_factory=list)
    external_links: set[str] = field(default_factory=set)
    scenario_results: list[dict[str, Any]] = field(default_factory=list)


def normalize_url(url: str) -> str:
    url, _ = urldefrag(url)
    p = urlsplit(url)
    q = urlencode(sorted(parse_qsl(p.query, keep_blank_values=True)))
    path = p.path or "/"
    return urlunsplit((p.scheme, p.netloc.lower(), path, q, ""))


def is_destructive(*texts: str | None) -> bool:
    return any(t and DESTRUCTIVE.search(t) for t in texts)


async def discover_elements(page) -> dict[str, Any]:  # noqa: ANN001
    """Links, clickable controls and forms of the current page (shared by the crawler and the orchestrator)."""
    return await page.evaluate(
        """(sel) => {
          const abs = (h) => { try { return new URL(h, location.href).href } catch (e) { return null } };
          const links = [...document.querySelectorAll('a[href]')].map(a => ({
            href: abs(a.getAttribute('href')), raw: a.getAttribute('href') || '',
            text: (a.innerText || a.getAttribute('aria-label') || '').trim().slice(0, 80),
            download: a.hasAttribute('download'), target: a.target || ''
          })).filter(l => l.href);
          const clickables = [...document.querySelectorAll(sel)].map((el, i) => {
            const form = el.closest('form');
            const r = el.getBoundingClientRect();
            return {
              index: i, tag: el.tagName.toLowerCase(), type: el.getAttribute('type') || '',
              text: (el.innerText || el.value || el.getAttribute('aria-label') || '').trim().slice(0, 80),
              id: el.id || '', name: el.getAttribute('name') || '', cls: el.className && el.className.toString ? el.className.toString().slice(0, 80) : '',
              aria: el.getAttribute('aria-label') || '', data: [...el.getAttributeNames()].filter(n => n.startsWith('data-')).map(n => el.getAttribute(n)).join(' ').slice(0, 120),
              disabled: !!el.disabled || el.getAttribute('aria-disabled') === 'true',
              visible: r.width > 0 && r.height > 0,
              in_form: !!form, form_method: form ? (form.method || 'get').toLowerCase() : '',
              form_action: form ? (form.getAttribute('action') || '') : ''
            };
          });
          const forms = [...document.forms].map((f, i) => ({
            index: i, method: (f.method || 'get').toLowerCase(), action: f.getAttribute('action') || '',
            id: f.id || '', has_password: !!f.querySelector('input[type=password]'),
            text_inputs: f.querySelectorAll('input:not([type]), input[type=text], input[type=search], textarea').length,
            text: (f.innerText || '').trim().slice(0, 80)
          }));
          return {links, clickables, forms};
        }""",
        CLICKABLE,
    )


class ExplorationEngine:
    def __init__(
        self,
        *,
        scan_id: str,
        target: CheckedTarget,
        policy: TargetPolicy,
        store: EvidenceStore,
        limits: ExplorationLimits,
        scenarios: list[Scenario] | None = None,
        test_account: TestAccount | None = None,
        allow_mutating_requests: bool = False,
        is_cancelled: Callable[[], bool] = lambda: False,
        on_progress: Callable[[ExplorationState], None] | None = None,
    ) -> None:
        self.scan_id, self.target, self.policy, self.limits = scan_id, target, policy, limits
        self.scenarios = scenarios or []
        self.test_account = test_account
        self.allow_mutating = allow_mutating_requests
        self.is_cancelled = is_cancelled
        self.on_progress = on_progress
        self.redactor = Redactor()
        if test_account:
            self.redactor.add_literal(test_account.username.get_secret_value())
            self.redactor.add_literal(test_account.password.get_secret_value())
        self.collector = EvidenceCollector(scan_id, store, self.redactor)
        self.state = ExplorationState()
        self._deadline = 0.0
        self._action_id = 0
        self._mutations_ok = False  # temporarily true during login / scenarios if allowed
        self.environment: dict[str, Any] = {}

    # ------------------------------------------------------------------ budgets
    def _check_budget(self) -> None:
        if self.is_cancelled():
            raise StopExploration("cancelled")
        if time.monotonic() > self._deadline:
            raise StopExploration("max_seconds")

    def _progress(self) -> None:
        if self.on_progress:
            self.on_progress(self.state)

    def _record(self, **kw: Any) -> ActionRecord:
        self._action_id += 1
        rec = ActionRecord(action_id=self._action_id, timestamp=now_iso(), **kw)
        self.state.actions.append(rec)
        self._progress()
        return rec

    # ------------------------------------------------------------------ network policy
    async def _route(self, route) -> None:  # noqa: ANN001
        req = route.request
        url = req.url
        if url.split(":", 1)[0] in ("data", "blob", "about"):
            await route.continue_()
            return
        reason = None
        try:
            main_nav = req.is_navigation_request() and req.frame.parent_frame is None
            if main_nav:
                checked = await acheck_url(url, self.policy)
                if checked.origin != self.target.origin:
                    reason = f"out-of-scope navigation to {checked.origin}"
                    self.state.external_links.add(self.redactor.url(url))
            else:
                await acheck_subresource(url, self.policy, self.target.origin)
        except TargetNotAllowed as exc:
            reason = exc.reason
        if reason is None and req.method not in SAFE_METHODS and not self._mutations_ok:
            reason = f"{req.method} request blocked by safe-exploration policy"
        if reason:
            self.collector.blocked_urls.add(url)
            self.state.blocked_requests.append(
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

    # ------------------------------------------------------------------ main entry
    async def run(self) -> ExplorationState:
        self._deadline = time.monotonic() + self.limits.max_seconds
        async with async_playwright() as pw:
            proxy = EgressProxy(self.policy, on_block=self._proxy_blocked)
            proxy_port = await proxy.start()
            browser = await pw.chromium.launch(
                headless=True,
                # '<-loopback>' forces even 127.0.0.1/localhost through the proxy so it cannot be bypassed.
                proxy={"server": f"http://127.0.0.1:{proxy_port}", "bypass": "<-loopback>"},
            )
            try:
                context = await browser.new_context(  # fresh isolated context per scan
                    viewport={"width": 1280, "height": 800},
                    accept_downloads=False,
                    service_workers="block",
                    ignore_https_errors=False,
                    permissions=[],
                )
                self.environment = {
                    "browser": "chromium",
                    "browser_version": browser.version,
                    "viewport": {"width": 1280, "height": 800},
                    "headless": True,
                }
                context.set_default_timeout(5000)
                await context.route("**/*", self._route)
                context.on("page", lambda p: asyncio.ensure_future(self._close_popup(p)))
                page = await context.new_page()
                self.collector.attach(page)
                try:
                    await self._run_phases(page)
                except StopExploration as stop:
                    self.state.stop_reason = stop.reason
                finally:
                    self.state.finished_at = now_iso()
                    if self.state.stop_reason is None:
                        self.state.stop_reason = "completed"
                    await context.close()
            finally:
                await browser.close()
                await proxy.stop()
        return self.state

    def _proxy_blocked(self, info: dict) -> None:
        self.state.blocked_requests.append(
            {
                "ts": now_iso(),
                "layer": "egress_proxy",
                "url": f"{info['host']}:{info['port']}",
                "method": info["method"],
                "reason": info["reason"],
            }
        )
        self._progress()

    async def _close_popup(self, popup) -> None:  # noqa: ANN001
        if self._first_page_seen:
            try:
                await popup.close()
            except Exception:
                pass

    _first_page_seen = False

    async def _run_phases(self, page) -> None:  # noqa: ANN001
        self._first_page_seen = True
        if self.test_account:
            await self._login(page)
        try:
            await self._explore(page)
        except StopExploration as stop:
            if stop.reason in ("cancelled", "max_seconds"):
                raise  # hard stops end everything
            self.state.stop_reason = stop.reason  # page/action budget only ends crawling; scenarios still run
        for sc in self.scenarios:
            await self._run_scenario(page, sc)

    # ------------------------------------------------------------------ navigation
    async def _goto(self, page, url: str) -> tuple[Any, str | None]:  # noqa: ANN001
        """Navigate with retries. Returns (response, error)."""
        err = None
        for _attempt in range(self.limits.max_retries + 1):
            self._check_budget()
            try:
                resp = await page.goto(url, wait_until="domcontentloaded", timeout=self.limits.nav_timeout_ms)
                try:
                    await page.wait_for_load_state("networkidle", timeout=2500)
                except PlaywrightTimeout:
                    pass
                return resp, None
            except PlaywrightError as exc:
                err = str(exc).split("\n")[0][:300]
                if "ERR_BLOCKED_BY_CLIENT" in err:
                    return None, err  # policy block; retrying will not help
        return None, err

    async def _discover(self, page) -> dict[str, Any]:  # noqa: ANN001
        return await discover_elements(page)

    # ------------------------------------------------------------------ exploration (BFS)
    async def _explore(self, page) -> None:  # noqa: ANN001
        start = normalize_url(self.target.url)
        queue: deque[tuple[str, list[str]]] = deque([(start, [f"Open {self.redactor.url(self.target.url)}"])])
        seen = {start}
        pages = 0
        while queue:
            self._check_budget()
            if pages >= self.limits.max_pages:
                raise StopExploration("max_pages")
            url, path = queue.popleft()
            pages += 1
            await self._visit_page(page, url, path, queue, seen)

    def _enqueue(self, queue, seen, href: str, path: list[str], step: str) -> None:  # noqa: ANN001
        n = normalize_url(href)
        if n in seen:
            return
        seen.add(n)
        queue.append((n, [*path, step]))

    async def _visit_page(self, page, url: str, path: list[str], queue, seen) -> None:  # noqa: ANN001
        label = f"page-{len(self.state.pages_visited) + 1}"
        async with self.collector.visit(page, label, url, path) as visit:
            rec = self._record(
                type="navigate", page_url=self.redactor.url(url), target=self.redactor.url(url)
            )
            resp, err = await self._goto(page, url)
            if err:
                rec.result, rec.detail = "error", err
                if "ERR_BLOCKED_BY_CLIENT" not in err:
                    self.collector._add_obs(
                        Observation(
                            kind="nav_failure",
                            url=self.redactor.url(url),
                            page_url=self.redactor.url(url),
                            message=f"Navigation failed after {self.limits.max_retries + 1} attempt(s): {err}",
                            extra={"attempts": self.limits.max_retries + 1},
                        )
                    )
                else:
                    rec.result = "blocked"
                self.state.pages_visited.append({"url": self.redactor.url(url), "status": None, "error": err})
                if page.url not in ("", "about:blank"):
                    await self.collector.capture_page(page, label)
                return
            if resp is not None and BLOCK_HEADER.lower() in {k.lower() for k in resp.headers}:
                rec.result, rec.detail = "blocked", "blocked by egress policy (see blocked_requests)"
                self.state.pages_visited.append(
                    {"url": self.redactor.url(url), "status": None, "blocked": True}
                )
                return
            status = resp.status if resp else None
            rec.url_after = self.redactor.url(page.url)
            rec.detail = f"HTTP {status}"
            # final URL after redirects must still be in scope (route already blocks bad hops)
            try:
                final = await acheck_url(page.url, self.policy)
                if final.origin != self.target.origin:
                    rec.result, rec.detail = "blocked", "redirected outside scope"
                    return
            except TargetNotAllowed as exc:
                rec.result, rec.detail = "blocked", exc.reason
                return
            # attach referrer info to broken-link observations
            if status and status >= 400 and len(path) > 1:
                for o in visit.observations:
                    if o.kind == "http_error":
                        o.extra["referrer_path"] = path[-1]
            await self.collector.capture_page(page, label)
            self.state.pages_visited.append(
                {"url": self.redactor.url(page.url), "status": status, "title": (await page.title())[:120]}
            )
            if status and status >= 400:
                return  # error pages are not explored further
            disc = await self._discover(page)
            for link in disc["links"]:
                await self._handle_link(link, url, path, queue, seen)
            await self._interact(page, url, path, disc, queue, seen)

    async def _handle_link(self, link: dict, page_url: str, path, queue, seen) -> None:  # noqa: ANN001
        href: str = link["href"]
        scheme = urlsplit(href).scheme
        raw = link["raw"].strip().lower()
        if scheme not in ("http", "https") or raw.startswith("javascript:"):
            return
        origin = f"{scheme}://{urlsplit(href).netloc.lower()}"
        if origin != self.target.origin:
            self.state.external_links.add(self.redactor.url(href))
            return
        if link["download"]:
            self._skip("link", link["text"], href, "download link")
            return
        if is_destructive(link["text"]) or RISKY_PATH.search(urlsplit(href).path):
            self._skip("link", link["text"], href, "destructive/state-changing looking link")
            return
        self._enqueue(
            queue,
            seen,
            href,
            path,
            f"Follow link '{link['text'] or link['raw']}' ({self.redactor.url(href)})",
        )

    def _skip(self, kind: str, text: str, target: str, reason: str) -> None:
        self.state.skipped.append(
            {
                "kind": kind,
                "text": self.redactor.text(text),
                "target": self.redactor.url(target),
                "reason": reason,
            }
        )

    # ------------------------------------------------------------------ interactions
    async def _interact(self, page, url: str, path, disc, queue, seen) -> None:  # noqa: ANN001
        per_page = 0
        for form in disc["forms"]:
            if (
                form["method"] != "get"
                or form["has_password"]
                or is_destructive(form["action"], form["id"], form["text"])
            ):
                self._skip(
                    "form",
                    form["text"] or form["id"],
                    form["action"] or url,
                    "non-GET/password/destructive form is never submitted",
                )
        for el in disc["clickables"]:
            self._check_budget()
            if (
                len(self.state.actions) >= self.limits.max_actions + len(self.state.pages_visited) + 2
                or per_page >= self.limits.max_actions_per_page
            ):
                break
            label = el["text"] or el["id"] or el["name"] or el["tag"]
            if el["disabled"] or not el["visible"]:
                continue
            reason = None
            if is_destructive(
                el["text"], el["id"], el["name"], el["cls"], el["aria"], el["data"], el["form_action"]
            ):
                reason = "destructive/state-changing looking control"
            elif el["in_form"] and el["form_method"] != "get":
                reason = f"inside a {el['form_method'].upper()} form"
            elif el["in_form"] and el["type"] in ("submit", ""):
                form_has_pw = any(
                    f["has_password"] for f in disc["forms"] if f["method"] == el["form_method"]
                )
                if form_has_pw:
                    reason = "inside a credentials form"
            if reason:
                self._skip("button", label, url, reason)
                continue
            per_page += 1
            await self._click(page, el, url, path, queue, seen, label)

    async def _click(self, page, el: dict, url: str, path, queue, seen, label: str) -> None:  # noqa: ANN001
        before = await self.collector.state_snapshot(page)
        rec = self._record(
            type="click",
            page_url=self.redactor.url(url),
            target=self.redactor.text(label),
            state_before={k: before.get(k) for k in ("url", "dom_hash")},
        )
        loc = page.locator(CLICKABLE).nth(el["index"])
        self.collector.trigger = {
            "type": "click",
            "text": self.redactor.text(label),
            "page_url": self.redactor.url(url),
        }
        try:
            await loc.click(timeout=3000)
            await self.collector.wait_idle()
        except PlaywrightTimeout:
            rec.result, rec.detail = "error", "click timed out (element not actionable)"
            self.collector._add_obs(
                Observation(
                    kind="interaction_error",
                    url=self.redactor.url(url),
                    page_url=self.redactor.url(url),
                    message=f"Click on '{self.redactor.text(label)}' timed out: element not actionable",
                    extra={"control": self.redactor.text(label), "path": [*path, f"Click '{label}'"]},
                )
            )
        except PlaywrightError as exc:
            rec.result, rec.detail = "error", str(exc).split("\n")[0][:200]
        self.collector.trigger = None
        after = await self.collector.state_snapshot(page)
        rec.state_after = {k: after.get(k) for k in ("url", "dom_hash")}
        rec.url_after = after.get("url", "")
        if rec.result == "ok":
            if after.get("url") != before.get("url"):
                rec.detail = "navigated"
                try:
                    chk = await acheck_url(page.url, self.policy)
                    if chk.origin == self.target.origin:
                        self._enqueue(queue, seen, page.url, path, f"Click '{label}'")
                except TargetNotAllowed:
                    pass
            elif after.get("dom_hash") == before.get("dom_hash"):
                rec.result, rec.detail = "no_visible_effect", "no URL or text change observed"
            else:
                rec.detail = "page content changed"
        # Return to the page we were exploring (SPA-safe: reload by URL).
        if page.url != url or rec.result == "error":
            resp, err = await self._goto(page, url)
            if err:
                raise StopExploration("page_unreachable_after_action")

    # ------------------------------------------------------------------ login & scenarios
    async def _login(self, page) -> None:  # noqa: ANN001
        acct = self.test_account
        assert acct is not None
        login_url = urljoin(self.target.url, acct.login_url) if acct.login_url else self.target.url
        async with self.collector.visit(
            page, "login", login_url, [f"Open {self.redactor.url(login_url)}", "Log in with test account"]
        ):
            rec = self._record(
                type="login",
                page_url=self.redactor.url(login_url),
                target="test account",
                detail="credentials redacted",
            )
            resp, err = await self._goto(page, login_url)
            if err:
                rec.result, rec.detail = "error", err
                return
            self._mutations_ok = True  # login requires POST; same-origin only (route still enforces scope)
            try:
                await page.locator(acct.username_selector).first.fill(
                    acct.username.get_secret_value(), timeout=3000
                )
                await page.locator(acct.password_selector).first.fill(
                    acct.password.get_secret_value(), timeout=3000
                )
                await page.locator(acct.submit_selector).first.click(timeout=3000)
                try:
                    await page.wait_for_load_state("networkidle", timeout=3000)
                except PlaywrightTimeout:
                    pass
                rec.url_after = self.redactor.url(page.url)
            except PlaywrightError as exc:
                rec.result, rec.detail = (
                    "error",
                    "login form interaction failed: " + str(exc).split("\n")[0][:150],
                )
            finally:
                self._mutations_ok = False
            await self.collector.capture_page(page, "after-login")

    async def _run_scenario(self, page, sc: Scenario) -> None:  # noqa: ANN001
        self._check_budget()
        path = [f"Scenario '{sc.name}'"]
        result: dict[str, Any] = {"name": sc.name, "steps": [], "assertions": []}
        self.state.scenario_results.append(result)
        async with self.collector.visit(page, f"scenario-{sc.name}", self.target.url, path):
            self._mutations_ok = self.allow_mutating
            try:
                if not sc.steps:
                    resp, err = await self._goto(page, self.target.url)
                    if err:
                        result["steps"].append({"step": "goto start", "ok": False, "error": err})
                for i, step in enumerate(sc.steps, 1):
                    self._check_budget()
                    desc = f"{step.action} {step.url or step.selector or ''}".strip()
                    path.append(f"Step {i}: {desc}")
                    rec = self._record(
                        type=step.action,
                        page_url=self.redactor.url(page.url),
                        target=self.redactor.text(desc),
                        detail="value omitted" if step.action == "fill" else "",
                    )
                    try:
                        if step.action == "goto":
                            resp, err = await self._goto(page, urljoin(self.target.url, step.url or ""))
                            if err:
                                raise PlaywrightError(err)
                        elif step.action == "click":
                            await page.locator(step.selector).first.click(timeout=4000)
                        elif step.action == "fill":
                            await page.locator(step.selector).first.fill(step.value or "", timeout=4000)
                        elif step.action == "press":
                            await page.locator(step.selector).first.press(step.value or "Enter", timeout=4000)
                        elif step.action == "wait":
                            await page.wait_for_timeout(min(int(step.value or 500), 5000))
                        try:
                            await page.wait_for_load_state("networkidle", timeout=2000)
                        except PlaywrightTimeout:
                            pass
                        rec.url_after = self.redactor.url(page.url)
                        result["steps"].append({"step": desc, "ok": True})
                    except (PlaywrightError, ValueError) as exc:
                        msg = str(exc).split("\n")[0][:250]
                        rec.result, rec.detail = "error", msg
                        result["steps"].append({"step": desc, "ok": False, "error": msg})
                        self.collector._add_obs(
                            Observation(
                                kind="assertion_failed",
                                url=self.redactor.url(page.url),
                                page_url=self.redactor.url(page.url),
                                message=f"Scenario '{sc.name}' step {i} ({self.redactor.text(desc)}) failed: {self.redactor.text(msg)}",
                                extra={
                                    "scenario": sc.name,
                                    "assertion": f"step {i}: {desc}",
                                    "expected": "step succeeds",
                                    "actual": self.redactor.text(msg),
                                    "path": list(path),
                                },
                            )
                        )
                        break
                await self.collector.capture_page(page, f"scenario-{sc.name}")
                for a in sc.assertions:
                    await self._assert(page, sc, a, result, path)
            finally:
                self._mutations_ok = False

    async def _assert(self, page, sc: Scenario, a, result: dict, path) -> None:  # noqa: ANN001
        ok, actual = False, ""
        try:
            if a.type == "text_visible":
                ok = await page.get_by_text(a.value).first.is_visible(timeout=2500)
                actual = "text visible" if ok else f"text not found on {self.redactor.url(page.url)}"
            elif a.type == "url_contains":
                ok = a.value in page.url
                actual = self.redactor.url(page.url)
            elif a.type == "title_contains":
                t = await page.title()
                ok = a.value.lower() in t.lower()
                actual = f"title was '{self.redactor.text(t)}'"
            elif a.type == "selector_visible":
                ok = await page.locator(a.value).first.is_visible(timeout=2500)
                actual = "visible" if ok else "selector not visible/not present"
            elif a.type == "selector_absent":
                ok = await page.locator(a.value).count() == 0
                actual = "absent" if ok else "selector present"
        except PlaywrightError as exc:
            ok, actual = (a.type == "selector_absent"), f"evaluation error: {str(exc).splitlines()[0][:120]}"
        expected = f"{a.type}: {self.redactor.text(a.value)}"
        result["assertions"].append({"type": a.type, "value": a.value, "passed": ok, "actual": actual})
        if not ok:
            self.collector._add_obs(
                Observation(
                    kind="assertion_failed",
                    url=self.redactor.url(page.url),
                    page_url=self.redactor.url(page.url),
                    message=a.description or f"Assertion failed in scenario '{sc.name}': {expected}",
                    extra={
                        "scenario": sc.name,
                        "assertion": expected,
                        "expected": expected,
                        "actual": actual,
                        "path": list(path),
                    },
                )
            )


__all__ = [
    "ExplorationEngine",
    "ExplorationState",
    "ActionRecord",
    "StopExploration",
    "REDACTED",
    "normalize_url",
    "is_destructive",
]
