"""Browser evidence collector shared by all agents (A1 functional, later A2/A3/A4).

Attach it to a Playwright page; it records console messages, exceptions, network traffic and
dialogs, and captures redacted screenshots / DOM snapshots / state per page "visit". Every evidence
item is stored via EvidenceStore (unique id + timestamp + sha256) and linked to observations.
"""

from __future__ import annotations

import hashlib
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from app.evidence.redaction import Redactor
from app.evidence.store import EvidenceStore

MAX_LOG_ENTRIES = 2000
_IGNORED_FAILURES = ("ERR_ABORTED", "ERR_BLOCKED_BY_CLIENT", "ERR_TUNNEL_CONNECTION_FAILED")


def now_iso() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class Observation:
    """A raw thing the browser actually observed. Not yet a finding."""

    kind: str  # http_error|api_error|resource_error|request_failed|js_exception|console_error|nav_failure|interaction_error|assertion_failed
    url: str  # resource URL or page URL
    message: str
    page_url: str
    timestamp: str = field(default_factory=now_iso)
    evidence_ids: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class Visit:
    label: str
    url: str
    path: list[str]  # human-readable steps leading here
    observations: list[Observation] = field(default_factory=list)
    console: list[dict] = field(default_factory=list)
    network: list[dict] = field(default_factory=list)
    dialogs: list[dict] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)


class EvidenceCollector:
    def __init__(self, scan_id: str, store: EvidenceStore, redactor: Redactor) -> None:
        self.scan_id = scan_id
        self.store = store
        self.redactor = redactor
        self.observations: list[Observation] = []
        self.visits: list[Visit] = []
        self.current: Visit | None = None
        self.inflight = 0  # requests started but not finished/failed (for settling after interactions)
        self.trigger: dict | None = None  # interaction active while events arrive (click etc.)
        self.blocked_urls: set[str] = set()
        self.nav_urls: set[str] = set()
        self.counters = {"requests": 0, "responses": 0, "console_messages": 0, "exceptions": 0}

    # ------------------------------------------------------------------ listeners
    def attach(self, page) -> None:  # noqa: ANN001
        page.on("console", self._on_console)
        page.on("pageerror", self._on_pageerror)
        page.on("requestfailed", self._on_requestfailed)
        page.on("response", self._on_response)
        page.on("request", self._on_request)
        page.on("requestfinished", self._on_finished)
        page.on("dialog", self._on_dialog)

    def _add_obs(self, obs: Observation) -> None:
        if self.trigger and "trigger" not in obs.extra:
            obs.extra["trigger"] = dict(self.trigger)
        self.observations.append(obs)
        if self.current:
            self.current.observations.append(obs)

    def _page_url(self, page) -> str:  # noqa: ANN001
        try:
            return self.redactor.url(page.url)
        except Exception:
            return ""

    def _on_request(self, request) -> None:  # noqa: ANN001
        self.counters["requests"] += 1
        self.inflight += 1

    def _on_finished(self, request) -> None:  # noqa: ANN001
        self.inflight = max(0, self.inflight - 1)

    async def wait_idle(self, timeout_ms: int = 3000, quiet_ms: int = 250) -> None:
        """Wait until no request is in flight for `quiet_ms` (unlike Playwright's sticky 'networkidle',
        this really waits for responses triggered by the interaction that just happened)."""
        import asyncio

        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_ms / 1000
        quiet_since: float | None = None
        while loop.time() < deadline:
            if self.inflight <= 0:
                quiet_since = quiet_since if quiet_since is not None else loop.time()
                if loop.time() - quiet_since >= quiet_ms / 1000:
                    return
            else:
                quiet_since = None
            await asyncio.sleep(0.05)

    def _on_response(self, response) -> None:  # noqa: ANN001
        self.counters["responses"] += 1
        req = response.request
        url = self.redactor.url(response.url)
        rtype = req.resource_type
        entry = {
            "ts": now_iso(),
            "method": req.method,
            "url": url,
            "status": response.status,
            "resource_type": rtype,
            "headers": self.redactor.headers(response.headers),
        }
        if self.current and len(self.current.network) < MAX_LOG_ENTRIES:
            self.current.network.append(entry)
        if any(k.lower() == "x-autofix-blocked" for k in response.headers):
            return  # refused by our egress policy: reported as a blocked request, never as a site defect
        if response.status >= 400:
            if rtype == "document" and req.frame and req.frame.parent_frame is None:
                kind = "http_error"
            elif rtype in ("xhr", "fetch"):
                kind = "api_error"
            else:
                kind = "resource_error"
            page_url = self._page_url(req.frame.page) if req.frame else ""
            self._add_obs(
                Observation(
                    kind=kind,
                    url=url,
                    page_url=page_url if kind != "http_error" else url,
                    message=f"{req.method} {url} -> HTTP {response.status} {response.status_text}",
                    extra={"status": response.status, "method": req.method, "resource_type": rtype},
                )
            )

    def _on_requestfailed(self, request) -> None:  # noqa: ANN001
        self.inflight = max(0, self.inflight - 1)
        failure = request.failure or "unknown failure"
        url = self.redactor.url(request.url)
        entry = {
            "ts": now_iso(),
            "method": request.method,
            "url": url,
            "failure": failure,
            "resource_type": request.resource_type,
        }
        if self.current and len(self.current.network) < MAX_LOG_ENTRIES:
            self.current.network.append(entry)
        if request.url in self.blocked_urls or any(t in failure for t in _IGNORED_FAILURES):
            return
        try:
            page_url = self._page_url(request.frame.page)
        except Exception:
            page_url = ""
        self._add_obs(
            Observation(
                kind="request_failed",
                url=url,
                page_url=page_url,
                message=f"{request.method} {url} failed: {failure}",
                extra={"failure": failure, "method": request.method, "resource_type": request.resource_type},
            )
        )

    def _on_console(self, msg) -> None:  # noqa: ANN001
        self.counters["console_messages"] += 1
        text = self.redactor.text(msg.text)
        loc = msg.location or {}
        entry = {
            "ts": now_iso(),
            "type": msg.type,
            "text": text,
            "location": self.redactor.url(str(loc.get("url", ""))),
            "line": loc.get("lineNumber"),
        }
        if self.current and len(self.current.console) < MAX_LOG_ENTRIES:
            self.current.console.append(entry)
        # Chromium echoes failed loads as console errors; the network observation already covers them.
        if msg.type == "error" and not text.startswith("Failed to load resource"):
            try:
                page_url = self._page_url(msg.page)
            except Exception:
                page_url = ""
            self._add_obs(
                Observation(
                    kind="console_error",
                    url=page_url,
                    page_url=page_url,
                    message=text[:1000],
                    extra={"source": entry["location"], "line": entry["line"]},
                )
            )

    def _on_pageerror(self, err) -> None:  # noqa: ANN001
        self.counters["exceptions"] += 1
        message = self.redactor.text(getattr(err, "message", str(err)))
        stack = self.redactor.text(getattr(err, "stack", "") or "")
        entry = {"ts": now_iso(), "type": "pageerror", "text": message, "stack": stack[:3000]}
        if self.current and len(self.current.console) < MAX_LOG_ENTRIES:
            self.current.console.append(entry)
        page_url = self.current.url if self.current else ""
        self._add_obs(
            Observation(
                kind="js_exception",
                url=page_url,
                page_url=page_url,
                message=message[:1000],
                extra={"stack": stack[:2000], "name": getattr(err, "name", "")},
            )
        )

    async def _on_dialog(self, dialog) -> None:  # noqa: ANN001
        info = {"ts": now_iso(), "type": dialog.type, "message": self.redactor.text(dialog.message)}
        if self.current:
            self.current.dialogs.append(info)
        # Never confirm anything that asks a question: confirm/prompt are dismissed (safe default).
        if dialog.type == "alert":
            await dialog.accept()
        else:
            await dialog.dismiss()

    # ------------------------------------------------------------------ captures
    async def state_snapshot(self, page) -> dict[str, Any]:  # noqa: ANN001
        """Application state (names only for cookies/storage - values are never recorded)."""
        try:
            dom = await page.evaluate(
                """() => ({
                  title: document.title,
                  text_hash_src: (document.body ? document.body.innerText : '').slice(0, 20000),
                  anchors: document.querySelectorAll('a[href]').length,
                  buttons: document.querySelectorAll('button,[role=button],input[type=button],input[type=submit]').length,
                  forms: document.forms.length,
                  inputs: document.querySelectorAll('input,textarea,select').length,
                  local_storage_keys: (()=>{try{return Object.keys(localStorage)}catch(e){return []}})(),
                  session_storage_keys: (()=>{try{return Object.keys(sessionStorage)}catch(e){return []}})(),
                  viewport: {width: innerWidth, height: innerHeight, dpr: devicePixelRatio},
                  doc_size: {width: document.documentElement.scrollWidth, height: document.documentElement.scrollHeight},
                  ready_state: document.readyState
                })"""
            )
        except Exception as exc:  # page may be mid-navigation/closed
            return {"url": self._page_url(page), "error": str(exc)[:200]}
        cookies = []
        try:
            cookies = [c["name"] for c in await page.context.cookies()]
        except Exception:
            pass
        text = dom.pop("text_hash_src", "")
        return {
            "url": self._page_url(page),
            "dom_hash": hashlib.sha256(text.encode()).hexdigest()[:16],
            "cookie_names": cookies,
            **dom,
        }

    async def capture_page(self, page, label: str) -> list[str]:  # noqa: ANN001
        """Screenshot + DOM + state for the current page. Returns evidence ids."""
        ids: list[str] = []
        url = self._page_url(page)
        state = await self.state_snapshot(page)
        try:
            masks = [page.locator("input[type=password]"), page.locator("input[type=hidden]")]
            png = await page.screenshot(full_page=False, timeout=8000, mask=masks, animations="disabled")
            ids.append(
                self.store.add(
                    self.scan_id,
                    "screenshot",
                    png,
                    {
                        "label": label,
                        "url": url,
                        "viewport": state.get("viewport"),
                        "masked": "password and hidden inputs",
                    },
                ).evidence_id
            )
        except Exception as exc:
            ids.append(
                self.store.add(
                    self.scan_id,
                    "log",
                    {"error": f"screenshot failed: {exc}"[:300]},
                    {"label": label, "url": url, "log_type": "capture_error"},
                ).evidence_id
            )
        try:
            html = self.redactor.html(await page.content())
            ids.append(self.store.add(self.scan_id, "dom", html, {"label": label, "url": url}).evidence_id)
        except Exception:
            pass
        ids.append(
            self.store.add(
                self.scan_id, "log", state, {"label": label, "url": url, "log_type": "page_state"}
            ).evidence_id
        )
        if self.current:
            self.current.evidence_ids.extend(ids)
        return ids

    @asynccontextmanager
    async def visit(self, page, label: str, url: str, path: list[str]):  # noqa: ANN001
        v = Visit(label=label, url=self.redactor.url(url), path=path)
        self.visits.append(v)
        self.current = v
        try:
            yield v
        finally:
            ids = list(v.evidence_ids)
            if v.console:
                ids.append(
                    self.store.add(
                        self.scan_id, "log", v.console, {"label": label, "url": v.url, "log_type": "console"}
                    ).evidence_id
                )
            if v.network:
                ids.append(
                    self.store.add(
                        self.scan_id, "log", v.network, {"label": label, "url": v.url, "log_type": "network"}
                    ).evidence_id
                )
            if v.dialogs:
                ids.append(
                    self.store.add(
                        self.scan_id, "log", v.dialogs, {"label": label, "url": v.url, "log_type": "dialogs"}
                    ).evidence_id
                )
            v.evidence_ids = ids
            for o in v.observations:
                o.evidence_ids = list(ids)
            self.current = None
