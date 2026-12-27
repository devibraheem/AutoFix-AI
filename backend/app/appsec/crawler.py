"""GET-only, scope-restricted page fetcher that produces the traffic ZAP's passive scanner analyses.

It is NOT a spider that submits forms or follows state-changing links: it issues GET requests for pages and same-scope sub-resources
(scripts/styles) it discovers in the HTML, skips URLs that look state-changing (logout/delete/...), never sends cookies back and never
authenticates. Every request goes through the client it is given (ZAP's proxy, or the scope proxy directly when ZAP is unavailable).
"""

from __future__ import annotations

import asyncio
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urldefrag, urljoin, urlsplit

import httpx

MAX_BODY = 400_000
TEXT_TYPES = ("text/", "application/javascript", "application/json", "application/xml", "application/xhtml")
UNSAFE_PATH = re.compile(
    r"(log-?out|sign-?out|delete|remove|destroy|unsubscribe|reset|checkout|payment|purchase|cancel|revoke|deactivate|disable)",
    re.I,
)
UNSAFE_QUERY = re.compile(r"(^|&)(action|op|cmd|do)=(delete|remove|logout|destroy|reset|cancel)", re.I)


@dataclass
class ResponseRecord:
    url: str
    status: int
    headers: list[tuple[str, str]]
    body: str = ""
    content_type: str = ""
    forms: list[dict] = field(default_factory=list)
    links: list[str] = field(default_factory=list)
    redirect_to: str | None = None

    def header(self, name: str) -> str | None:
        n = name.lower()
        for k, v in self.headers:
            if k.lower() == n:
                return v
        return None

    def header_all(self, name: str) -> list[str]:
        n = name.lower()
        return [v for k, v in self.headers if k.lower() == n]

    @property
    def is_html(self) -> bool:
        return "html" in self.content_type.lower()


class _Parser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.assets: list[str] = []
        self.forms: list[dict] = []
        self._form: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script" and a.get("src"):
            self.assets.append(a["src"])
        elif tag == "link" and a.get("href") and "stylesheet" in a.get("rel", "").lower():
            self.assets.append(a["href"])
        elif tag == "form":
            self._form = {
                "method": (a.get("method") or "get").lower(),
                "action": a.get("action", ""),
                "fields": [],
            }
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select") and self._form is not None:
            self._form["fields"].append({"name": a.get("name", ""), "type": (a.get("type") or tag).lower()})

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._form = None


def parse_html(body: str) -> _Parser:
    p = _Parser()
    try:
        p.feed(body)
    except Exception:  # noqa: BLE001 - malformed HTML must never abort a scan
        pass
    return p


@dataclass
class CrawlResult:
    records: list[ResponseRecord] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)
    requests_made: int = 0
    stop_reason: str = "completed"


class PassiveCrawler:
    def __init__(
        self,
        client: httpx.AsyncClient,
        scope: set[str],
        *,
        max_pages: int,
        max_requests: int,
        deadline: float,
        is_cancelled: Callable[[], bool] = lambda: False,
        delay: float = 0.05,
    ) -> None:
        # scope entries: "host:port" (that origin port only) or bare "host" (default ports 80/443 only)
        self.client, self.scope = client, frozenset(h.lower() for h in scope)
        self.max_pages, self.max_requests, self.deadline, self.is_cancelled, self.delay = (
            max_pages,
            max_requests,
            deadline,
            is_cancelled,
            delay,
        )

    def _in_scope(self, url: str) -> bool:
        from app.appsec.egress import scope_allows

        p = urlsplit(url)
        try:
            port = p.port or (443 if p.scheme == "https" else 80)
        except ValueError:
            return False
        return p.scheme in ("http", "https") and scope_allows(self.scope, (p.hostname or "").lower(), port)

    @staticmethod
    def _unsafe(url: str) -> str | None:
        p = urlsplit(url)
        if UNSAFE_PATH.search(p.path):
            return "path looks state-changing"
        if UNSAFE_QUERY.search(p.query):
            return "query looks state-changing"
        return None

    async def _get(self, url: str, res: CrawlResult) -> ResponseRecord | None:
        """GET with manual redirect handling (each hop must stay in scope). Returns the final record."""
        for _hop in range(4):
            if res.requests_made >= self.max_requests:
                res.stop_reason = "max_requests"
                return None
            res.requests_made += 1
            try:
                async with self.client.stream("GET", url) as r:
                    ctype = r.headers.get("content-type", "")
                    chunks, size = [], 0
                    if any(ctype.lower().startswith(t) for t in TEXT_TYPES):
                        async for c in r.aiter_bytes():
                            chunks.append(c)
                            size += len(c)
                            if size >= MAX_BODY:
                                break
                    body = b"".join(chunks)[:MAX_BODY].decode(r.encoding or "utf-8", "replace")
                    rec = ResponseRecord(
                        url=url,
                        status=r.status_code,
                        headers=list(r.headers.multi_items()),
                        body=body,
                        content_type=ctype,
                    )
            except (httpx.HTTPError, OSError) as exc:
                res.skipped.append({"url": url, "reason": f"request failed: {type(exc).__name__}"})
                return None
            if rec.is_html:
                parsed = parse_html(rec.body)
                rec.forms, rec.links = parsed.forms, parsed.links + parsed.assets
            res.records.append(rec)
            loc = rec.header("location")
            if rec.status in (301, 302, 303, 307, 308) and loc:
                nxt = urljoin(url, loc)
                rec.redirect_to = nxt
                if not self._in_scope(nxt):
                    res.skipped.append(
                        {"url": nxt, "reason": "redirect target outside the approved scope (not followed)"}
                    )
                    return rec
                url = nxt
                continue
            return rec
        return None

    async def run(self, start_url: str) -> CrawlResult:
        res = CrawlResult()
        queue, seen = [start_url], {urldefrag(start_url)[0]}
        pages = 0
        while queue:
            if self.is_cancelled():
                res.stop_reason = "cancelled"
                break
            if time.monotonic() > self.deadline:
                res.stop_reason = "max_seconds"
                break
            if pages >= self.max_pages:
                res.stop_reason = "max_pages"
                break
            url = queue.pop(0)
            rec = await self._get(url, res)
            if res.stop_reason == "max_requests":
                break
            pages += 1
            if rec is None or not rec.is_html:
                continue
            for href in rec.links:
                nxt = urldefrag(urljoin(rec.url, href))[0]
                if nxt in seen or not nxt.startswith(("http://", "https://")):
                    continue
                if not self._in_scope(nxt):
                    continue  # silently ignored: outside scope is never contacted
                why = self._unsafe(nxt)
                if why:
                    seen.add(nxt)
                    res.skipped.append({"url": nxt, "reason": why})
                    continue
                seen.add(nxt)
                queue.append(nxt)
            await asyncio.sleep(self.delay)
        return res
