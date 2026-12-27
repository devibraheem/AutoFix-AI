"""Polite, read-only, same-site crawler for the Simple Scan.

Every request goes through `fetch_page` (public-address guard on each hop, IP pinning, size and time limits, GET only, no cookies, no JavaScript).
Rules: robots.txt is read and obeyed for our user agent; only the entered site is crawled (same host, `www.` ignored); at most `max_pages` HTML pages
are fetched, chosen so that different sections of the site (first path segment) are visited before the same section is repeated; the whole crawl has a
deadline. Links that were found but not crawled are checked once for broken targets (GET with a tiny body limit). Links to OTHER sites are
checked afterwards, once each, in linkcheck.py (same guard, at most 3 per host)."""

from __future__ import annotations

import itertools
import re
import ssl
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit
from urllib.robotparser import RobotFileParser

from app.safescan.fetch import Deadline, FetchResult, fetch_page
from app.safescan.guard import PublicPolicy
from app.safescan.html_checks import Page, parse_html

ROBOTS_AGENT = "AutoFix-SafeScan"
HARD_MAX_PAGES = 100_000  # one crawl (all its segments together) never holds more pages than this; the memory guard (`max_total_bytes`) usually stops a very large site earlier, and says so
_SKIP_EXT = re.compile(
    r"\.(pdf|zip|gz|tar|rar|7z|exe|dmg|apk|png|jpe?g|gif|webp|svg|ico|bmp|mp3|mp4|webm|avi|mov|woff2?|ttf|eot|css|js|json|xml|rss|atom|txt|csv|docx?|xlsx?|pptx?)(\?|$)",
    re.I,
)
HEADERS_KEPT = (
    "content-type",
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cache-control",
    "content-encoding",
    "server",
    "x-powered-by",
    "etag",
    "last-modified",
    "access-control-allow-origin",
    "set-cookie",
)


def site_key(host: str) -> str:
    h = (host or "").lower().rstrip(".")
    return h[4:] if h.startswith("www.") else h


def norm_url(url: str) -> str:
    p = urlsplit(url)
    path = p.path or "/"
    path = re.sub(r"/index\.(?:html?|php)$", "/", path, flags=re.I)  # /index.html is the same page as /
    return urlunsplit((p.scheme.lower(), p.netloc.lower(), path, p.query, ""))


def first_segment(url: str) -> str:
    parts = [x for x in urlsplit(url).path.split("/") if x]
    return parts[0].lower() if parts else ""


@dataclass
class CrawledPage:
    url: str
    final_url: str
    status: int | None
    ok: bool
    error: str | None
    depth: int
    found_on: str | None
    ttfb_ms: float | None = None
    total_ms: float | None = None
    html_bytes: int = 0
    transferred_bytes: int = 0
    content_type: str = ""
    redirects: int = 0
    truncated: bool = False
    headers: dict[str, str] = field(default_factory=dict)
    cookies_set: list[str] = field(default_factory=list)
    page: Page | None = None
    is_html: bool = False
    secret_spots: list[dict] = field(
        default_factory=list
    )  # key-shaped strings in this page's source, with line numbers
    error_spot: dict | None = None  # a server error message in this page's source
    hops: list[tuple[str, int | None]] = field(
        default_factory=list
    )  # every address on the way: (url, status)


@dataclass
class CrawlResult:
    pages: list[CrawledPage] = field(default_factory=list)
    robots: dict = field(default_factory=dict)
    sitemap_urls: int = 0
    skipped: list[dict] = field(default_factory=list)
    link_checks: list[dict] = field(default_factory=list)
    external_links_seen: int = 0
    external_links: dict[str, str] = field(
        default_factory=dict
    )  # link to another site -> page it was found on
    external_checks: list[dict] = field(default_factory=list)
    stopped_by: str | None = None
    queue_left: int = 0
    secret_files: list[tuple[str, str]] = field(
        default_factory=list
    )  # same-site JS files read for the secrets check: (url, text)


def _to_crawled(url: str, res: FetchResult, depth: int, found_on: str | None) -> CrawledPage:
    ctype = (res.header("content-type") or "").lower() if res.ok else ""
    # error pages (4xx/5xx) are reported as broken links, never analysed as content
    is_html = res.ok and (res.status or 0) < 400 and bool(res.body) and ("html" in ctype or not ctype)
    cp = CrawledPage(
        url=url,
        final_url=res.final_url or url,
        status=res.status,
        ok=res.ok,
        error=res.error,
        depth=depth,
        found_on=found_on,
        ttfb_ms=res.ttfb_ms,
        total_ms=res.total_ms,
        html_bytes=len(res.body),
        transferred_bytes=res.transferred_bytes,
        content_type=ctype,
        redirects=max(0, len(res.hops) - 1),
        truncated=res.truncated,
        headers={k: v for k, v in res.headers if k in HEADERS_KEPT and k != "set-cookie"},
        cookies_set=list(res.cookies_set),
        is_html=is_html,
        hops=[(h.url, h.status) for h in res.hops],
    )
    if is_html:
        raw = res.body.decode("utf-8", errors="replace")
        cp.page = parse_html(raw, res.final_url)
    return cp


def page_from_fetch(url: str, res: FetchResult) -> CrawledPage:
    return _to_crawled(url, res, 0, None)


def read_robots(
    origin: str, policy: PublicPolicy, ctx: ssl.SSLContext | None, timeout: float, deadline: Deadline
) -> tuple[RobotFileParser | None, dict]:
    info: dict = {"url": origin + "/robots.txt", "found": False, "status": None, "sitemaps": [], "note": None}
    res = fetch_page(
        origin + "/robots.txt", policy, ssl_context=ctx, timeout=timeout, max_bytes=200_000, deadline=deadline
    )
    info["status"] = res.status
    if not res.ok or res.status != 200:
        info["note"] = (
            "no robots.txt (everything is allowed)"
            if res.ok
            else f"robots.txt could not be read ({res.error})"
        )
        return None, info
    rp = RobotFileParser()
    rp.parse(res.body.decode("utf-8", errors="replace").splitlines())
    info["found"] = True
    info["sitemaps"] = [urljoin(origin + "/", u) for u in (rp.site_maps() or [])][
        :5
    ]  # robots.txt may give a relative address
    return rp, info


def _locs(xml: str) -> list[str]:
    return [m.strip() for m in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", xml, re.I)]


def read_sitemap(
    urls: list[str],
    policy: PublicPolicy,
    ctx: ssl.SSLContext | None,
    timeout: float,
    deadline: Deadline,
    host_key: str,
    limit: int = 300,
) -> list[str]:
    out: list[str] = []
    todo = list(urls)[:3]
    seen_maps: set[str] = set()
    while todo and len(out) < limit and not deadline.expired():
        u = todo.pop(0)
        if u in seen_maps or site_key(urlsplit(u).hostname or "") != host_key:
            continue
        seen_maps.add(u)
        res = fetch_page(u, policy, ssl_context=ctx, timeout=timeout, max_bytes=600_000, deadline=deadline)
        if not res.ok or res.status != 200:
            continue
        locs = _locs(res.body.decode("utf-8", errors="replace"))
        for loc in locs:
            if loc.lower().endswith(".xml") and len(seen_maps) < 4:
                todo.append(loc)
            elif site_key(urlsplit(loc).hostname or "") == host_key:
                out.append(norm_url(loc))
    return out[:limit]


def crawl(
    home: CrawledPage,
    policy: PublicPolicy,
    ctx: ssl.SSLContext | None,
    *,
    max_pages: int,
    deadline: Deadline,
    timeout: float = 10.0,
    max_bytes: int = 1_500_000,
    check_links: int = 30,
    workers: int = 1,
    progress: Callable[[int, int, str | None], None] | None = None,
    should_stop: Callable[[], bool] | None = None,
    sink: Any = None,
    resume: dict[str, Any] | None = None,
    restored: list[CrawledPage] | None = None,
    stats: Callable[[dict[str, Any]], None] | None = None,
    max_total_bytes: int = 0,
) -> CrawlResult:
    """`sink` (a CrawlSink) receives checkpoints; `resume` + `restored` are the saved state and pages of an earlier segment of the SAME crawl: those pages are not read again
    and `max_pages` is then the TOTAL number of pages wanted. `stats` receives live counters for the dashboard."""
    cr = CrawlResult(pages=list(restored) if resume and restored else [home])
    base = home.final_url
    bp = urlsplit(base)
    host_key = site_key(bp.hostname or "")
    origin = f"{bp.scheme}://{bp.netloc}"
    rp, cr.robots = read_robots(origin, policy, ctx, timeout, deadline)
    pool: dict[str, tuple[int, str]] = {}  # normalised url -> (depth, found_on)
    crawled: set[str] = {norm_url(home.url), norm_url(home.final_url)}
    external: dict[str, str] = {}
    query_count: dict[str, int] = {}

    def add_links(cp: CrawledPage) -> None:
        if not cp.page:
            return
        for href in cp.page.hrefs:
            h = urlsplit(href)
            if site_key(h.hostname or "") != host_key:
                external.setdefault(href, cp.final_url)
                continue
            if _SKIP_EXT.search(h.path or "") or h.scheme not in ("http", "https"):
                continue
            u = norm_url(href)
            if u in crawled or u in pool:
                continue
            if h.query:
                k = h.path
                if query_count.get(k, 0) >= 2:
                    continue
                query_count[k] = query_count.get(k, 0) + 1
            pool[u] = (cp.depth + 1, cp.final_url)

    if resume:  # continue an earlier segment: its waiting list, seen set and skipped list are taken over as they were saved
        pool.update({u: (int(v[0]), str(v[1])) for u, v in (resume.get("pool") or {}).items()})
        crawled |= set(resume.get("seen") or [])
        external.update(resume.get("external") or {})
        query_count.update(resume.get("query_count") or {})
        cr.skipped = list(resume.get("skipped") or [])
        cr.sitemap_urls = int(resume.get("sitemap_urls") or 0)
    else:
        add_links(home)
        sm = read_sitemap(
            cr.robots.get("sitemaps") or [origin + "/sitemap.xml"], policy, ctx, timeout, deadline, host_key
        )
        cr.sitemap_urls = len(sm)
        for u in sm:
            if u not in crawled and u not in pool and not _SKIP_EXT.search(urlsplit(u).path or ""):
                pool[u] = (1, "sitemap.xml")
    saved_n = len(cr.pages) if resume and restored else 0

    def counters(processing: list[str]) -> dict[str, Any]:
        reasons: dict[str, int] = {}
        for s in cr.skipped:
            r = str(s.get("reason", "skipped"))
            r = "duplicate content" if r.startswith("same content as") else r
            reasons[r] = reasons.get(r, 0) + 1
        return {
            "discovered": len(cr.pages) + len(cr.skipped) + len(pool),
            "crawled": len(cr.pages),
            "pending": len(pool),
            "processing": processing[:10],
            "failed": sum(1 for c in cr.pages if not c.ok or (c.status or 0) >= 400),
            "skipped": len(cr.skipped),
            "skip_reasons": reasons,
        }

    last_save = 0.0

    def save(processing: list[str], *, force: bool = False) -> None:
        nonlocal saved_n, last_save
        # the counters and the saved state cost time in proportion to the size of the crawl: on a big site they are made less often
        if not force and time.monotonic() - last_save < max(1.5, len(crawled) / 5000):
            return
        last_save = time.monotonic()
        c = counters(processing)
        if stats:
            stats(c)
        if sink is not None:
            new = cr.pages[saved_n:]
            saved_n = len(cr.pages)
            state = {
                "pool": {u: [d, f] for u, (d, f) in pool.items()},
                "seen": sorted(crawled),
                "external": external,
                "query_count": query_count,
                "skipped": cr.skipped,
                "sitemap_urls": cr.sitemap_urls,
            }
            try:
                sink.checkpoint(state, new, c, force=force)
            except Exception:  # noqa: BLE001, S110 - failing to save must never stop the scan itself; the store keeps the pages it could not write and the next checkpoint tries again
                pass

    max_pages = min(max_pages, HARD_MAX_PAGES)
    delay = 0.0
    if (
        rp is not None
    ):  # a site that asks for a pause between requests gets one, and is read one page at a time
        try:
            asked = rp.crawl_delay(ROBOTS_AGENT)
        except Exception:  # noqa: BLE001
            asked = None
        if asked:
            delay = min(float(asked), 5.0)
            workers = 1
    workers = max(1, min(workers, 8))

    seg_total: dict[str, int] = {}
    text_seen: dict[int, str] = {}  # hash of a page's visible text -> the address that had it first
    held_bytes = 0

    def keep(cp: CrawledPage) -> None:
        nonlocal held_bytes
        seg = first_segment(cp.final_url)
        seg_total[seg] = seg_total.get(seg, 0) + 1
        held_bytes += cp.html_bytes or 0
        if cp.page is not None and len(cp.page.text) > 200:
            text_seen.setdefault(hash(cp.page.text), cp.final_url)

    for p0 in cr.pages:
        keep(p0)

    def pick(batch: list[str]) -> str | None:
        if not pool:
            return None
        seg_count = dict(seg_total)
        for u in batch:  # already chosen for this round: count them so one section does not fill the round
            seg_count[first_segment(u)] = seg_count.get(first_segment(u), 0) + 1
        # on a very large waiting list only its oldest addresses compete (breadth first), so choosing stays fast
        cand = pool if len(pool) <= 300 else itertools.islice(pool, 300)
        return min(
            cand, key=lambda u: (seg_count.get(first_segment(u), 0), pool[u][0], len(urlsplit(u).path), u)
        )

    def read(u: str) -> tuple[str, FetchResult]:
        if delay:
            time.sleep(delay)
        return u, fetch_page(
            u, policy, ssl_context=ctx, timeout=timeout, max_bytes=max_bytes, deadline=deadline
        )

    ex = ThreadPoolExecutor(max_workers=workers)
    try:
        while len(cr.pages) < max_pages:
            if should_stop is not None and should_stop():
                cr.stopped_by = "stopped by you"
                break
            if deadline.expired():
                cr.stopped_by = "time budget"
                break
            if max_total_bytes and held_bytes > max_total_bytes:
                cr.stopped_by = f"memory guard ({held_bytes // 1_000_000} MB of page data held; the limit protects the server)"
                break
            batch: list[str] = []
            meta: dict[str, tuple[int, str]] = {}
            while len(batch) < min(workers, max_pages - len(cr.pages)):
                nxt = pick(batch)
                if nxt is None:
                    break
                depth, found_on = pool.pop(nxt)
                crawled.add(nxt)
                if rp is not None and not rp.can_fetch(ROBOTS_AGENT, nxt):
                    cr.skipped.append({"url": nxt, "reason": "disallowed by robots.txt"})
                    continue
                batch.append(nxt)
                meta[nxt] = (depth, found_on)
            if not batch:
                if not pool:
                    break
                continue
            save(batch)  # the dashboard shows which pages are being read right now
            for u, res in ex.map(read, batch):
                depth, found_on = meta[u]
                if res.blocked:
                    cr.skipped.append({"url": u, "reason": res.blocked})
                    continue
                if res.ok and site_key(res.final_host) != host_key:
                    cr.skipped.append({"url": u, "reason": f"redirects to another site ({res.final_host})"})
                    continue
                cp = _to_crawled(u, res, depth, found_on)
                crawled.add(norm_url(cp.final_url))
                if cp.page is not None and len(cp.page.text) > 200:
                    same_url = text_seen.get(hash(cp.page.text))
                    if same_url is not None:  # identical visible text: the same page under another address
                        cr.skipped.append({"url": u, "reason": f"same content as {same_url}"})
                        continue
                keep(cp)
                cr.pages.append(cp)
                if cp.is_html:
                    add_links(cp)
            if progress:
                progress(len(cr.pages), len(cr.pages) + len(pool), cr.pages[-1].final_url)
            save([])
    finally:
        ex.shutdown(wait=True)
        save([], force=True)  # the final state is always saved, also when the crawl ended by a limit, a stop or an error
    cr.queue_left = len(pool)
    if cr.stopped_by is None and len(cr.pages) >= max_pages and pool:
        cr.stopped_by = f"page limit ({max_pages})"
    cr.external_links_seen = len(external)
    cr.external_links = external

    # broken-link check for internal targets that were found but not crawled
    todo = [(u, f) for u, (_d, f) in list(pool.items()) if f != "sitemap.xml"][:check_links]

    def probe(item: tuple[str, str]) -> dict:
        u, found = item
        if rp is not None and not rp.can_fetch(ROBOTS_AGENT, u):
            return {
                "url": u,
                "found_on": found,
                "status": None,
                "error": "not requested (robots.txt)",
                "checked": False,
            }
        r = fetch_page(u, policy, ssl_context=ctx, timeout=min(timeout, 8.0), max_bytes=1, deadline=deadline)
        return {
            "url": u,
            "found_on": found,
            "status": r.status,
            "error": None if r.ok else r.error,
            "checked": True,
        }

    if todo and not deadline.expired():
        with ThreadPoolExecutor(max_workers=4) as ex:
            cr.link_checks = list(ex.map(probe, todo))
    for p in cr.pages[1:]:
        cr.link_checks.append(
            {"url": p.url, "found_on": p.found_on, "status": p.status, "error": p.error, "checked": True}
        )
    return cr
