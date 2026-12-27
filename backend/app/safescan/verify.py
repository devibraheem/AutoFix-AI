"""Verification agent for the Simple Scan: reads the affected places AGAIN and says, for every finding, whether it could be reproduced.

Statuses
  confirmed     read again and the same problem was there (the quoted source, the header, the link, the browser error)
  suspected     read again and it was NOT there this time (temporary, or the first reading was wrong): keep it, but do not trust it
  needs_review  no automatic second reading is possible (a judgement about wording, a site-wide measurement, a score)

How it re-reads, by kind of finding
  page checks   (headers, cookies, mixed content, alt text, labels, structured data, redirects): the page is fetched again and the SAME rule is applied
  links         the broken address is requested again
  source quotes the page is fetched again and the quoted source text must still be in it
  browser       the page is opened again in the browser and the same check must raise the same finding
Limit, stated honestly: the second reading comes from the same server with the same code. It proves the problem is stable and not a one-off glitch;
it is not an independent expert opinion, and speed measurements vary between readings."""

from __future__ import annotations

import re
import ssl
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any

from app.safescan import linkcheck, perpage
from app.safescan.crawl import CrawledPage, _to_crawled
from app.safescan.fetch import Deadline, FetchResult, fetch_page
from app.safescan.guard import PublicPolicy
from app.safescan.scan import Findings, _accessibility

MAX_PAGES = 40
MAX_LINKS_PER_FINDING = 8
MAX_BROWSER_PAGES = 8

PAGE_IDS = {
    "no_hsts", "weak_hsts", "no_csp", "no_clickjacking_protection", "no_nosniff", "no_referrer_policy",
    "version_disclosure", "cookie_flags", "mixed_content", "slow_ttfb", "large_html", "no_compression",
    "no_caching_headers", "many_redirects", "many_scripts", "blocking_scripts",
    "no_lang", "no_title", "images_without_alt", "unlabeled_inputs", "empty_buttons", "empty_links",
    "no_viewport", "no_h1", "heading_skip",
    "bad_structured_data", "links_via_redirect", "redirect_chain", "redirect_to_http", "redirect_loop",
}  # fmt: skip
LINK_IDS = {"broken_links", "broken_external_links"}


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s or "").strip().lower()


def _verdict(status: str, method: str, detail: str) -> dict[str, str]:
    return {"status": status, "method": method, "detail": detail, "checked_at": _now()}


class Reader:
    """Fetches each page at most once during a verification run."""

    def __init__(
        self, policy: PublicPolicy, ctx: ssl.SSLContext | None, timeout: float, deadline: Deadline
    ) -> None:
        self.policy, self.ctx, self.timeout, self.deadline = policy, ctx, timeout, deadline
        self.cache: dict[str, tuple[FetchResult, CrawledPage]] = {}

    def get(self, url: str) -> tuple[FetchResult, CrawledPage] | None:
        if url in self.cache:
            return self.cache[url]
        if self.deadline.expired() or len(self.cache) >= MAX_PAGES:
            return None
        res = fetch_page(url, self.policy, ssl_context=self.ctx, timeout=self.timeout, deadline=self.deadline)
        cp = _to_crawled(url, res, 0, None)
        self.cache[url] = (res, cp)
        return self.cache[url]

    def prefetch(self, urls: list[str]) -> None:
        todo = [u for u in dict.fromkeys(urls) if u not in self.cache][: max(0, MAX_PAGES - len(self.cache))]
        with ThreadPoolExecutor(max_workers=5) as ex:
            list(ex.map(self.get, todo))

    def fresh_findings(self, url: str) -> Findings | None:
        got = self.get(url)
        if got is None:
            return None
        _res, cp = got
        t = Findings()
        if cp.ok and cp.page is not None:
            _accessibility(t, cp.page, cp.final_url)
            linkcheck.structured_findings(t, [cp])
        perpage.page_findings(t, cp)
        linkcheck.redirect_findings(t, [cp])
        return t


def _loc_key(loc: dict[str, Any]) -> tuple[Any, ...]:
    return (loc.get("page"), loc.get("kind"), loc.get("line"), loc.get("what"))


def _pages_of(f: dict[str, Any]) -> list[str]:
    pages = list(f.get("pages") or [])
    for loc in f.get("locations") or []:
        if loc.get("page") and loc["page"] not in pages:
            pages.append(loc["page"])
    return [p for p in pages if p.startswith("http")]


def _verify_page_check(f: dict[str, Any], rd: Reader) -> dict[str, str]:
    pages = _pages_of(f)[:5]
    if not pages:
        return _verdict("needs_review", "page re-read", "this finding names no page that could be read again")
    reproduced, read = 0, 0
    places_before = places_back = 0
    for u in pages:
        fresh = rd.fresh_findings(u)
        if fresh is None:
            continue
        read += 1
        again = next((x for x in fresh.items if x["id"] == f["id"]), None)
        if again is not None:
            reproduced += 1
        mine = [loc for loc in f.get("locations") or [] if loc.get("page") == u]
        places_before += len(mine)
        if again is not None:
            keys = {_loc_key(loc) for loc in again["locations"]}
            places_back += sum(1 for loc in mine if _loc_key(loc) in keys)
    if read == 0:
        return _verdict(
            "needs_review", "page re-read", "the pages could not be read again within the time budget"
        )
    where = f"{reproduced} of {read} page(s) read again showed the same problem"
    if places_before:
        where += f"; {places_back} of {places_before} recorded place(s) were found again"
    if reproduced:
        return _verdict("confirmed", "page re-read with the same rule", where + ".")
    return _verdict("suspected", "page re-read with the same rule", where + ". It may have been temporary.")


def _verify_links(
    f: dict[str, Any], policy: PublicPolicy, ctx: ssl.SSLContext | None, timeout: float, deadline: Deadline
) -> dict[str, str]:
    urls = list(dict.fromkeys(loc["url"] for loc in f.get("locations") or [] if loc.get("url")))[
        :MAX_LINKS_PER_FINDING
    ]
    if not urls:
        return _verdict("needs_review", "link re-request", "no address was recorded")
    still = 0
    asked = 0
    for u in urls:
        if deadline.expired():
            break
        r = fetch_page(u, policy, ssl_context=ctx, timeout=min(timeout, 8.0), max_bytes=1, deadline=deadline)
        asked += 1
        if r.blocked or r.status in linkcheck.UNVERIFIABLE:
            continue
        if (r.status or 0) >= 400 or (not r.ok and r.status is None):
            still += 1
    if asked == 0:
        return _verdict("needs_review", "link re-request", "no time was left to ask again")
    if still:
        return _verdict(
            "confirmed", "link re-request", f"{still} of {asked} address(es) still failed when asked again."
        )
    return _verdict(
        "suspected",
        "link re-request",
        f"all {asked} address(es) answered normally this time; the failure was probably temporary.",
    )


def _verify_quotes(f: dict[str, Any], rd: Reader) -> dict[str, str] | None:
    quotes = [
        loc
        for loc in f.get("locations") or []
        if loc.get("kind") in ("element", "source")
        and loc.get("snippet")
        and loc.get("page")
        and "•" not in loc["snippet"]
        and "*" not in loc["snippet"]
    ][:6]
    if not quotes:
        return None
    seen = found = 0
    for loc in quotes:
        got = rd.get(loc["page"])
        if got is None or not got[0].body:
            continue
        seen += 1
        if _norm(loc["snippet"])[:120] in _norm(got[0].body.decode("utf-8", errors="replace")):
            found += 1
    if seen == 0:
        return _verdict("needs_review", "quoted source re-read", "the pages could not be read again")
    if found:
        return _verdict(
            "confirmed",
            "quoted source re-read",
            f"{found} of {seen} quoted source line(s) are still in the page.",
        )
    return _verdict(
        "suspected",
        "quoted source re-read",
        f"none of the {seen} quoted source line(s) were found when the page was read again.",
    )


def verify_report(
    report: dict[str, Any],
    policy: PublicPolicy | None = None,
    *,
    ctx: ssl.SSLContext | None = None,
    timeout: float = 10.0,
    max_seconds: float = 90.0,
    browser_recheck: Callable[[list[str]], set[tuple[str, str]]] | None = None,
) -> dict[str, Any]:
    """Adds f["verification"] to every finding of `report` (in place) and returns the summary.
    `browser_recheck(pages)` returns {(finding id, page)} raised by a second browser pass; None means the browser could not be used."""
    t0 = time.monotonic()
    policy = policy or PublicPolicy()
    deadline = Deadline(max_seconds)
    rd = Reader(policy, ctx, timeout, deadline)
    findings = report.get("findings", [])
    page_urls: list[str] = []
    for f in findings:
        if f["id"] in PAGE_IDS or (f.get("agent") != "browser" and f["id"] not in LINK_IDS):
            page_urls += _pages_of(f)[:5]
    rd.prefetch(page_urls)
    browser_pages: list[str] = []
    for f in findings:
        if f.get("agent") == "browser":
            browser_pages += _pages_of(f)
    browser_pages = list(dict.fromkeys(browser_pages))[:MAX_BROWSER_PAGES]
    again: set[tuple[str, str]] | None = None
    if browser_pages and browser_recheck is not None:
        try:
            again = browser_recheck(browser_pages)
        except Exception:  # noqa: BLE001 - a browser that cannot start must not break verification
            again = None
    for f in findings:
        if f.get("agent") == "browser":
            if again is None:
                v = _verdict(
                    "needs_review", "browser re-open", "the browser could not be used for a second pass"
                )
            else:
                mine = [p for p in _pages_of(f) if p in browser_pages]
                hit = [p for p in mine if (f["id"], p) in again]
                if not mine:
                    v = _verdict(
                        "needs_review",
                        "browser re-open",
                        "the affected pages were not part of the second pass",
                    )
                elif hit:
                    v = _verdict(
                        "confirmed",
                        "browser re-open",
                        f"the same problem appeared again on {len(hit)} of {len(mine)} page(s) opened a second time.",
                    )
                else:
                    v = _verdict(
                        "suspected",
                        "browser re-open",
                        f"opened again on {len(mine)} page(s) and the problem did not appear this time.",
                    )
        elif f["id"] in LINK_IDS:
            v = _verify_links(f, policy, ctx, timeout, deadline)
        elif f["id"] in PAGE_IDS:
            v = _verify_page_check(f, rd)
        else:
            v = _verify_quotes(f, rd) or _verdict(
                "needs_review",
                "none possible",
                "this is a judgement about wording, a site-wide measurement or an overall signal; a second reading would only repeat the same rule",
            )
        f["verification"] = v
    counts = {"confirmed": 0, "suspected": 0, "needs_review": 0}
    for f in findings:
        counts[f["verification"]["status"]] += 1
    return {
        "counts": counts,
        "total": len(findings),
        "pages_read_again": len(rd.cache),
        "browser_pages_reopened": len(browser_pages) if again is not None else 0,
        "seconds": round(time.monotonic() - t0, 1),
        "checked_at": _now(),
        "limit": "The second reading uses the same server and the same rules. It shows a problem is stable, not that an expert would agree; timing figures vary between readings.",
    }
