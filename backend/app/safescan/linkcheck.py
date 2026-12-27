"""Link, redirect and structured-data checks for the Simple Scan.

Everything here is read-only: one GET per address with a 1-byte body limit, through `fetch_page` (public-address guard on every hop).
Links to other sites are checked once each, at most MAX_PER_HOST per site and MAX_EXTERNAL in total, inside their own time budget.
A site that refuses automated visitors (401, 403, 429, 999, 405...) is reported as "could not be verified", never as broken."""

from __future__ import annotations

import ssl
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import urlsplit

from app.safescan.crawl import CrawledPage, CrawlResult, norm_url
from app.safescan.fetch import Deadline, fetch_page
from app.safescan.guard import PublicPolicy
from app.safescan.perpage import loc

MAX_EXTERNAL = 80
MAX_PER_HOST = 3
UNVERIFIABLE = {401, 403, 405, 406, 429, 451, 999}


def check_external(
    cr: CrawlResult,
    policy: PublicPolicy,
    ctx: ssl.SSLContext | None,
    timeout: float,
    deadline: Deadline,
) -> None:
    """Fills cr.external_checks: [{url, found_on, status, error, verdict}], verdict = ok | broken | unverified | skipped."""
    per_host: dict[str, int] = defaultdict(int)
    todo: list[tuple[str, str]] = []
    for href, found_on in cr.external_links.items():
        host = (urlsplit(href).hostname or "").lower()
        if not host or per_host[host] >= MAX_PER_HOST or len(todo) >= MAX_EXTERNAL:
            continue
        per_host[host] += 1
        todo.append((href, found_on))

    def one(item: tuple[str, str]) -> dict[str, Any]:
        href, found_on = item
        row: dict[str, Any] = {"url": href, "found_on": found_on, "status": None, "error": None}
        if deadline.expired():
            return {**row, "verdict": "skipped", "error": "time budget used up"}
        r = fetch_page(
            href, policy, ssl_context=ctx, timeout=min(timeout, 8.0), max_bytes=1, deadline=deadline
        )
        row["status"] = r.status
        if r.blocked:
            return {**row, "verdict": "skipped", "error": r.blocked}
        if not r.ok and r.status is None:
            return {**row, "verdict": "broken", "error": r.error}
        if r.status in UNVERIFIABLE:
            return {**row, "verdict": "unverified"}
        if (r.status or 0) >= 400:
            return {**row, "verdict": "broken"}
        return {**row, "verdict": "ok"}

    if todo:
        with ThreadPoolExecutor(max_workers=6) as ex:
            cr.external_checks = list(ex.map(one, todo))


def _link_selector(href: str) -> str | None:
    if '"' in href or "\\" in href or len(href) > 300:
        return None
    return f'a[href="{href}"]'


def link_findings(f: Any, cr: CrawlResult) -> dict[str, int]:
    """Broken external links. (Broken internal links are reported by analyze_usability.)"""
    broken = [c for c in cr.external_checks if c["verdict"] == "broken"]
    unverified = [c for c in cr.external_checks if c["verdict"] == "unverified"]
    checked = [c for c in cr.external_checks if c["verdict"] != "skipped"]
    if broken:
        f.add(
            "broken_external_links",
            "usability",
            "medium" if len(broken) >= 5 else "low",
            f"{len(broken)} link(s) to other websites lead to an error",
            "These addresses on other sites did not answer or returned an error when asked once. "
            "The other site may be down only for a moment, so re-check before removing a link.",
            [
                {"url": b["url"], "status": b["status"], "error": b["error"], "found_on": b["found_on"]}
                for b in broken[:20]
            ],
            agent="usability",
            pages=sorted({b["found_on"] for b in broken}),
            locations=[
                loc(
                    b["found_on"],
                    "element",
                    f"This link goes to {b['url']}, which {('returned HTTP ' + str(b['status'])) if b['status'] else ('failed: ' + str(b['error']))}.",
                    selector=_link_selector(b["url"]),
                    url=b["url"],
                )
                for b in broken
            ],
        )
    return {"checked": len(checked), "broken": len(broken), "unverified": len(unverified)}


def redirect_findings(f: Any, pages: list[CrawledPage]) -> None:
    chains = [p for p in pages if p.ok and len(p.hops) - 1 >= 3]
    if chains:
        f.add(
            "redirect_chain",
            "performance",
            "low",
            f"{len(chains)} page(s) pass through 3 or more redirects before loading",
            "Every redirect is another round trip before the visitor sees anything. Link straight to the final address.",
            [{"page": p.url, "redirects": len(p.hops) - 1, "ends_at": p.final_url} for p in chains[:12]],
            agent="performance",
            pages=[p.url for p in chains],
            locations=[
                loc(
                    p.found_on or p.url,
                    "page",
                    f"{p.url} redirects {len(p.hops) - 1} times: " + " → ".join(h[0] for h in p.hops[:5]),
                    selector=_link_selector(p.url),
                    url=p.url,
                )
                for p in chains
            ],
        )
    down = []
    for p in pages:
        for (a, _s), (b, _t) in zip(p.hops, p.hops[1:], strict=False):
            if a.lower().startswith("https://") and b.lower().startswith("http://"):
                down.append((p, a, b))
                break
    if down:
        f.add(
            "redirect_to_http",
            "security",
            "medium",
            f"{len(down)} page(s) redirect from https to plain http",
            "A redirect that drops encryption lets anyone on the network read or change what follows.",
            [{"page": p.url, "from": a, "to": b} for p, a, b in down[:12]],
            agent="security",
            pages=[p.url for p, _a, _b in down],
            locations=[
                loc(p.url, "page", f"{a} redirects to {b} (no encryption).", url=b) for p, a, b in down
            ],
        )
    loops = [p for p in pages if p.error and "redirect" in p.error.lower()]
    if loops:
        f.add(
            "redirect_loop",
            "usability",
            "medium",
            f"{len(loops)} address(es) redirect too many times (likely a loop)",
            "The address keeps redirecting and never reaches a page; visitors see a browser error.",
            [{"url": p.url, "error": p.error} for p in loops[:12]],
            agent="usability",
            pages=[p.found_on for p in loops if p.found_on],
            locations=[
                loc(
                    p.found_on or p.url,
                    "element",
                    f"This link ({p.url}) never loads: {p.error}.",
                    selector=_link_selector(p.url),
                    url=p.url,
                )
                for p in loops
            ],
        )
    via = [
        p
        for p in pages
        if p.ok and p.found_on and norm_url(p.url) != norm_url(p.final_url) and p.redirects >= 1
    ]
    if len(via) >= 3:
        f.add(
            "links_via_redirect",
            "usability",
            "info",
            f"{len(via)} internal link(s) point at an address that redirects elsewhere",
            "The links still work. Pointing them at the final address saves a round trip and keeps one address per page.",
            [{"link": p.url, "goes_to": p.final_url, "found_on": p.found_on} for p in via[:12]],
            agent="usability",
            pages=sorted({p.found_on for p in via if p.found_on}),
            locations=[
                loc(
                    p.found_on or p.url,
                    "element",
                    f"This link ({p.url}) redirects to {p.final_url}.",
                    selector=_link_selector(p.url),
                    url=p.url,
                )
                for p in via
            ],
        )


def structured_findings(f: Any, pages: list[CrawledPage]) -> dict[str, Any]:
    """JSON-LD blocks that are not valid JSON or do not say what they describe. Returns what types were found."""
    types: dict[str, int] = defaultdict(int)
    bad: list[tuple[CrawledPage, dict[str, Any]]] = []
    for p in pages:
        if not p.page:
            continue
        for b in p.page.structured:
            if b["ok"]:
                for t in b["types"]:
                    types[t] += 1
            else:
                bad.append((p, b))
    if bad:
        f.add(
            "bad_structured_data",
            "content",
            "low",
            f"{len(bad)} structured-data (JSON-LD) block(s) are broken",
            "Search engines ignore structured data they cannot read, so rich results (stars, prices, breadcrumbs) are lost.",
            [{"page": p.final_url, "line": b["line"], "problem": b["error"]} for p, b in bad[:12]],
            agent="content",
            pages=sorted({p.final_url for p, _b in bad}),
            locations=[
                loc(
                    p.final_url,
                    "source",
                    f"This structured-data block has a problem: {b['error']}.",
                    line=b["line"],
                    snippet=b["snippet"],
                )
                for p, b in bad
            ],
        )
    return {"types": dict(sorted(types.items(), key=lambda kv: -kv[1])[:20])}
