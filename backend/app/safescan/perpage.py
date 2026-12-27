"""Checks that are run on EVERY crawled page (not only the page that was entered), each result naming the exact place:
which page, which response header or cookie, or which line and element of the page source.

Locations are plain dicts: {page, kind, what, line, snippet, selector, url}
  kind = "header" | "cookie" | "element" | "source" | "page"
`what` is a sentence for a non-technical reader. `snippet` is a short quote from the real response or source (secret values and cookie values are hidden)."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from app.safescan.crawl import CrawledPage

_SHOWN_HEADERS = (
    "server",
    "content-type",
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
)
SESSION_NAME = re.compile(r"sess|sid|token|auth|jwt|login", re.I)


def loc(
    page: str,
    kind: str,
    what: str,
    *,
    line: int | None = None,
    snippet: str | None = None,
    selector: str | None = None,
    url: str | None = None,
) -> dict[str, Any]:
    return {
        "page": page,
        "kind": kind,
        "what": what,
        "line": line,
        "snippet": snippet,
        "selector": selector,
        "url": url,
    }


def spot_locs(url: str, page: Any, kind: str, what: str) -> list[dict[str, Any]]:
    """One location per recorded element of `kind` on this page (page source line, start tag, CSS selector)."""
    return [
        loc(
            url,
            "element",
            what,
            line=x["line"],
            snippet=x["tag"],
            selector=x["selector"],
            url=x["url"],
        )
        for x in page.spots
        if x["kind"] == kind
    ]


def _sent(cp: CrawledPage) -> str:
    got = [f"{k}: {cp.headers[k][:60]}" for k in _SHOWN_HEADERS if k in cp.headers]
    return "Sent with this page: " + ("; ".join(got) if got else "none of the security headers")


def _cookie_parts(raw: str) -> tuple[str, set[str]]:
    parts = [x.strip() for x in raw.split(";")]
    return parts[0].split("=", 1)[0].strip(), {x.split("=", 1)[0].strip().lower() for x in parts[1:]}


def page_findings(f: Any, cp: CrawledPage) -> None:
    """Security headers, cookies, mixed content and speed for one page. `f` is a Findings."""
    url = cp.final_url
    https = urlsplit(url).scheme == "https"
    h = cp.headers

    def header(
        fid: str, sev: str, title: str, detail: str, what: str, ev: Any = None, cat: str = "security"
    ) -> None:
        f.add(
            fid,
            cat,
            sev,
            title,
            detail,
            ev,
            pages=[url],
            locations=[loc(url, "header", what, snippet=_sent(cp))],
        )

    if cp.is_html:
        if https:
            hsts = h.get("strict-transport-security")
            if not hsts:
                header(
                    "no_hsts",
                    "low",
                    "No HSTS header",
                    "Browsers are not told to always use https for this site.",
                    "This page's reply has no Strict-Transport-Security header.",
                )
            else:
                m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
                age = int(m.group(1)) if m else 0
                if age < 15_552_000:
                    header(
                        "weak_hsts",
                        "low",
                        "The HSTS header is too short to protect visitors"
                        if age
                        else "The HSTS header has max-age=0, which switches HSTS off",
                        "A max-age under 180 days (or 0) means browsers soon forget to insist on https.",
                        f"This page's Strict-Transport-Security header says: {hsts[:100]}",
                        {"strict-transport-security": hsts[:120]},
                    )
        csp = h.get("content-security-policy", "")
        if not csp:
            header(
                "no_csp",
                "low",
                "No Content-Security-Policy header",
                "No browser-enforced limit on where scripts and frames may load from.",
                "This page's reply has no Content-Security-Policy header.",
            )
        if not h.get("x-frame-options") and "frame-ancestors" not in csp.lower():
            header(
                "no_clickjacking_protection",
                "low",
                "The page can be embedded in other sites' frames",
                "Neither X-Frame-Options nor a CSP frame-ancestors rule is set.",
                "This page's reply has neither X-Frame-Options nor a frame-ancestors rule.",
            )
        if h.get("x-content-type-options", "").lower() != "nosniff":
            header(
                "no_nosniff",
                "info",
                "X-Content-Type-Options: nosniff is missing",
                "",
                "This page's reply has no X-Content-Type-Options: nosniff header.",
            )
        if not h.get("referrer-policy"):
            header(
                "no_referrer_policy",
                "info",
                "No Referrer-Policy header",
                "",
                "This page's reply has no Referrer-Policy header.",
            )
    for name in ("server", "x-powered-by"):
        v = h.get(name)
        if v and re.search(r"\d+\.\d+", v):
            header(
                "version_disclosure",
                "low",
                f"The {name} header reveals a software version",
                "Version numbers help attackers pick known exploits.",
                f"This page's reply says {name}: {v[:60]}",
                {name: v[:80]},
            )

    bad: list[dict[str, Any]] = []
    locs: list[dict[str, Any]] = []
    for raw in cp.cookies_set:
        name, flags = _cookie_parts(raw)
        missing = [
            x
            for x, ok in (
                ("Secure", "secure" in flags or not https),
                ("HttpOnly", "httponly" in flags),
                ("SameSite", "samesite" in flags),
            )
            if not ok
        ]
        if missing:
            session = bool(SESSION_NAME.search(name))
            bad.append({"cookie": name, "missing": missing, "session_like": session})
            kept = "; ".join(x.strip() for x in raw.split(";")[1:] if x.strip())[:120]
            locs.append(
                loc(
                    url,
                    "cookie",
                    f"The cookie '{name}' is set by this page without: {', '.join(missing)}.",
                    snippet=f"Set-Cookie: {name}=[value hidden]" + (f"; {kept}" if kept else ""),
                )
            )
    if bad:
        sev = (
            "medium"
            if any(b["session_like"] and set(b["missing"]) & {"Secure", "HttpOnly"} for b in bad)
            else "low"
        )
        f.add(
            "cookie_flags",
            "security",
            sev,
            f"{len(bad)} cookie(s) without recommended flags",
            "Cookies set by a page lack Secure, HttpOnly or SameSite.",
            bad[:10],
            pages=[url],
            locations=locs,
        )

    pg = cp.page
    if pg and pg.insecure_subresources:
        active = [
            u
            for u in pg.insecure_subresources
            if not re.search(r"\.(png|jpe?g|gif|webp|svg|ico)(\?|$)", u, re.I)
        ]
        els = [x for x in pg.spots if x["kind"] == "insecure_resource"]
        f.add(
            "mixed_content",
            "security",
            "medium" if active else "low",
            "Some resources load over http on an https page",
            "Anything loaded over http can be altered in transit.",
            pg.insecure_subresources[:8],
            pages=[url],
            locations=[
                loc(
                    url,
                    "element",
                    f"This page loads {_tag_word(x['tag'])} over http: {x['url']}",
                    line=x["line"],
                    snippet=x["tag"],
                    selector=x["selector"],
                    url=x["url"],
                )
                for x in els
            ]
            or [
                loc(
                    url,
                    "page",
                    f"This page loads {len(pg.insecure_subresources)} resource(s) over http.",
                    snippet=pg.insecure_subresources[0],
                )
            ],
        )

    # ---- speed, per page
    def perf(
        fid: str, sev: str, title: str, detail: str, what: str, ev: Any = None, cat: str = "performance"
    ) -> None:
        f.add(fid, cat, sev, title, detail, ev, pages=[url], locations=[loc(url, "page", what)])

    if cp.ok and cp.is_html:
        if cp.ttfb_ms is not None and cp.ttfb_ms > 800:
            perf(
                "slow_ttfb",
                "medium" if cp.ttfb_ms > 1800 else "low",
                "Slow server response",
                "Measured once from our server's location; a single sample is noisy.",
                f"This page took {cp.ttfb_ms:.0f} ms before the first byte arrived.",
                {"ttfb_ms": cp.ttfb_ms},
            )
        if cp.html_bytes >= 10_000 and not h.get("content-encoding"):
            perf(
                "no_compression",
                "low",
                "The HTML is sent uncompressed",
                "Pages of this size are normally sent compressed (gzip/deflate).",
                f"This page's HTML is {cp.html_bytes // 1024} KB and was sent without compression.",
                {"html_bytes": cp.html_bytes},
            )
        if cp.html_bytes > 500_000 or cp.truncated:
            perf(
                "large_html",
                "low",
                "The HTML document is very large",
                "More than 500 KB of markup.",
                f"This page's HTML is {cp.html_bytes // 1024} KB.",
                {"html_bytes": cp.html_bytes},
            )
        if cp.redirects >= 3:
            perf(
                "many_redirects",
                "low",
                f"{cp.redirects} redirects before the page",
                "Each redirect adds a round trip.",
                f"Reaching this page took {cp.redirects} redirects.",
            )
        if pg and pg.blocking_scripts_in_head >= 3:
            perf(
                "blocking_scripts",
                "low",
                "Several render-blocking scripts in <head>",
                "Scripts without async/defer delay first paint.",
                f"This page has {pg.blocking_scripts_in_head} render-blocking scripts in its head.",
            )
        if pg and len(pg.scripts) >= 25:
            perf(
                "many_scripts",
                "low",
                "Many external scripts",
                "Heavy script counts usually slow the page down.",
                f"This page loads {len(pg.scripts)} external scripts.",
            )
        if not h.get("cache-control") and not h.get("etag") and not h.get("last-modified"):
            perf(
                "no_caching_headers",
                "info",
                "No caching headers on the HTML",
                "",
                "This page's reply has no Cache-Control, ETag or Last-Modified header.",
            )


def _tag_word(tag: str) -> str:
    m = re.match(r"<\s*(\w+)", tag or "")
    return {"img": "an image", "script": "a script", "iframe": "a frame", "link": "a stylesheet or icon"}.get(
        m.group(1).lower() if m else "", "a file"
    )
