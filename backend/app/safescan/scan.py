"""Safe Scan: read-only inspection of one public URL. Combines the guarded fetch, a TLS probe, static HTML analysis, domain age (RDAP) and an optional
Safe Scan reputation lookup into a report of FACTS with severities. It never states that a site is "safe" or "legit": the summary says whether risk
signals were found, and the report lists what was NOT checked."""

from __future__ import annotations

import ipaddress
import re
import ssl
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.config.settings import Settings
from app.safescan import analyzers, linkcheck, perpage, reputation, techstack, threat
from app.safescan.crawl import HARD_MAX_PAGES, CrawledPage, crawl, page_from_fetch, site_key
from app.safescan.fetch import Deadline, FetchResult, fetch_page, tls_probe
from app.safescan.guard import PublicPolicy, check_public_url, normalize
from app.safescan.html_checks import Page, parse_html

REPORT_VERSION = "safe-scan-2"
WEIGHT = {"high": 3, "medium": 2, "low": 1, "info": 0}
SESSION_NAME = re.compile(r"sess|auth|token|sid|jwt|login", re.I)

LIMITATIONS = [
    "Read-only: one GET per page hop from our server's location. No forms are submitted, no JavaScript runs, nothing is clicked, no attack traffic is sent.",
    "Content that JavaScript adds after load, and anything behind a login, is not seen. Accessibility and performance results come from the static HTML and the HTTP exchange only (this is not Lighthouse).",
    "Trust signals are heuristics. A site with no signals can still be harmful, and a site with signals can be legitimate. This report is not a safety guarantee or a verdict.",
    "Visual clone detection (screenshot comparison) is NOT part of this scan. Look-alike domain names are compared with a short built-in list of well-known brands only, and scam-style wording, script traits and .onion links are static warning signs, not proof of intent.",
    "Only the pages the crawler reached are analysed (the report states how many and why it stopped). Links to other sites are counted but never requested.",
    "The analysers are deterministic rules over real fetched pages; no AI model writes or changes these findings.",
]


def _site(host: str) -> str:
    """Approximate registrable domain (last two labels, three for the usual `co.uk`-style suffixes): good enough to tell example.com from evil.net,
    not a public-suffix-list implementation."""
    labels = host.split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in reputation.SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


AGENT_OF = {
    "trust": "trust",
    "security": "security",
    "performance": "performance",
    "accessibility": "accessibility",
    "privacy": "privacy",
    "content": "content",
    "usability": "usability",
}


MAX_LOCATIONS = 60
MAX_PAGES_PER_FINDING = 300  # a finding seen on thousands of pages lists the first ones; `pages_total` says how many there are
MAX_TABLE_ROWS = 2000  # rows of the per-page table in the report (the totals in `crawl.coverage` always count every page)


class Findings:
    def __init__(self) -> None:
        self.items: list[dict[str, Any]] = []
        self._by_id: dict[str, dict[str, Any]] = {}
        self._pg: dict[str, set[str]] = {}

    def add(
        self,
        fid: str,
        category: str,
        severity: str,
        title: str,
        detail: str,
        evidence: Any = None,
        *,
        agent: str | None = None,
        pages: list[str] | None = None,
        locations: list[dict[str, Any]] | None = None,
    ) -> None:
        it = self._by_id.get(fid)  # one finding per id: a later page only extends the list of pages it was seen on
        if it is not None:
            seen = self._pg[fid]
            for pg in pages or []:
                if pg not in seen:
                    seen.add(pg)
                    if len(it["pages"]) < MAX_PAGES_PER_FINDING:
                        it["pages"].append(pg)
            it["pages_total"] = len(seen)
            self._locations(it, locations)
            return
        it = {
            "id": fid,
            "category": category,
            "severity": severity,
            "title": title,
            "detail": detail,
            "evidence": evidence,
            "agent": agent or AGENT_OF.get(category, category),
            "pages": list(dict.fromkeys(pages or []))[:MAX_PAGES_PER_FINDING],
            "pages_total": len(set(pages or [])),
            "locations": [],
            "locations_total": 0,
        }
        self._by_id[fid] = it
        self._pg[fid] = set(pages or [])
        self._locations(it, locations)
        self.items.append(it)

    @staticmethod
    def _locations(it: dict[str, Any], locations: list[dict[str, Any]] | None) -> None:
        """Exact places (page, source line, element, header or cookie). Kept short per finding; the total is remembered."""
        for loc in locations or []:
            key = (loc.get("page"), loc.get("kind"), loc.get("line"), loc.get("what"))
            if any(
                (x.get("page"), x.get("kind"), x.get("line"), x.get("what")) == key for x in it["locations"]
            ):
                continue
            it["locations_total"] += 1
            if len(it["locations"]) < MAX_LOCATIONS:
                it["locations"].append(loc)

    def merge_page(self, other: Findings, page_url: str) -> None:
        for it in other.items:
            self.add(
                it["id"],
                it["category"],
                it["severity"],
                it["title"],
                it["detail"],
                it["evidence"],
                agent=it["agent"],
                pages=[page_url],
                locations=it.get("locations"),
            )


def _cookie_parts(raw: str) -> tuple[str, set[str]]:
    segs = [s.strip() for s in raw.split(";")]
    name = segs[0].split("=", 1)[0].strip()
    flags = {s.split("=", 1)[0].strip().lower() for s in segs[1:]}
    return name, flags


def _trust(
    f: Findings,
    res: FetchResult,
    host: str,
    page: Page | None,
    tls: dict[str, Any] | None,
    age: dict[str, Any],
    sb: dict[str, Any],
    uh: dict[str, Any] | None = None,
) -> None:
    start_host = (urlsplit(res.start_url).hostname or host).lower()
    if _is_ip(start_host):
        f.add(
            "ip_literal_host",
            "trust",
            "medium",
            "The address is a bare IP, not a domain name",
            "Legitimate services almost always use a domain name; scam pages often use raw IPs.",
            {"host": start_host},
        )
    puny = [lbl for lbl in start_host.split(".") if lbl.startswith("xn--")]
    if puny:
        try:
            shown = start_host.encode("ascii").decode("idna")
        except UnicodeError:
            shown = start_host
        f.add(
            "punycode_host",
            "trust",
            "medium",
            "The domain uses internationalised (xn--) characters",
            "Look-alike characters from other alphabets can imitate a well-known name. Compare the decoded name with the site you expect.",
            {"host": start_host, "decoded": shown},
        )
    look = None if _is_ip(start_host) else threat.lookalike(start_host)
    if look:
        f.add(
            "lookalike_domain",
            "trust",
            "medium",
            f"The domain name resembles '{look['brand']}' ({look['how']})",
            "Fake sites often use a name that looks almost like a well-known one. Compare it with the address you meant to visit. Only a short list of brands is compared, and an honest site can have a similar name by chance.",
            look,
        )
    if len(start_host.split(".")) >= 5 and not _is_ip(start_host):
        f.add(
            "deep_subdomain",
            "trust",
            "low",
            "The host name has many subdomain levels",
            "Long chains like brand.login.example.net are used to make a page look like it belongs to a brand.",
            {"host": start_host},
        )
    if res.ok and urlsplit(res.final_url).scheme != "https":
        f.add(
            "no_https",
            "trust",
            "medium",
            "The page is served without encryption (http)",
            "Anything typed into this page travels in clear text.",
            {"final_url": res.final_url},
        )
    if tls:
        if not tls.get("verified"):
            f.add(
                "tls_not_trusted",
                "trust",
                "high",
                "The TLS certificate is not trusted",
                "The browser would show a security warning for this connection.",
                {
                    "reason": tls.get("verify_error"),
                    "issuer": tls.get("issuer"),
                    "subject": tls.get("subject_cn"),
                    "self_signed": tls.get("self_signed"),
                },
            )
        dl = tls.get("days_left")
        if isinstance(dl, int) and dl < 0:
            f.add(
                "tls_expired",
                "trust",
                "high",
                "The TLS certificate has expired",
                f"It expired {-dl} day(s) ago.",
                {"not_after": tls.get("not_after")},
            )
        elif isinstance(dl, int) and dl <= 14:
            f.add(
                "tls_expiring",
                "trust",
                "low",
                "The TLS certificate expires soon",
                f"{dl} day(s) left.",
                {"not_after": tls.get("not_after")},
            )
        if isinstance(tls.get("age_days"), int) and tls["age_days"] <= 7 and tls.get("verified"):
            f.add(
                "tls_new",
                "trust",
                "info",
                "The TLS certificate was issued in the last 7 days",
                "Informational only: free certificate authorities issue short-lived certificates that renew often.",
                {"not_before": tls.get("not_before")},
            )
    elif res.tls_verify_error:
        f.add(
            "tls_not_trusted",
            "trust",
            "high",
            "The TLS certificate is not trusted",
            "The browser would show a security warning for this connection.",
            {"reason": res.tls_verify_error},
        )
    if age.get("checked") and isinstance(age.get("age_days"), int):
        d = age["age_days"]
        ev = {"registered": age.get("registered"), "queried": age.get("queried")}
        if d < 30:
            f.add(
                "domain_very_new",
                "trust",
                "high",
                f"The domain was registered {d} day(s) ago",
                "Very new domains are a common trait of scam sites, but many legitimate sites are new too.",
                ev,
            )
        elif d < 180:
            f.add(
                "domain_new",
                "trust",
                "low",
                f"The domain was registered {d} days ago",
                "Under six months old.",
                ev,
            )
    else:
        f.add(
            "domain_age_unknown",
            "trust",
            "info",
            "Domain age could not be checked",
            age.get("reason") or "no registration data",
            None,
        )
    hosts_chain = [(urlsplit(h.url).hostname or "").lower() for h in res.hops]
    crossed = [h for h in hosts_chain if h and _site(h) != _site(start_host)]
    if crossed:
        final = crossed[-1]
        f.add(
            "cross_site_redirect",
            "trust",
            "medium" if len(res.hops) >= 4 else "low",
            f"The link redirects to a different domain ({final})",
            "The address you enter is not the site you end up on.",
            {"hops": [{"url": h.url, "status": h.status} for h in res.hops]},
        )
    if page:
        for fm in page.forms:
            if not fm["has_password"]:
                continue
            f.add(
                "login_form",
                "trust",
                "info",
                "The page contains a password form",
                "Context for the other signals: a login or sign-up form is present.",
                {"action": fm["action"]},
            )
            a = urlsplit(fm["action"])
            if urlsplit(res.final_url).scheme != "https":
                f.add(
                    "password_on_http",
                    "trust",
                    "high",
                    "A password field is on a page that is not encrypted",
                    "Passwords typed here are sent in clear text.",
                    {"page": res.final_url},
                )
            elif a.scheme == "http":
                f.add(
                    "password_posts_to_http",
                    "trust",
                    "high",
                    "A password form submits over http",
                    "The password would be sent unencrypted.",
                    {"action": fm["action"]},
                )
            if (a.hostname or "") and _site((a.hostname or "").lower()) != _site(res.final_host):
                f.add(
                    "password_posts_elsewhere",
                    "trust",
                    "medium",
                    "A password form submits to a different domain",
                    "The credentials would go to another site than the one shown.",
                    {"action": fm["action"]},
                )
        hidden = [i for i in page.iframes if i["hidden"]]
        if hidden:
            cross = [
                i
                for i in hidden
                if i["src"]
                and (urlsplit(i["src"]).hostname or "")
                and _site((urlsplit(i["src"]).hostname or "").lower()) != _site(res.final_host)
            ]
            f.add(
                "hidden_iframe",
                "trust",
                "low" if cross else "info",
                f"{len(hidden)} hidden iframe(s) on the page",
                "Invisible frames are sometimes used to load content the visitor cannot see. They are also common on legitimate sites (analytics, consent, login helpers), so this alone means little.",
                {"frames": hidden[:5]},
            )
        if page.meta_refresh:
            m = re.search(r"url\s*=\s*['\"]?([^'\";]+)", page.meta_refresh, re.I)
            target = urlsplit(m.group(1)).hostname if m else None
            if target and _site(target.lower()) != _site(res.final_host):
                f.add(
                    "meta_refresh_other_site",
                    "trust",
                    "medium",
                    "The page auto-redirects to another domain (meta refresh)",
                    "The page sends the visitor elsewhere without a click.",
                    {"content": page.meta_refresh},
                )
    if sb.get("checked"):
        if sb.get("listed"):
            f.add(
                "safe_browsing_listed",
                "trust",
                "high",
                "Listed by Google Safe Browsing",
                "Google flags this URL: " + ", ".join(sb.get("threats", [])),
                {"threats": sb.get("threats")},
            )
    else:
        f.add(
            "safe_browsing_not_checked",
            "trust",
            "info",
            "Reputation list (Google Safe Browsing) not checked",
            sb.get("reason") or "",
            None,
        )
    if uh and uh.get("checked") and uh.get("listed"):
        f.add(
            "urlhaus_listed",
            "trust",
            "high",
            "Listed by abuse.ch URLhaus as a malware address",
            "URLhaus is a community list of URLs seen distributing malware" + (f" (threat: {uh['threat']})" if uh.get("threat") else "") + ".",
            {"threat": uh.get("threat"), "url_status": uh.get("url_status"), "tags": uh.get("tags")},
        )


# Findings that come from the entered page itself (its HTML or its own response), so they can name the page. Header and TLS findings describe the site and stay site-wide.
HOME_PAGE_ONLY = frozenset(
    {
        "login_form",
        "password_on_http",
        "password_posts_to_http",
        "password_posts_elsewhere",
        "hidden_iframe",
        "meta_refresh_other_site",
        "outdated_library",
    }
)


def _security(f: Findings, res: FetchResult, page: Page | None, tls: dict[str, Any] | None) -> None:  # noqa: ARG001
    """Site-level security: the TLS version. Headers, cookies and mixed content are checked on every page in perpage.py."""
    if not res.ok:
        return
    if tls and tls.get("protocol") in ("TLSv1", "TLSv1.1", "SSLv3"):
        f.add(
            "old_tls",
            "security",
            "medium",
            f"The server negotiated {tls['protocol']}",
            "Versions below TLS 1.2 are deprecated.",
            None,
        )


def _performance(res: FetchResult, page: Page | None) -> dict[str, Any]:
    if not res.ok:
        return {}
    html_bytes = len(res.body)
    compressed = bool(res.header("content-encoding"))
    m: dict[str, Any] = {
        "ttfb_ms": res.ttfb_ms,
        "total_ms": res.total_ms,
        "html_bytes": html_bytes,
        "transferred_bytes": res.transferred_bytes,
        "compressed": compressed,
        "redirects": max(0, len(res.hops) - 1),
        "external_scripts": len(page.scripts) if page else None,
        "stylesheets": page.stylesheets if page else None,
        "blocking_scripts_in_head": page.blocking_scripts_in_head if page else None,
        "images": page.images if page else None,
        "scope": "one request from the server running Auto Detect & Fix; no rendering, no sub-resources fetched",
    }
    return m


def _accessibility(f: Findings, page: Page | None, url: str = "") -> None:
    if not page:
        return
    note = "Static check of the HTML (JavaScript-added content is not seen)."
    if not page.lang:
        f.add(
            "no_lang",
            "accessibility",
            "medium",
            "The page does not declare its language",
            note + " WCAG 2.x SC 3.1.1.",
            None,
        )
    if not page.title:
        f.add(
            "no_title", "accessibility", "medium", "The page has no title", note + " WCAG 2.x SC 2.4.2.", None
        )
    if page.images_without_alt:
        f.add(
            "images_without_alt",
            "accessibility",
            "medium",
            f"{page.images_without_alt} of {page.images} image(s) have no alt attribute",
            note + " WCAG 2.x SC 1.1.1 (an empty alt is valid for decorative images).",
            None,
            pages=[url] if url else None,
            locations=perpage.spot_locs(url, page, "img_no_alt", "This image has no alt attribute."),
        )
    if page.inputs_unlabeled:
        f.add(
            "unlabeled_inputs",
            "accessibility",
            "medium",
            f"{page.inputs_unlabeled} of {page.inputs} form field(s) have no accessible label",
            note + " WCAG 2.x SC 1.3.1 / 3.3.2 / 4.1.2.",
            None,
            pages=[url] if url else None,
            locations=perpage.spot_locs(url, page, "input_unlabeled", "This form field has no label."),
        )
    if page.buttons_empty:
        f.add(
            "empty_buttons",
            "accessibility",
            "medium",
            f"{page.buttons_empty} button(s) have no text or label",
            note + " WCAG 2.x SC 4.1.2.",
            None,
            pages=[url] if url else None,
            locations=perpage.spot_locs(url, page, "empty_button", "This button has no text or label."),
        )
    if page.links_empty:
        f.add(
            "empty_links",
            "accessibility",
            "medium",
            f"{page.links_empty} link(s) have no text or label",
            note + " WCAG 2.x SC 2.4.4.",
            None,
            pages=[url] if url else None,
            locations=perpage.spot_locs(url, page, "empty_link", "This link has no text or label."),
        )
    if not page.has_viewport:
        f.add(
            "no_viewport",
            "accessibility",
            "low",
            "No viewport meta tag",
            "The page may not adapt to phone screens.",
            None,
        )
    if page.h1_count == 0 and page.headings:
        f.add("no_h1", "accessibility", "low", "The page has headings but no <h1>", note, None)
    if any(b - a > 1 for a, b in zip(page.headings, page.headings[1:], strict=False)):
        f.add(
            "heading_skip", "accessibility", "low", "Heading levels skip (for example h2 to h4)", note, None
        )


def _probes(
    res: FetchResult,
    policy: PublicPolicy | None,
    ctx: ssl.SSLContext | None,
    timeout: float,
    deadline: Deadline,
    host_key: str,
) -> dict[str, Any]:
    """Three single requests about the site as a whole: does http redirect to https, is there a security.txt, and what does a missing page look like."""
    out: dict[str, Any] = {"http_redirect": None, "security_txt": None, "not_found": None}
    bp = urlsplit(res.final_url)
    origin = f"{bp.scheme}://{bp.netloc}"
    if bp.scheme == "https" and (bp.port in (None, 443)) and not deadline.expired():
        r = fetch_page(
            f"http://{bp.hostname}/",
            policy,
            ssl_context=ctx,
            timeout=min(timeout, 8.0),
            max_bytes=1,
            deadline=deadline,
        )
        out["http_redirect"] = {
            "checked": r.ok or bool(r.status),
            "status": r.status,
            "redirects_to_https": bool(r.ok and urlsplit(r.final_url).scheme == "https"),
            "final_url": r.final_url or None,
        }
    if not deadline.expired():
        r = fetch_page(
            origin + "/.well-known/security.txt",
            policy,
            ssl_context=ctx,
            timeout=min(timeout, 8.0),
            max_bytes=20_000,
            deadline=deadline,
        )
        out["security_txt"] = {"found": bool(r.ok and r.status == 200 and b"contact" in r.body.lower())}
    if not deadline.expired():
        import secrets as _secrets

        url = f"{origin}/autofix-probe-{_secrets.token_hex(4)}-not-a-page"
        r = fetch_page(
            url, policy, ssl_context=ctx, timeout=min(timeout, 8.0), max_bytes=100_000, deadline=deadline
        )
        words = (
            len(analyzers._words(parse_html(r.body.decode("utf-8", errors="replace"), url).text))
            if (r.ok and r.body)
            else 0
        )
        out["not_found"] = {"checked": r.ok or bool(r.status), "url": url, "status": r.status, "words": words}
    return out


AGENT_INFO: list[tuple[str, str, str]] = [
    (
        "crawler",
        "Crawler",
        "Reads robots.txt and the sitemap, follows the site's own links section by section, and checks that internal links work.",
    ),
    (
        "trust",
        "Trust & safety",
        "Domain age, certificate, redirects, login forms, reputation list and scam-style wording.",
    ),
    (
        "security",
        "Security",
        "What visitor data the forms ask for and whether it is sent safely, headers, cookies, third-party scripts, http to https. It never looks for a site's private keys or internal error text.",
    ),
    (
        "privacy",
        "Privacy & data",
        "Trackers, third-party domains, tracking cookies, privacy-policy link, forms that collect personal data.",
    ),
    (
        "content",
        "Content & readability",
        "Amount of text, Flesch reading ease, sentence length, titles, descriptions and placeholder text.",
    ),
    (
        "usability",
        "Usability & navigation",
        "Broken links, 404 behaviour, navigation, contact information, search and landmarks.",
    ),
    (
        "accessibility",
        "Accessibility",
        "Language, titles, image alternatives, form labels, empty links and buttons, headings (static HTML).",
    ),
    (
        "performance",
        "Performance",
        "Server response time, page size, compression and script count for every crawled page (not Lighthouse).",
    ),
]


def _agents(
    findings: list[dict[str, Any]],
    run: dict[str, dict[str, Any]],
    crawl_report: dict[str, Any] | None,
    readable: bool,
) -> list[dict[str, Any]]:
    out = []
    for aid, name, does in AGENT_INFO:
        n = len([x for x in findings if x["agent"] == aid])
        if aid == "crawler":
            status = "completed" if crawl_report else "skipped"
            detail = (
                f"{crawl_report['pages_crawled']} page(s) read, {crawl_report['links_checked']} link(s) checked"
                if crawl_report
                else ("only one page was analysed" if readable else "the page could not be read")
            )
            out.append(
                {
                    "id": aid,
                    "name": name,
                    "does": does,
                    "status": status,
                    "findings": n,
                    "detail": detail,
                    "checks": [],
                }
            )
            continue
        status = (
            "completed"
            if (aid in run or (readable and aid in ("accessibility", "performance")))
            else ("skipped" if not readable else "completed")
        )
        out.append(
            {
                "id": aid,
                "name": name,
                "does": does,
                "status": status,
                "findings": n,
                "detail": None,
                "checks": run.get(aid, {}).get("checks", []),
            }
        )
    out.append(
        {
            "id": "hci",
            "name": "Design & usability (HCI, UI, UX)",
            "does": "Opens the crawled pages in a real browser at three screen sizes and measures contrast, text size, tap targets, overflow, overlaps, keyboard focus and labels.",
            "status": "pending",
            "findings": 0,
            "detail": "runs after this report",
            "checks": [],
        }
    )
    out.append(
        {
            "id": "browser",
            "name": "Rendered page check (console, failed files, broken images)",
            "does": "Opens pages in a real browser with JavaScript on, and records script errors, files that failed to load, images that did not appear, and pages whose content only exists after scripts ran.",
            "status": "pending",
            "findings": 0,
            "detail": "runs after this report",
            "checks": [],
        }
    )
    return out


def summarize(findings: list[dict[str, Any]], forced_strong: bool) -> dict[str, Any]:
    counts: dict[str, dict[str, int]] = {}
    for x in findings:
        counts.setdefault(x["category"], {}).setdefault(x["severity"], 0)
        counts[x["category"]][x["severity"]] += 1
    score = sum(WEIGHT[x["severity"]] for x in findings if x["category"] == "trust")
    level = (
        "multiple_risk_signals"
        if (score >= 5 or forced_strong)
        else "some_concerns"
        if score >= 2
        else "no_strong_risk_signals"
    )
    text = {
        "multiple_risk_signals": "Several risk signals were found. Treat this site with caution.",
        "some_concerns": "Some risk signals were found. Look at them before trusting the site.",
        "no_strong_risk_signals": "No strong risk signals were found by these checks. This is not a guarantee that the site is safe.",
    }[level]
    return {
        "level": level,
        "text": text,
        "trust_score": score,
        "counts": counts,
        "rule": "level is derived only from the 'trust' findings: high=3, medium=2, low=1, info=0; score >= 5 (or a Safe Browsing / URLhaus listing) = multiple_risk_signals, >= 2 = some_concerns. Security, performance and accessibility findings do not change it. Heuristic, not a verdict.",
    }


def run_safe_scan(
    url: str,
    settings: Settings,
    *,
    policy: PublicPolicy | None = None,
    ssl_context: ssl.SSLContext | None = None,
    rdap_client: httpx.Client | None = None,
    sb_client: httpx.Client | None = None,
    progress: Callable[[str, int, int, str | None], None] | None = None,
    crawl_sink: Any = None,
    crawl_resume: tuple[dict[str, Any], list[CrawledPage]] | None = None,
) -> dict[str, Any]:
    """`crawl_sink` saves checkpoints of the crawl; `crawl_resume` = (saved state, pages already read) continues an earlier segment of the same crawl.
    Raises TargetNotAllowed when the URL itself is refused (the API turns that into a 4xx and creates no scan). Everything after that is reported, not raised."""
    t0 = time.perf_counter()
    url = normalize(url)
    target = check_public_url(url, policy)  # refuse early: invalid, non-public, bad port
    deadline = Deadline(settings.safe_scan_deadline_seconds)
    res = fetch_page(
        url,
        policy,
        ssl_context=ssl_context,
        timeout=settings.safe_scan_timeout_seconds,
        max_bytes=settings.safe_scan_max_body_bytes,
        deadline=deadline,
    )
    tls: dict[str, Any] | None = None
    if res.ok and urlsplit(res.final_url).scheme == "https" and res.final_ip and not deadline.expired():
        try:
            tls = tls_probe(
                res.final_host,
                res.final_ip,
                urlsplit(res.final_url).port or 443,
                ssl_context=ssl_context,
                timeout=deadline.cap(8.0),
            )
        except Exception as exc:  # noqa: BLE001 - the TLS description is extra detail; the page result stands
            tls = {"verified": False, "verify_error": f"TLS probe failed: {type(exc).__name__}"}
    page: Page | None = None
    ctype = (res.header("content-type") or "").lower() if res.ok else ""
    if res.ok and res.body and ("html" in ctype or not ctype):
        page = parse_html(res.body.decode("utf-8", errors="replace"), res.final_url)
    technology = (
        techstack.detect(
            res.body.decode("utf-8", errors="replace"), res.headers, page, final_url=res.final_url
        )
        if page is not None
        else None
    )
    age = (
        reputation.domain_age(target.host, client=rdap_client, timeout=deadline.cap(6.0))
        if not deadline.expired()
        else {"checked": False, "reason": "time budget exhausted"}
    )
    sb = (
        reputation.safe_browsing(
            res.final_url or url, settings.safe_browsing_api_key, client=sb_client, timeout=deadline.cap(6.0)
        )
        if not deadline.expired()
        else {"checked": False, "reason": "time budget exhausted"}
    )

    uh = (
        threat.urlhaus(res.final_url or url, settings.urlhaus_auth_key, timeout=deadline.cap(6.0))
        if not deadline.expired()
        else {"checked": False, "reason": "time budget exhausted"}
    )

    f = Findings()
    if res.blocked:
        f.add(
            "blocked_hop",
            "trust",
            "medium",
            "A redirect pointed to an address that cannot be inspected",
            res.blocked,
            None,
        )
    elif not res.ok:
        f.add(
            "unreachable", "trust", "info", "The page could not be read", res.error or "unknown error", None
        )
    _trust(f, res, res.final_host or target.host, page, tls, age, sb, uh)
    for t in (technology or {}).get("items", []):
        if t.get("note"):
            f.add(
                "outdated_library",
                "security",
                "low",
                f"An old version of {t['name']} is used ({t['version']})",
                t["note"],
                {"library": t["name"], "version": t["version"], "seen_in": t["how"]},
                agent="security",
            )
    _security(f, res, page, tls)
    measurements = _performance(res, page)
    _accessibility(f, page, res.final_url)
    home_url = res.final_url or url
    for it in f.items:
        if it["category"] == "accessibility" or it["id"] in HOME_PAGE_ONLY:
            it["pages"] = [home_url]
    home_cp: CrawledPage | None = None
    if res.ok and page is not None:
        home_cp = page_from_fetch(url, res)
        if home_cp.page is None:  # an error page is still analysed as before
            home_cp.page, home_cp.is_html = page, True
    crawl_report: dict[str, Any] | None = None
    agents_run: dict[str, dict[str, Any]] = {}
    pages_table: list[dict[str, Any]] = []
    crawled: list[CrawledPage] = []
    if res.ok and page is not None and settings.safe_scan_max_pages > 1:
        crawl_deadline = Deadline(settings.safe_scan_crawl_seconds)
        assert home_cp is not None
        host_key = site_key(res.final_host)
        resume_state, restored = crawl_resume if crawl_resume else (None, None)
        wanted_pages = (len(restored or []) + settings.safe_scan_max_pages) if resume_state else settings.safe_scan_max_pages
        cr = crawl(
            home_cp,
            policy or PublicPolicy(),
            ssl_context,
            max_pages=wanted_pages,
            max_total_bytes=int(settings.safe_scan_max_held_mb * 1_000_000),
            sink=crawl_sink,
            resume=resume_state,
            restored=restored,
            stats=getattr(progress, "stats", None),
            deadline=crawl_deadline,
            timeout=settings.safe_scan_timeout_seconds,
            max_bytes=settings.safe_scan_max_body_bytes,
            workers=settings.safe_scan_workers,
            progress=(lambda d, n, u: progress("crawling", d, n, u)) if progress else None,
            should_stop=getattr(progress, "stopped", None),
        )
        stopped_early = cr.stopped_by == "stopped by you"
        crawled = cr.pages
        if progress:
            progress("checking", len(crawled), len(crawled), None)
        extra = _probes(
            res, policy, ssl_context, settings.safe_scan_timeout_seconds, crawl_deadline, host_key
        )
        # JavaScript files are no longer read for key-shaped strings: a visitor-facing scan must not collect a site's secrets (see analyze_security)
        if progress:
            progress("analysing", len(crawled), len(crawled), None)
        for cp in crawled[1:]:  # the entered page was already checked above
            if cp.page is not None:
                t = Findings()
                _accessibility(t, cp.page, cp.final_url)
                f.merge_page(t, cp.final_url)
        for cp in crawled:
            perpage.page_findings(f, cp)
        linkcheck.check_external(
            cr,
            policy or PublicPolicy(),
            ssl_context,
            settings.safe_scan_timeout_seconds,
            Deadline(1.0 if stopped_early else settings.safe_scan_external_seconds),
        )
        links_info = linkcheck.link_findings(f, cr)
        linkcheck.redirect_findings(f, crawled)
        structured_info = linkcheck.structured_findings(f, crawled)
        agents_run["security"] = analyzers.analyze_security(f, crawled, cr, extra)
        agents_run["privacy"] = analyzers.analyze_privacy(f, crawled)
        agents_run["content"] = analyzers.analyze_content(f, crawled)
        agents_run["usability"] = analyzers.analyze_usability(f, crawled, cr, extra)
        agents_run["trust"] = analyzers.analyze_scam_wording(f, crawled)
        threats_info = analyzers.analyze_threats(f, crawled)
        agents_run["trust"]["checks"] = agents_run["trust"].get("checks", []) + threats_info["checks"]
        content_rows = agents_run["content"]["pages"]
        for cp in crawled[:MAX_TABLE_ROWS]:
            c = content_rows.get(cp.final_url, {})
            pages_table.append(
                {
                    "url": cp.final_url,
                    "status": cp.status,
                    "title": cp.page.title if cp.page else None,
                    "depth": cp.depth,
                    "found_on": cp.found_on,
                    "ttfb_ms": cp.ttfb_ms,
                    "total_ms": cp.total_ms,
                    "html_kb": round(cp.html_bytes / 1024, 1),
                    "words": c.get("words"),
                    "reading_ease": c.get("score"),
                    "forms": len(cp.page.forms) if cp.page else None,
                    "text_chars": len(cp.page.text.strip()) if cp.page else 0,
                    "js_required": _needs_js(cp),
                    "ok": cp.ok,
                    "error": cp.error,
                }
            )
        ttfbs = [c.ttfb_ms for c in crawled if c.ttfb_ms]
        measurements["site"] = {
            "pages": len(crawled),
            "avg_ttfb_ms": round(sum(ttfbs) / len(ttfbs), 1) if ttfbs else None,
            "slowest_ms": max((c.total_ms or 0 for c in crawled), default=None),
            "avg_html_kb": round(sum(c.html_bytes for c in crawled) / max(1, len(crawled)) / 1024, 1),
        }
        crawl_report = {
            "coverage": coverage_counts(cr, crawled),
            "requested_pages": min(wanted_pages, HARD_MAX_PAGES),
            "segments_this_crawl": 2 if crawl_resume else 1,
            "pages_crawled": len(crawled),
            "pages_table_rows": len(pages_table),  # fewer than pages_crawled when the site is very large: the table is capped, the counts are not
            "stopped_by": cr.stopped_by or ("no more same-site pages found" if not cr.queue_left else None),
            "queue_left": cr.queue_left,
            "robots": cr.robots,
            "sitemap_urls": cr.sitemap_urls,
            "skipped": cr.skipped[:30],
            "links_checked": len([c for c in cr.link_checks if c.get("checked")]),
            "external_links_seen": cr.external_links_seen,
            "external_links": links_info,
            "structured_data": structured_info,
            "js_files_read": len(cr.secret_files),
            "errors": [
                {"url": c.url, "status": c.status, "error": c.error}
                for c in crawled
                if not c.ok or (c.status or 0) >= 400
            ][:20],
        }
    if home_cp is not None and not crawled:
        perpage.page_findings(f, home_cp)
    for it in f.items:  # a finding with no finer place still names its pages
        if not it["locations"] and it["pages"]:
            it["locations_total"] = len(it["pages"])
            it["locations"] = [
                perpage.loc(pg, "page", "This was found on this page.") for pg in it["pages"][:MAX_LOCATIONS]
            ]
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    f.items.sort(key=lambda x: (order[x["severity"]], x["category"]))
    not_checked: list[dict[str, Any]] = [
        {"check": "Visual clone detection (comparing how the page looks with a brand's)", "reason": "not implemented"},
        {
            "check": "Meaning of the text (only a keyword heuristic for scam wording is applied)",
            "reason": "no language model reads the pages in a Simple Scan",
        },
        {
            "check": "Behaviour after JavaScript runs (dynamic redirects, injected forms)",
            "reason": "no JavaScript is executed in the HTML analysis",
        },
        {
            "check": "Anything behind a login, and forms (nothing is submitted)",
            "reason": "read-only scan of public pages",
        },
        {
            "check": "Links to other websites (not requested, only counted)",
            "reason": "a scan only contacts the site you entered",
        },
    ]
    if crawl_report is None:
        not_checked.append(
            {
                "check": "Other pages of the site",
                "reason": "only the entered page was analysed"
                + ("" if res.ok else " (it could not be read)"),
            }
        )
    elif crawl_report["queue_left"]:
        not_checked.append(
            {
                "check": f"{crawl_report['queue_left']} further same-site page(s) that were found",
                "reason": f"the crawl stopped at {crawl_report['stopped_by']}",
            }
        )
    if not sb.get("checked"):
        not_checked.append({"check": "Google Safe Browsing", "reason": sb.get("reason")})
    if not uh.get("checked"):
        not_checked.append({"check": "abuse.ch URLhaus malware list", "reason": uh.get("reason")})
    if not age.get("checked"):
        not_checked.append({"check": "Domain registration age", "reason": age.get("reason")})
    if res.insecure_retry:
        not_checked.append(
            {
                "check": "Verified TLS connection",
                "reason": "the certificate did not verify, so the page was read once without verification to run the remaining checks",
            }
        )
    return {
        "report_version": REPORT_VERSION,
        "url": url,
        "final_url": res.final_url or None,
        "checked_at": datetime.now(UTC).isoformat(),
        "duration_ms": round((time.perf_counter() - t0) * 1000),
        "status": "completed" if res.ok else "unreachable",
        "error": None if res.ok else res.error,
        "page": {
            "status_code": res.status,
            "title": page.title if page else None,
            "content_type": ctype or None,
            "redirects": [{"url": h.url, "status": h.status, "location": h.location} for h in res.hops],
            "truncated": res.truncated,
            "forms": len(page.forms) if page else None,
            "external_links": page.external_links if page else None,
        },
        "tls": tls,
        "domain": age,
        "reputation": sb,
        "urlhaus": uh,
        "measurements": measurements,
        "findings": f.items,
        "summary": summarize(f.items, forced_strong=bool(sb.get("listed") or uh.get("listed"))),
        "not_checked": not_checked,
        "limitations": LIMITATIONS,
        "technology": technology,
        "crawl": crawl_report,
        "pages": pages_table,
        "agents": _agents(f.items, agents_run, crawl_report, res.ok and page is not None),
        "third_parties": ["rdap.org (the domain name is sent to look up its registration)"]
        + (["safebrowsing.googleapis.com (the URL is sent)"] if settings.safe_browsing_api_key else [])
        + (["urlhaus-api.abuse.ch (the URL is sent)"] if settings.urlhaus_auth_key else []),
    }


_LOGIN_HINT = ("login", "signin", "sign-in", "sign_in", "account/login", "auth")


def _needs_js(cp: Any) -> bool:
    """A page whose HTML carries almost no text but loads scripts: its real content is built in the browser."""
    pg = cp.page
    if pg is None or not cp.is_html:
        return False
    return len(pg.text) < 200 and (len(pg.scripts) + pg.inline_scripts) >= 2


def _auth_blocked(cp: Any) -> bool:
    if cp.status in (401, 403):
        return True
    low = (cp.final_url or "").lower()
    return cp.final_url != cp.url and any(h in low for h in _LOGIN_HINT)


def coverage_counts(cr: Any, crawled: list[Any]) -> dict:
    """Honest crawl coverage: every address the crawler saw, grouped by what happened to it.
    complete is True only when nothing was left waiting and nothing was stopped by a limit."""
    dup = sum(1 for s in cr.skipped if str(s.get("reason", "")).startswith("same content as"))
    robots = sum(1 for s in cr.skipped if s.get("reason") == "disallowed by robots.txt")
    other = len(cr.skipped) - dup - robots
    failed = sum(1 for c in crawled if not c.ok or (c.status or 0) >= 400)
    auth = sum(1 for c in crawled if _auth_blocked(c))
    js = sum(1 for c in crawled if _needs_js(c))
    read_ok = len(crawled) - failed
    discovered = len(crawled) + len(cr.skipped) + cr.queue_left
    return {
        "discovered": discovered,
        "crawled": len(crawled),
        "read_ok": read_ok,
        "failed": failed,
        "pending": cr.queue_left,
        "skipped": robots + other,
        "skipped_robots": robots,
        "skipped_other": other,
        "duplicate": dup,
        "js_required": js,
        "auth_blocked": auth,
        "percent": round(100 * len(crawled) / discovered, 1) if discovered else 0.0,
        "complete": cr.queue_left == 0 and cr.stopped_by is None and robots == 0,
        "why_not_complete": (
            None
            if cr.queue_left == 0 and cr.stopped_by is None and robots == 0
            else "; ".join(
                x
                for x in [
                    f"{cr.queue_left} found address(es) not read yet" if cr.queue_left else "",
                    f"stopped by {cr.stopped_by}" if cr.stopped_by else "",
                    f"{robots} address(es) disallowed by robots.txt" if robots else "",
                ]
                if x
            )
        ),
    }
