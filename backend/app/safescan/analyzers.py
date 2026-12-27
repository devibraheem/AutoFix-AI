"""Analyzers ("agents") that read what the crawler collected. Each one is deterministic code over real fetched pages: no model is called, nothing is guessed, and
every finding lists the pages it was seen on. They never decide that a site is "safe"; severities are fixed rules, written next to the check."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any
from urllib.parse import urlsplit

from app.safescan.crawl import CrawledPage, CrawlResult, site_key
from app.safescan.perpage import loc

# ------------------------------------------------------------------------------------------------ shared data
STOP_EN = frozenset(
    "the of and to in is that it for with as on are this be by at or from have was but not you your we our can will all more has one about which their an if so they there what when how".split()
)
TRACKERS: dict[str, tuple[str, str]] = {
    "google-analytics.com": ("Google Analytics", "analytics"),
    "googletagmanager.com": ("Google Tag Manager", "tag manager"),
    "doubleclick.net": ("Google Ads / DoubleClick", "advertising"),
    "googlesyndication.com": ("Google AdSense", "advertising"),
    "googleadservices.com": ("Google Ads", "advertising"),
    "facebook.net": ("Meta (Facebook) Pixel/SDK", "advertising"),
    "facebook.com": ("Meta (Facebook) embeds", "social"),
    "hotjar.com": ("Hotjar", "session recording"),
    "clarity.ms": ("Microsoft Clarity", "session recording"),
    "mixpanel.com": ("Mixpanel", "analytics"),
    "segment.com": ("Segment", "analytics"),
    "segment.io": ("Segment", "analytics"),
    "ads-twitter.com": ("X (Twitter) Ads", "advertising"),
    "analytics.tiktok.com": ("TikTok Pixel", "advertising"),
    "snap.licdn.com": ("LinkedIn Insight", "advertising"),
    "px.ads.linkedin.com": ("LinkedIn Insight", "advertising"),
    "amplitude.com": ("Amplitude", "analytics"),
    "fullstory.com": ("FullStory", "session recording"),
    "criteo.com": ("Criteo", "advertising"),
    "taboola.com": ("Taboola", "advertising"),
    "outbrain.com": ("Outbrain", "advertising"),
    "adsrvr.org": ("The Trade Desk", "advertising"),
    "hs-scripts.com": ("HubSpot", "marketing"),
    "hubspot.com": ("HubSpot", "marketing"),
    "intercom.io": ("Intercom", "chat"),
    "newrelic.com": ("New Relic", "monitoring"),
    "sentry.io": ("Sentry", "monitoring"),
    "pinterest.com": ("Pinterest tag", "advertising"),
    "mc.yandex.ru": ("Yandex Metrica", "analytics"),
}
TRACKING_COOKIES = re.compile(
    r"^(_ga|_gid|_gat|_gcl_|_fbp|_fbc|fr$|IDE$|_hj|_clck|_clsk|__utm|ajs_|mp_|_pin_|_ttp|_uet|MUID)", re.I
)
SCAM_PHRASES: dict[str, list[str]] = {
    "urgency": [r"act now", r"limited time only", r"offer expires", r"last chance", r"only \d+ left"],
    "account_threat": [
        r"your account (?:has been|will be) (?:suspended|locked|closed)",
        r"verify your account",
        r"confirm your identity",
        r"unusual activity",
    ],
    "prize": [
        r"you(?:'ve| have) won",
        r"congratulations[!,. ]+you",
        r"claim your (?:prize|reward|gift)",
        r"free gift card",
    ],
    "money": [
        r"double your (?:money|bitcoin|crypto)",
        r"guaranteed (?:profit|returns?)",
        r"risk[- ]free investment",
        r"send (?:bitcoin|crypto|btc)",
    ],
    "payment_method": [
        r"pay (?:with|using|by) (?:gift ?cards?|western union|moneygram)",
        r"wire transfer only",
    ],
}


def _words(text: str) -> list[str]:
    return re.findall(r"[A-Za-z][A-Za-z'’-]*", text)


def _syllables(w: str) -> int:
    w = w.lower().strip("'’-")
    if len(w) <= 3:
        return 1
    w = re.sub(r"(?:es|ed|e)$", "", w) or w
    return max(1, len(re.findall(r"[aeiouy]+", w)))


def readability(text: str, lang: str | None) -> dict[str, Any]:
    """Flesch Reading Ease for English text. It is an English-only formula: for any other language the score is NOT computed."""
    words = _words(text)
    n = len(words)
    sample = [w.lower() for w in words[:400]]
    en_ratio = (sum(1 for w in sample if w in STOP_EN) / len(sample)) if sample else 0.0
    is_en = (lang or "").lower().startswith("en") or (not lang and en_ratio > 0.18)
    out: dict[str, Any] = {"words": n, "language": (lang or "").lower() or ("en?" if is_en else "unknown")}
    if n < 60 or not is_en:
        out.update(
            score=None,
            reason="fewer than 60 words"
            if n < 60
            else "readability formula is English-only; this page does not look English",
        )
        return out
    sentences = [s for s in re.split(r"(?<=[.!?])\s+", " ".join(text.split())) if len(_words(s)) >= 3]
    ns = max(1, len(sentences))
    syl = sum(_syllables(w) for w in words)
    asl, asw = n / ns, syl / n
    raw = round(206.835 - 1.015 * asl - 84.6 * asw, 1)
    score = raw
    score = max(0.0, min(100.0, score))
    label = (
        "very easy"
        if score >= 80
        else "easy"
        if score >= 70
        else "fairly easy"
        if score >= 60
        else "standard"
        if score >= 50
        else "fairly difficult"
        if score >= 30
        else "very difficult"
    )
    out.update(score=score, raw_score=raw, avg_sentence_words=round(asl, 1), sentences=ns, label=label)
    return out


def _ev(items: list[Any], n: int = 12) -> list[Any]:
    return items[:n]


class Add:
    """Adds a finding with the agent that produced it and the pages it was seen on."""

    def __init__(self, f: Any, agent: str) -> None:
        self.f, self.agent = f, agent

    def __call__(
        self,
        fid: str,
        category: str,
        sev: str,
        title: str,
        detail: str,
        evidence: Any = None,
        pages: list[str] | None = None,
        locations: list[dict[str, Any]] | None = None,
    ) -> None:
        self.f.add(
            fid,
            category,
            sev,
            title,
            detail,
            evidence,
            agent=self.agent,
            pages=pages or [],
            locations=locations,
        )


def _html_pages(pages: list[CrawledPage]) -> list[CrawledPage]:
    return [p for p in pages if p.is_html and p.page is not None]


def _text(p: CrawledPage) -> str:
    return p.page.text if p.page else ""


# ------------------------------------------------------------------------------------------------ security (site wide)
def analyze_security(
    f: Any, pages: list[CrawledPage], cr: CrawlResult, extra: dict[str, Any]
) -> dict[str, Any]:
    add = Add(f, "security")
    hp = _html_pages(pages)
    https_pages = [p for p in hp if urlsplit(p.final_url).scheme == "https"]
    home = pages[0]
    for key, label, fid in (
        ("content-security-policy", "Content-Security-Policy", "csp_inconsistent"),
        ("strict-transport-security", "Strict-Transport-Security", "hsts_inconsistent"),
    ):
        pool = https_pages if key == "strict-transport-security" else hp
        have = [p for p in pool if p.headers.get(key)]
        miss = [p for p in pool if not p.headers.get(key)]
        if have and miss:
            add(
                fid,
                "security",
                "low",
                f"{label} is set on some pages but not on {len(miss)} of {len(pool)}",
                "A header that is only on some pages protects only those pages.",
                None,
                [p.final_url for p in miss],
            )
    seen_home = {c.split("=", 1)[0].strip() for c in home.cookies_set}
    other: list[dict[str, Any]] = []
    for p in pages[1:]:
        for raw in p.cookies_set:
            name = raw.split("=", 1)[0].strip()
            if name in seen_home or name in {o["cookie"] for o in other}:
                continue
            flags = {x.split("=", 1)[0].strip().lower() for x in raw.split(";")[1:]}
            secure_ok = "secure" in flags or urlsplit(p.final_url).scheme != "https"
            lacking = [
                x
                for x, ok in (
                    ("Secure", secure_ok),
                    ("HttpOnly", "httponly" in flags),
                    ("SameSite", "samesite" in flags),
                )
                if not ok
            ]
            if lacking:
                other.append({"cookie": name, "missing": lacking, "page": p.final_url})
    if other:
        add(
            "cookie_flags_other_pages",
            "security",
            "low",
            f"{len(other)} cookie(s) set by other pages lack recommended flags",
            "Cookies set after the first page also need Secure, HttpOnly and SameSite.",
            _ev(other),
            [o["page"] for o in other],
        )
    for p in hp:
        pg = p.page
        assert pg is not None
        https = urlsplit(p.final_url).scheme == "https"
        form_spots = [x for x in pg.spots if x["kind"] == "form"]
        pw_spots = [x for x in pg.spots if x["kind"] == "password_field"]

        def form_loc(
            fm: dict[str, Any], what: str, _p: Any = p, _fs: list[dict[str, Any]] = form_spots
        ) -> list[dict[str, Any]]:
            sp = next((x for x in _fs if x["url"] == fm["action"][:200]), None) or (_fs[0] if _fs else None)
            return (
                [
                    loc(
                        _p.final_url,
                        "element",
                        what,
                        line=sp["line"],
                        snippet=sp["tag"],
                        selector=sp["selector"],
                        url=fm["action"],
                    )
                ]
                if sp
                else [loc(_p.final_url, "page", what)]
            )

        for fm in pg.forms:
            a = urlsplit(fm["action"])
            if fm["has_password"] and fm["method"] == "get":
                add(
                    "password_form_uses_get",
                    "security",
                    "high",
                    "A password form sends the password in the address (GET)",
                    "Passwords sent with GET end up in browser history, server logs and referrers.",
                    {"action": fm["action"]},
                    [p.final_url],
                    form_loc(fm, "A form with a password box that sends it as part of the web address."),
                )
            if https and a.scheme == "http" and not fm["has_password"]:
                add(
                    "form_posts_to_http",
                    "security",
                    "medium",
                    "A form on an https page submits over http",
                    "The data typed into it would travel unencrypted.",
                    {"action": fm["action"]},
                    [p.final_url],
                    form_loc(
                        fm,
                        f"A form on this secure page sends what is typed to {fm['action'][:80]} (not encrypted).",
                    ),
                )
            if p is not home and fm["has_password"]:
                if not https:
                    add(
                        "password_on_http",
                        "trust",
                        "high",
                        "A password field is on a page that is not encrypted",
                        "Passwords typed here are sent in clear text.",
                        {"page": p.final_url},
                        [p.final_url],
                        [
                            loc(
                                p.final_url,
                                "element",
                                "A password box on a page that is not encrypted.",
                                line=s_["line"],
                                snippet=s_["tag"],
                                selector=s_["selector"],
                            )
                            for s_ in pw_spots[:3]
                        ],
                    )
                elif a.scheme == "http":
                    add(
                        "password_posts_to_http",
                        "trust",
                        "high",
                        "A password form submits over http",
                        "The password would be sent unencrypted.",
                        {"action": fm["action"]},
                        [p.final_url],
                        form_loc(fm, "A form with a password box that sends it over http (not encrypted)."),
                    )
        for fr in [x for x in pg.spots if x["kind"] == "iframe" and x.get("hidden")]:
            add(
                "hidden_iframe_page",
                "security",
                "info",
                "Hidden frames on the site",
                "Invisible frames can load content the visitor cannot see. They are common on legitimate sites (analytics, consent), so this alone means little.",
                None,
                [p.final_url],
                [
                    loc(
                        p.final_url,
                        "element",
                        f"A hidden frame loads {fr['url'] or 'nothing'}",
                        line=fr["line"],
                        snippet=fr["tag"],
                        selector=fr["selector"],
                        url=fr["url"],
                    )
                ],
            )
    blank = [p.final_url for p in hp if p.page and p.page.blank_without_noopener]
    if blank:
        n = sum(p.page.blank_without_noopener for p in hp if p.page)
        add(
            "blank_without_noopener",
            "security",
            "info",
            "Links to other sites open a new tab without rel=noopener",
            "Modern browsers already isolate these, so the risk is low; older ones let the new page control this one.",
            {"links": n},
            blank,
            [
                loc(
                    p.final_url,
                    "element",
                    f"A link to another site opens a new tab without rel=noopener: {x['url']}",
                    line=x["line"],
                    snippet=x["tag"],
                    selector=x["selector"],
                    url=x["url"],
                )
                for p in hp
                if p.page
                for x in p.page.spots
                if x["kind"] == "blank_link"
            ],
        )
    sri = [(u, p.final_url) for p in hp if p.page for u in p.page.external_scripts_without_sri]
    if sri:
        add(
            "scripts_without_sri",
            "security",
            "low",
            f"{len({u for u, _ in sri})} third-party script(s) load without Subresource Integrity",
            "If the other site is compromised, its script runs on this page unchecked. SRI pins the exact file.",
            _ev(sorted({u for u, _ in sri})),
            sorted({pg for _, pg in sri}),
            [
                loc(
                    p.final_url,
                    "element",
                    f"This page loads a script from another site with no integrity check: {x['url']}",
                    line=x["line"],
                    snippet=x["tag"],
                    selector=x["selector"],
                    url=x["url"],
                )
                for p in hp
                if p.page
                for x in p.page.spots
                if x["kind"] == "script_no_sri"
            ],
        )
    _visitor_data(add, hp)
    r = extra.get("http_redirect")
    if r and r["checked"] and not r["redirects_to_https"]:
        add(
            "http_not_redirected",
            "security",
            "medium",
            "The plain http version of the site does not redirect to https",
            "A visitor who types the address without https stays unencrypted.",
            r,
            [],
        )
    st = extra.get("security_txt")
    if st is not None and not st["found"]:
        add(
            "no_security_txt",
            "security",
            "info",
            "No security.txt",
            "A /.well-known/security.txt tells researchers how to report a vulnerability (RFC 9116).",
            None,
            [],
        )
    return {
        "checks": [
            "security headers consistency across pages",
            "cookie flags",
            "forms (GET passwords, http posts)",
            "third-party scripts without SRI",
            "what visitor data the forms ask for, and whether it is sent safely",
            "http to https redirect",
            "security.txt",
        ],
        "js_files_read": 0,
    }


# ------------------------------------------------------------------------------------------------ visitor data (what the site asks for, and how safely)
SENSITIVE_RULES: list[tuple[str, str, str]] = [
    ("payment card", r"card.?(number|no)|cc-?(number|num|csc|exp)|cardnumber|cvv|cvc|credit.?card|security.?code", "high"),
    ("bank account", r"iban|routing.?number|account.?number|sort.?code|bsb", "high"),
    ("government or national ID", r"ssn|social.?security|national.?id|passport|nric|aadhaar|cnic|tax.?(id|file)|driver.?licen", "high"),
    ("date of birth", r"dob|birth.?(date|day)|date.?of.?birth|bday", "mid"),
    ("home address", r"street|address|postcode|postal|zip.?code", "mid"),
    ("phone number", r"phone|mobile|tel", "low"),
    ("email address", r"e-?mail", "low"),
]
_HIGH = {"payment card", "bank account", "government or national ID"}


def _asks_for(fm: dict[str, Any]) -> list[str]:
    """What one form asks the visitor for, from the field types, names, autocomplete hints and placeholders."""
    types = set(fm.get("input_types") or [])
    text = " ".join(fm.get("input_hints") or [])
    kinds: list[str] = []
    if fm.get("has_password") or "password" in types:
        kinds.append("password")
    for label, pat, _w in SENSITIVE_RULES:
        if re.search(pat, text) or (label == "phone number" and "tel" in types) or (label == "email address" and "email" in types):
            kinds.append(label)
    return kinds


def _visitor_data(add: Add, hp: list[CrawledPage]) -> None:
    """The visitor's point of view: does this site collect personal or sensitive information, and does it send it safely?
    It reads only the forms of public pages (field kinds, never values) and never looks for anything the site keeps private."""
    asked: dict[str, set[str]] = defaultdict(set)  # kind -> pages
    unsafe: list[tuple[CrawledPage, dict[str, Any], list[str], str]] = []
    other_site: list[tuple[CrawledPage, dict[str, Any], list[str]]] = []
    for p in hp:
        pg = p.page
        if pg is None:
            continue
        https = urlsplit(p.final_url).scheme == "https"
        for fm in pg.forms:
            kinds = _asks_for(fm)
            if not kinds:
                continue
            for k in kinds:
                asked[k].add(p.final_url)
            sens = [k for k in kinds if k in _HIGH or k in ("password", "date of birth")]
            act = urlsplit(fm["action"])
            if sens and (not https or act.scheme == "http"):
                unsafe.append((p, fm, sens, "the page or the form address is not encrypted (http)"))
            elif sens and fm.get("method") == "get" and "password" not in sens:
                unsafe.append((p, fm, sens, "the form puts what is typed into the web address (GET), which is kept in history and logs"))
            elif sens and act.hostname and site_key(act.hostname) != site_key(urlsplit(p.final_url).hostname or ""):
                other_site.append((p, fm, sens))
    if asked:
        order = [lab for lab, *_ in SENSITIVE_RULES]
        order.insert(0, "password")
        kinds_sorted = sorted(asked, key=lambda k: order.index(k) if k in order else 99)
        add(
            "collects_visitor_data",
            "privacy",
            "info",
            "This site asks visitors for: " + ", ".join(kinds_sorted),
            "Found in the forms of the pages read (only the kind of field is looked at, nothing is typed or sent). Asking for these is normal for many sites, "
            "but only type them where you trust the site. The findings below say whether they are sent safely.",
            _ev([{"asks_for": k, "pages": len(v)} for k, v in sorted(asked.items())]),
            sorted({u for v in asked.values() for u in v}),
            [loc(u, "page", f"A form on this page asks for: {k}.") for k, v in sorted(asked.items()) for u in sorted(v)[:3]],
        )
    if unsafe:
        add(
            "sensitive_data_unsafe_transport",
            "security",
            "high",
            f"{len(unsafe)} form(s) ask for sensitive data but do not send it safely",
            "These forms ask for " + ", ".join(sorted({k for _p, _f, ks, _w in unsafe for k in ks})) + " and the data is not protected on its way: " + unsafe[0][3] + ". Do not type sensitive information here.",
            _ev([{"page": p.final_url, "asks_for": ks, "action": fm["action"][:200], "why": why} for p, fm, ks, why in unsafe]),
            sorted({p.final_url for p, *_ in unsafe}),
            [loc(p.final_url, "page", f"A form asking for {', '.join(ks)}: {why}.", url=fm["action"][:200]) for p, fm, ks, why in unsafe],
        )
    if other_site:
        hosts = sorted({urlsplit(fm["action"]).hostname or "" for _p, fm, _k in other_site})
        add(
            "sensitive_form_other_site",
            "privacy",
            "low",
            f"A form that asks for sensitive data sends it to another website ({', '.join(hosts[:3])})",
            "This is normal when the other site is a payment or login provider you recognise. If you do not recognise it, do not enter the data.",
            _ev([{"page": p.final_url, "asks_for": ks, "sent_to": fm["action"][:200]} for p, fm, ks in other_site]),
            sorted({p.final_url for p, *_ in other_site}),
            [loc(p.final_url, "page", f"A form asking for {', '.join(ks)} sends it to {fm['action'][:80]}.", url=fm["action"][:200]) for p, fm, ks in other_site],
        )


# ------------------------------------------------------------------------------------------------ privacy and data
def analyze_privacy(f: Any, pages: list[CrawledPage]) -> dict[str, Any]:
    add = Add(f, "privacy")
    hp = _html_pages(pages)
    found: dict[str, dict[str, Any]] = {}
    third: set[str] = set()
    for p in hp:
        pg = p.page
        assert pg is not None
        for h in pg.resource_hosts:
            third.add(site_key(h))
            for dom, (name, kind) in TRACKERS.items():
                if h == dom or h.endswith("." + dom):
                    found.setdefault(name, {"service": name, "kind": kind, "host": h, "pages": []})[
                        "pages"
                    ].append(p.final_url)
    anchors = [(u.lower(), t.lower()) for p in hp if p.page for u, t in p.page.anchors]
    has_policy = any(
        re.search(r"privacy|datenschutz|confidentialit|privacidad|cookie-?policy", u + " " + t)
        for u, t in anchors
    )
    text_all = " ".join(_text(p) for p in hp).lower()
    banner = "cookie" in text_all and bool(re.search(r"accept|consent|agree|got it|allow all", text_all))
    forms = [(p, fm) for p in hp if p.page for fm in p.page.forms]
    personal = [(p, fm) for p, fm in forms if set(fm["input_types"]) & {"email", "tel", "password"}]
    if found:
        kinds = sorted({v["kind"] for v in found.values()})
        sev = "low" if (not has_policy or not banner) else "info"
        note = (
            "No privacy-policy link and/or no cookie notice was found, which is a concern where consent is required."
            if sev == "low"
            else "A privacy link and a cookie notice were found."
        )
        add(
            "trackers_present",
            "privacy",
            sev,
            f"{len(found)} known tracking or advertising service(s) load on this site",
            f"Detected from the hosts of scripts, frames and images ({', '.join(kinds)}). Visitors are shared with these companies. {note}",
            _ev(
                [
                    {"service": v["service"], "kind": v["kind"], "pages": len(set(v["pages"]))}
                    for v in found.values()
                ]
            ),
            sorted({u for v in found.values() for u in v["pages"]}),
        )
    others = sorted(third - {site_key(v["host"]) for v in found.values()})
    if len(others) >= 6:
        add(
            "many_third_parties",
            "privacy",
            "info",
            f"Content is loaded from {len(others)} other domains",
            "Every outside domain can see that a visitor opened these pages.",
            _ev(others, 20),
            [],
        )
    tcookies = sorted(
        {
            c.split("=", 1)[0].strip()
            for p in pages
            for c in p.cookies_set
            if TRACKING_COOKIES.match(c.split("=", 1)[0].strip())
        }
    )
    if tcookies:
        add(
            "tracking_cookies_on_first_response",
            "privacy",
            "medium",
            f"{len(tcookies)} tracking-style cookie(s) are set by the server before any consent",
            "These cookie names are commonly used for analytics or advertising. Setting them before the visitor agrees is a problem under GDPR/ePrivacy.",
            tcookies,
            [],
        )
    if personal and not has_policy:
        add(
            "no_privacy_policy",
            "privacy",
            "medium",
            "The site collects personal data but no privacy-policy link was found",
            "Forms with email, phone or password fields were found, and no link mentioning 'privacy' on the crawled pages.",
            {"forms": len(personal)},
            sorted({p.final_url for p, _ in personal}),
        )
    elif not has_policy:
        add(
            "no_privacy_policy",
            "privacy",
            "info",
            "No privacy-policy link found on the crawled pages",
            "Only pages that were crawled were searched.",
            None,
            [],
        )
    if found and not banner:
        add(
            "no_cookie_notice",
            "privacy",
            "low",
            "Trackers are present but no cookie notice text was found",
            "Consent banners often load with JavaScript, which this scan does not run, so this can be a false alarm.",
            None,
            [],
        )
    http_personal = [
        p for p, fm in personal if urlsplit(p.final_url).scheme != "https" and not fm["has_password"]
    ]
    if http_personal:
        add(
            "personal_data_over_http",
            "privacy",
            "medium",
            "A form that asks for personal data is on an unencrypted page",
            "Email or phone numbers typed here travel in clear text.",
            None,
            sorted({p.final_url for p in http_personal}),
        )
    if personal:
        add(
            "personal_data_forms",
            "privacy",
            "info",
            f"{len(personal)} form(s) collect personal data (email, phone or password)",
            "Context for the privacy review: these are the places where visitor data enters the site.",
            _ev([{"page": p.final_url, "fields": sorted(set(fm["input_types"]))} for p, fm in personal]),
            sorted({p.final_url for p, _ in personal}),
        )
    emails = sorted(
        {
            e.lower()
            for e in re.findall(
                r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", " ".join(_text(p) for p in hp)
            )
        }
    )
    if emails:
        add(
            "emails_in_text",
            "privacy",
            "info",
            f"{len(emails)} email address(es) are written in plain text on the pages",
            "Plain-text addresses are collected by spam bots.",
            _ev(emails),
            [],
        )
    return {
        "checks": [
            "tracker and advertising hosts",
            "third-party domains",
            "tracking cookies before consent",
            "privacy-policy link",
            "cookie notice text",
            "forms that collect personal data",
            "forms over http",
            "emails in plain text",
        ],
        "trackers": [
            {"service": v["service"], "kind": v["kind"], "pages": len(set(v["pages"]))}
            for v in found.values()
        ],
        "has_privacy_link": has_policy,
        "cookie_notice_text": banner,
        "third_party_domains": len(third),
    }


# ------------------------------------------------------------------------------------------------ content and readability
def analyze_content(f: Any, pages: list[CrawledPage]) -> dict[str, Any]:
    add = Add(f, "content")
    hp = _html_pages(pages)
    rows: dict[str, dict[str, Any]] = {}
    for p in hp:
        assert p.page is not None
        rows[p.final_url] = readability(p.page.text, p.page.lang)
    thin = [u for u, r in rows.items() if r["words"] < 120]
    hard = [
        u for u, r in rows.items() if r.get("score") is not None and r["score"] < 30 and r["words"] >= 150
    ]
    longs = [
        u
        for u, r in rows.items()
        if r.get("avg_sentence_words") and r["avg_sentence_words"] > 28 and r["words"] >= 150
    ]
    if thin:
        add(
            "thin_content",
            "content",
            "low" if len(thin) * 2 >= len(rows) else "info",
            f"{len(thin)} of {len(rows)} page(s) have very little text (under 120 words)",
            "Pages with almost no text give visitors and search engines little to go on. Pages that are mostly images, apps or forms are normal exceptions.",
            None,
            thin,
        )
    if hard:
        add(
            "hard_to_read",
            "content",
            "low",
            f"{len(hard)} page(s) are very difficult to read (Flesch score under 30)",
            "The Flesch Reading Ease formula (English text only) counts sentence length and syllables. Specialist or legal writing scores low legitimately; for general audiences aim for 50 or more.",
            _ev([{"page": u, "score": rows[u]["score"]} for u in hard]),
            hard,
        )
    if longs:
        add(
            "long_sentences",
            "content",
            "low",
            f"{len(longs)} page(s) average more than 28 words per sentence",
            "Long sentences are harder to scan and read on small screens.",
            _ev([{"page": u, "avg_words": rows[u]["avg_sentence_words"]} for u in longs]),
            longs,
        )
    no_desc = [p.final_url for p in hp if p.page and not p.page.meta_description]
    if no_desc:
        add(
            "no_meta_description",
            "content",
            "low",
            f"{len(no_desc)} of {len(hp)} page(s) have no meta description",
            "The description is the text search engines usually show under the title.",
            None,
            no_desc,
        )
    titles: dict[str, list[str]] = defaultdict(list)
    for p in hp:
        if p.page and p.page.title:
            titles[p.page.title.lower()].append(p.final_url)
    dup = {t: u for t, u in titles.items() if len(u) > 1}
    if dup:
        add(
            "duplicate_titles",
            "content",
            "low",
            f"{sum(len(u) for u in dup.values())} pages share {len(dup)} duplicate title(s)",
            "Each page should have its own title so tabs, bookmarks and search results are distinguishable.",
            _ev([{"title": t, "pages": len(u)} for t, u in dup.items()]),
            sorted({x for u in dup.values() for x in u}),
        )
    odd: list[dict[str, Any]] = [
        {"page": p.final_url, "title": p.page.title, "length": len(p.page.title)}
        for p in hp
        if p.page and p.page.title and (len(p.page.title) > 70 or len(p.page.title) < 10)
    ]
    if odd:
        add(
            "title_length",
            "content",
            "info",
            f"{len(odd)} page title(s) are very short or longer than 70 characters",
            "Long titles are cut off in search results; very short ones say little.",
            _ev(odd),
            [o["page"] for o in odd],
        )
    ph = []
    for p in hp:
        m = re.search(r"lorem ipsum|\{\{[^}]{1,60}\}\}|\[object Object\]|%\{[a-z_]+\}", _text(p), re.I)
        if m:
            ph.append({"page": p.final_url, "text": m.group(0)[:60]})
    if ph:
        add(
            "placeholder_text",
            "content",
            "medium",
            f"{len(ph)} page(s) show placeholder or unrendered template text",
            "Text such as 'Lorem ipsum' or '{{ name }}' reached visitors, which means unfinished content or a broken template.",
            _ev(ph),
            [x["page"] for x in ph],
        )
    multi = [p.final_url for p in hp if p.page and p.page.h1_count > 1]
    if multi:
        add(
            "multiple_h1",
            "content",
            "info",
            f"{len(multi)} page(s) have more than one main heading (h1)",
            "HTML5 allows it, but one clear main heading per page is easier to scan.",
            None,
            multi,
        )
    scores = [r["score"] for r in rows.values() if r.get("score") is not None]
    return {
        "checks": [
            "text length",
            "Flesch reading ease (English only)",
            "sentence length",
            "meta description",
            "duplicate and odd page titles",
            "placeholder text",
            "heading use",
        ],
        "average_reading_ease": round(sum(scores) / len(scores), 1) if scores else None,
        "pages_scored": len(scores),
        "pages": rows,
    }


# ------------------------------------------------------------------------------------------------ usability
def analyze_usability(
    f: Any, pages: list[CrawledPage], cr: CrawlResult, extra: dict[str, Any]
) -> dict[str, Any]:
    add = Add(f, "usability")
    hp = _html_pages(pages)
    home = pages[0]
    broken = [
        c for c in cr.link_checks if c.get("checked") and ((c.get("status") or 0) >= 400 or c.get("error"))
    ]
    if broken:
        add(
            "broken_links",
            "usability",
            "medium" if len(broken) >= 3 else "low",
            f"{len(broken)} link(s) on this site lead to an error",
            "Links that the site itself shows go to pages that fail. Checked with a single GET each.",
            _ev(
                [
                    {
                        "url": b["url"],
                        "status": b.get("status"),
                        "error": b.get("error"),
                        "found_on": b.get("found_on"),
                    }
                    for b in broken
                ],
                20,
            ),
            sorted({b["found_on"] for b in broken if b.get("found_on") and b["found_on"] != "sitemap.xml"}),
            locations=[
                {
                    "page": b["found_on"],
                    "kind": "element",
                    "what": f"This link goes to {b['url']}, which "
                    + (f"returned HTTP {b['status']}." if b.get("status") else f"failed: {b.get('error')}."),
                    "line": None,
                    "snippet": None,
                    "selector": f'a[href*="{urlsplit(b["url"]).path}"]'
                    if urlsplit(b["url"]).path and '"' not in b["url"]
                    else None,
                    "url": b["url"],
                }
                for b in broken
                if b.get("found_on") and b["found_on"] != "sitemap.xml"
            ],
        )
    slow = [p.final_url for p in pages if p.ok and p.total_ms and p.total_ms > 4000]
    if slow:
        add(
            "slow_pages",
            "performance",
            "medium",
            f"{len(slow)} page(s) took more than 4 seconds to download",
            "Measured from our server's location, HTML only.",
            None,
            slow,
        )
    nf = extra.get("not_found")
    if nf and nf.get("checked"):
        if nf["status"] == 200:
            add(
                "soft_404",
                "usability",
                "low",
                "A page that does not exist answers 200 OK instead of 404",
                "Missing pages that look normal confuse visitors and search engines.",
                {"probe": nf["url"], "status": nf["status"]},
                [],
            )
        elif nf["status"] in (404, 410) and nf.get("words", 0) < 15:
            add(
                "bare_404_page",
                "usability",
                "info",
                "The page shown for missing addresses has almost no text",
                "A helpful 404 page links back to the home page or search.",
                {"probe": nf["url"], "words": nf.get("words")},
                [],
            )
    hpage = home.page
    if hpage is not None:
        if not hpage.has_nav and len(set(hpage.hrefs)) < 5:
            add(
                "no_navigation",
                "usability",
                "low",
                "The home page has no navigation element and very few links",
                "Visitors may not find the rest of the site.",
                None,
                [home.final_url],
            )
        if not hpage.has_favicon:
            add(
                "no_favicon",
                "usability",
                "info",
                "No favicon is declared",
                "Tabs and bookmarks show a blank icon.",
                None,
                [home.final_url],
            )
    anchors = [(u.lower(), t.lower()) for p in hp if p.page for u, t in p.page.anchors]
    has_contact = any(
        re.search(r"contact|support|help|about|impressum", u + " " + t) for u, t in anchors
    ) or any(p.page and (p.page.mailto or p.page.tel) for p in hp)
    if hp and not has_contact:
        add(
            "no_contact_info",
            "usability",
            "low",
            "No contact, support or about link was found",
            "Visitors who need help have no obvious way to reach the owner. Real businesses almost always publish one.",
            None,
            [],
        )
    if len(hp) >= 3:
        no_nav = [p.final_url for p in hp if p.page and not p.page.has_nav]
        if no_nav and len(no_nav) < len(hp):
            add(
                "inconsistent_navigation",
                "usability",
                "low",
                f"{len(no_nav)} page(s) have no navigation element while others do",
                "Navigation that changes from page to page makes the site harder to learn.",
                None,
                no_nav,
            )
        if not any(p.page and p.page.has_skip_link for p in hp):
            add(
                "no_skip_link",
                "usability",
                "info",
                "No 'skip to content' link was found",
                "Keyboard users must tab through the whole menu on every page.",
                None,
                [],
            )
        if not any(p.page and p.page.has_main for p in hp):
            add(
                "no_main_landmark",
                "usability",
                "info",
                "No <main> region was found on the crawled pages",
                "A main landmark lets assistive technology jump to the content.",
                None,
                [],
            )
    if cr.queue_left > 20 and not any(p.page and p.page.has_search for p in hp):
        add(
            "no_search",
            "usability",
            "info",
            "A large site without a search box",
            f"{cr.queue_left} further pages were found but no search field.",
            None,
            [],
        )
    redirected = [p.final_url for p in pages[1:] if p.redirects >= 2]
    if redirected:
        add(
            "redirect_chains",
            "usability",
            "low",
            f"{len(redirected)} internal page(s) are reached through 2 or more redirects",
            "Each redirect adds a delay.",
            None,
            redirected,
        )
    return {
        "checks": [
            "broken internal links",
            "slow pages",
            "404 behaviour",
            "navigation and landmarks",
            "contact / about links",
            "favicon",
            "search",
        ],
        "links_checked": len([c for c in cr.link_checks if c.get("checked")]),
        "broken": len(broken),
    }


# ------------------------------------------------------------------------------------------------ trust: page wording
def analyze_scam_wording(f: Any, pages: list[CrawledPage]) -> dict[str, Any]:
    add = Add(f, "trust")
    hits: dict[str, list[str]] = {}
    where: set[str] = set()
    for p in _html_pages(pages):
        t = _text(p).lower()
        for cat, rxs in SCAM_PHRASES.items():
            for rx in rxs:
                m = re.search(rx, t)
                if m:
                    hits.setdefault(cat, []).append(m.group(0)[:50])
                    where.add(p.final_url)
    n = len(hits)
    if n >= 2:
        add(
            "scam_wording",
            "trust",
            "medium" if n >= 4 else "low",
            f"The text uses wording typical of scams ({n} kinds)",
            "Phrases of these kinds were found: "
            + ", ".join(sorted(hits))
            + ". Honest marketing also uses urgency words, so this is a weak signal that only counts when several kinds appear together.",
            {k: sorted(set(v))[:4] for k, v in hits.items()},
            sorted(where),
        )
    return {"checks": ["scam-style wording (5 families of phrases)"], "families_found": sorted(hits)}


# ------------------------------------------------------------------------------------------------ trust: script traits and .onion links
_SCRIPT_TITLES = {
    "crypto_miner_script": ("A script matches a known in-browser crypto-mining library", "Such scripts use the visitor's processor to mine coins. Seen here as a name or code match; nothing was run."),
    "keystroke_exfil_pattern": ("A script listens to key presses and also sends data out", "Keystroke theft (a keylogger) works like this, but so do search suggestions and shortcuts. The data actually sent was not inspected."),
    "obfuscated_script": ("A script is written to be hard to read", "Techniques like packed eval or long escaped strings hide what code does. Some licensing and anti-copy code uses them honestly."),
}


def analyze_threats(f: Any, pages: list[CrawledPage]) -> dict[str, Any]:
    """Static script traits (miner, key-press + send, obfuscation) and `.onion` links, per page. Warning signs only; no script is executed."""
    from app.safescan import threat

    add = Add(f, "trust")
    by_id: dict[str, dict[str, Any]] = {}
    onions: dict[str, set[str]] = defaultdict(set)
    for p in _html_pages(pages):
        pg = p.page
        assert pg is not None
        for s in threat.script_signals(pg.inline_script_text, pg.scripts):
            slot = by_id.setdefault(s["id"], {"sev": s["severity"], "pages": [], "evidence": s["evidence"]})
            slot["pages"].append(p.final_url)
        for o in threat.onion_links(pg.hrefs, pg.text):
            onions[o].add(p.final_url)
    for fid, slot in by_id.items():
        title, detail = _SCRIPT_TITLES[fid]
        add(fid, "trust", slot["sev"], title, detail, slot["evidence"], sorted(set(slot["pages"])))
    if onions:
        add(
            "onion_link",
            "trust",
            "low",
            f"The page links to {len(onions)} Tor hidden-service (.onion) address(es)",
            "A .onion link can only be opened through the Tor network. It is legal and used by some news and privacy services, so this alone proves nothing; it is a reason to look at where the link goes before clicking.",
            {"addresses": sorted(onions)[:5]},
            sorted({u for s in onions.values() for u in s}),
        )
    return {
        "checks": ["known mining scripts", "key-press listener that sends data", "script obfuscation techniques", ".onion links"],
        "signals_found": sorted(by_id) + (["onion_link"] if onions else []),
    }
