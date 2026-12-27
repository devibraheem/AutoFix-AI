"""A7 for code suggestions: does the suggested code really remove the finding?

A suggestion with `before` / `after` HTML is put into a small clean test page, once as it is on the real page and once as suggested, and the SAME rules
that raised the finding are run on both. A header suggestion is turned into a response header and run through the same header rules.

  verified      the rule raised the finding on `before`, no longer on `after`, and `after` raised no NEW finding
  not_fixed     the rule still raises the finding on `after` (the suggestion does not solve it)
  side_effect   the finding is gone, but `after` raises another finding that `before` did not
  not_checkable no rule can be run on a snippet of this kind (server configuration, wording, scripts, commands)

This proves the suggestion satisfies the rule on a test page. It does not prove the change works in the site's own templates, build or server; a
person still applies it and the next scan is the real confirmation."""

from __future__ import annotations

import re
from typing import Any

from app.safescan import perpage
from app.safescan.crawl import _to_crawled
from app.safescan.fetch import FetchResult
from app.safescan.scan import Findings, _accessibility

_URL = "https://fixcheck.example/"
_PAGE = (
    '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Fix check page</title>'
    '<meta name="viewport" content="width=device-width, initial-scale=1"></head>'
    "<body><header><nav><a href=\"/\">Home</a></nav></header><main><h1>Fix check</h1>{snippet}</main></body></html>"
)
_BARE = (
    '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Fix check page</title>'
    '<meta name="viewport" content="width=device-width, initial-scale=1"></head><body><h2>Section</h2><p>Fix check</p>{snippet}</body></html>'
)
_HEAD = (
    '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Fix check page</title>'
    '<meta name="viewport" content="width=device-width, initial-scale=1">{snippet}</head>'
    "<body><main><h1>Fix check</h1><p>Text</p></main></body></html>"
)
_GOOD_HEADERS = [
    ("content-type", "text/html; charset=utf-8"),
    ("strict-transport-security", "max-age=31536000; includeSubDomains"),
    ("content-security-policy", "default-src 'self'; frame-ancestors 'self'"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "strict-origin-when-cross-origin"),
]
_HEADER_NAMES = {
    "strict-transport-security",
    "content-security-policy",
    "content-security-policy-report-only",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "set-cookie",
    "permissions-policy",
    "cross-origin-opener-policy",
}
_HEADER_IDS = {
    "no_hsts",
    "weak_hsts",
    "no_csp",
    "no_clickjacking_protection",
    "no_nosniff",
    "no_referrer_policy",
    "cookie_flags",
    "cookie_flags_other_pages",
}


def _page_facts(pg: Any) -> set[str]:
    """Rules that live in the site-wide analysers but read plain facts of one parsed page."""
    ids: set[str] = set()
    if pg.blank_without_noopener:
        ids.add("blank_without_noopener")
    if pg.external_scripts_without_sri:
        ids.add("scripts_without_sri")
    if pg.blocking_scripts_in_head >= 3:
        ids.add("blocking_scripts")
    if not pg.has_main:
        ids.add("no_main_landmark")
    for fm in pg.forms:
        scheme = fm["action"].split(":", 1)[0].lower()
        if fm["has_password"] and fm["method"] == "get":
            ids.add("password_form_uses_get")
        if scheme == "http":
            ids.add("password_posts_to_http" if fm["has_password"] else "form_posts_to_http")
    return ids


def _run_rules(headers: list[tuple[str, str]], html: str, cookies: list[str] | None = None) -> set[str]:
    res = FetchResult(
        ok=True,
        start_url=_URL,
        final_url=_URL,
        final_host="fixcheck.example",
        status=200,
        headers=headers,
        cookies_set=list(cookies or []),
        body=html.encode("utf-8"),
    )
    cp = _to_crawled(_URL, res, 0, None)
    t = Findings()
    if cp.page is not None:
        _accessibility(t, cp.page, cp.final_url)
    perpage.page_findings(t, cp)
    found = {x["id"] for x in t.items}
    return found | (_page_facts(cp.page) if cp.page is not None else set())


def _result(status: str, detail: str) -> dict[str, str]:
    return {"status": status, "detail": detail}


def _closed(tag: str, fid: str) -> str:
    """The scan quotes only the START tag of an element. A test page needs a complete element."""
    m = re.match(r"\s*<\s*(\w+)", tag)
    name = (m.group(1) if m else "").lower()
    if name in ("button", "a", "script", "form", "label", "select", "textarea") and f"</{name}" not in tag.lower():
        if name == "form":
            inner = '<input type="password" name="p" aria-label="Password">' if fid.startswith("password_") else '<input name="q" aria-label="Query">'
            return tag + inner + "</form>"
        return tag + f"</{name}>"
    return tag


def check_html_fix(fid: str, before: str, after: str) -> dict[str, str]:
    """`before` / `after` are tags. Returns the verdict described in the module docstring."""
    if not before.strip().startswith("<") or not after.strip().startswith("<"):
        return _result("not_checkable", "the suggestion is not an HTML element.")
    before, after = _closed(before, fid), _closed(after, fid)
    base = [("content-type", "text/html; charset=utf-8"), *_GOOD_HEADERS[1:]]
    if fid == "blocking_scripts":  # the scanner reports it from 3 render-blocking scripts in the head
        b = _run_rules(base, _HEAD.format(snippet=before * 3))
        a = _run_rules(base, _HEAD.format(snippet=after * 3))
    else:
        b = _run_rules(base, _PAGE.format(snippet=before))
        a = _run_rules(base, _PAGE.format(snippet=after))
    if fid not in b:
        return _result(
            "not_checkable",
            "the rule does not raise this finding on the quoted line alone (it depends on the whole page or site).",
        )
    if fid in a:
        return _result("not_fixed", "the same rule still raises this finding on the suggested code.")
    new = sorted(a - b)
    if new:
        return _result("side_effect", "the finding is gone but the suggested code raises: " + ", ".join(new) + ".")
    return _result("verified", "the rule raises the finding on the current line and not on the suggested one; nothing new appears.")


def _headers_from(text: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Reads `Name: value` lines and nginx `add_header Name "value" always;` lines. Returns (headers, cookies)."""
    out: list[tuple[str, str]] = []
    cookies: list[str] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        m = re.match(r"add_header\s+([A-Za-z-]+)\s+(\"[^\"]*\"|'[^']*'|\S+?)\s*(?:always)?\s*;?\s*$", line, re.I)
        if m:
            name, value = m.group(1).lower(), m.group(2).strip("\"'")
        else:
            m = re.match(r"([A-Za-z][A-Za-z-]+)\s*:\s*(.+)$", line)
            if not m:
                continue
            name, value = m.group(1).lower(), m.group(2).strip()
        if name not in _HEADER_NAMES:
            continue
        if name == "set-cookie":
            cookies.append(value)
        out.append((name, value))
    return out, cookies


def check_header_fix(fid: str, text: str) -> dict[str, str]:
    """`text` is the suggested header line(s). The finding must disappear when the response carries them."""
    if fid not in _HEADER_IDS:
        return _result("not_checkable", "no rule can be run on this kind of snippet.")
    headers, cookies = _headers_from(text)
    if not headers:
        return _result("not_checkable", "no response header could be read from the snippet.")
    html = _PAGE.format(snippet="")
    names = {k for k, _ in headers}
    stripped = [h for h in _GOOD_HEADERS if h[0] not in names or h[0] == "content-type"]
    stripped = [h for h in stripped if h[0] == "content-type"]
    before = _run_rules(stripped, html, [] if fid != "cookie_flags" else ["session=abc; Path=/"])
    after = _run_rules([*stripped, *headers], html, cookies)
    if fid not in before:
        return _result("not_checkable", "the rule does not raise this finding on a response without the header.")
    if fid in after:
        return _result("not_fixed", "the same rule still raises this finding when the suggested header is sent.")
    new = sorted(i for i in after - before if i in _HEADER_IDS)
    if new:
        return _result("side_effect", "the finding is gone but the header raises: " + ", ".join(new) + ".")
    return _result("verified", "the rule raises the finding without the header and not with the suggested one.")


_ADD_ONLY = {"no_h1", "no_main_landmark", "no_viewport", "no_lang"}


def check_added_html(fid: str, after: str) -> dict[str, str]:
    """For a suggestion that ADDS markup to a page that lacks it: the rule must fire on a bare page and stop firing with the markup."""
    base = [("content-type", "text/html; charset=utf-8"), *_GOOD_HEADERS[1:]]
    before_ids = _run_rules(base, _BARE.format(snippet=""))
    if fid not in before_ids:
        return _result("not_checkable", "the rule does not raise this finding on a bare test page.")
    after_ids = _run_rules(base, _BARE.format(snippet=after))
    if fid in after_ids:
        return _result("not_fixed", "the same rule still raises this finding with the suggested markup added.")
    return _result("verified", "the rule raises the finding on a bare page and not once the suggested markup is added.")


def check_code_item(fid: str, item: dict[str, str]) -> dict[str, str]:
    before, after, lang = item.get("before", ""), item.get("after", ""), item.get("language", "")
    if lang == "html" and before.strip():
        return check_html_fix(fid, before, after)
    if lang == "html" and fid in _ADD_ONLY:
        return check_added_html(fid, after)
    if lang in ("header", "text", "nginx") or "add_header" in after:
        return check_header_fix(fid, after)
    return _result("not_checkable", "no rule can be run on a snippet of this kind.")


def check_advice(f: dict[str, Any], code: list[dict[str, str]]) -> list[dict[str, Any]]:
    return [{**c, "check": check_code_item(f.get("id", ""), c)} for c in code]
