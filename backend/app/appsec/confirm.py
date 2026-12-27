"""Independent confirmation of passive findings.

"Confirmed" in A3 has ONE meaning: the same configuration/exposure observation was reproduced by A3's OWN code (a fresh GET through the
scope proxy, no ZAP, no cookies), twice, on the same URL. It does NOT mean that an exploit was demonstrated and it never involves an
attack payload. Findings whose nature A3 cannot re-observe this way (banner-vs-vulnerability-database matches, library detection, comment
keywords, CSRF-token heuristics) stay `potential_weakness`.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.appsec.catalog import CATALOG
from app.appsec.crawler import MAX_BODY, TEXT_TYPES, ResponseRecord
from app.appsec.native import VERSIONED, csp_issues, parse_set_cookie
from app.appsec.normalize import Candidate

ERR_DISCLOSURE = re.compile(
    r"Traceback \(most recent call last\)|Exception in thread|\bat [\w.$]+\([\w$]+\.java:\d+\)|Fatal error:.{0,120}on line \d+|"
    r"Stack trace:|SQLSTATE\[|\bORA-\d{5}\b|System\.\w+Exception|Unhandled Exception|Microsoft OLE DB Provider",
    re.S,
)
DIR_LISTING = re.compile(r"Index of /|Directory listing for|<title>Directory Listing", re.I)
PRIVATE_IP = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b"
)
SCRIPT_TAG = re.compile(r"<script\b[^>]*\bsrc\s*=\s*[\"']?(https?://[^\"' >]+)[^>]*>", re.I)
A_BLANK = re.compile(r"<a\b[^>]*\btarget\s*=\s*[\"']?_blank[\"']?[^>]*>", re.I)
HREF = re.compile(r"\bhref\s*=\s*[\"']?(https?://[^\"' >]+)", re.I)
HTTP_SUBRES = re.compile(
    r"<(?:script|img|link|iframe|source|audio|video)\b[^>]*\b(?:src|href)\s*=\s*[\"']?http://", re.I
)


@dataclass
class Confirmation:
    status: str  # confirmed | not_reproduced | not_confirmable | not_attempted | error
    note: str = ""
    runs: list[dict[str, Any]] = field(default_factory=list)


def observe(wtype: str, rec: ResponseRecord, name: str) -> tuple[bool, str]:
    """Does this response show the weakness? Pure function of the response (unit-testable without a network)."""
    h = rec.header
    if wtype == "hdr.csp_missing":
        return h("content-security-policy") is None, "Content-Security-Policy header absent"
    if wtype == "hdr.csp_weak":
        csp = h("content-security-policy")
        issues = csp_issues(csp) if csp else []
        return bool(issues), "; ".join(issues) or "no weak directive found"
    if wtype == "hdr.xfo_missing":
        csp = h("content-security-policy") or ""
        return h("x-frame-options") is None and not re.search(
            r"(^|;)\s*frame-ancestors\b", csp, re.I
        ), "no X-Frame-Options / frame-ancestors"
    if wtype == "hdr.xcto_missing":
        return (
            h("x-content-type-options") or ""
        ).strip().lower() != "nosniff", "X-Content-Type-Options missing or not nosniff"
    if wtype == "hdr.hsts_missing":
        return rec.url.startswith("https://") and h(
            "strict-transport-security"
        ) is None, "Strict-Transport-Security absent on HTTPS response"
    if wtype == "hdr.referrer_policy_missing":
        return h("referrer-policy") is None, "Referrer-Policy absent"
    if wtype == "hdr.permissions_policy_missing":
        return h("permissions-policy") is None and h("feature-policy") is None, "Permissions-Policy absent"
    if wtype.startswith("cookie."):
        for raw in rec.header_all("set-cookie"):
            c = parse_set_cookie(raw)
            if name and c["name"].lower() != name:
                continue
            a = c["attrs"]
            bad = {
                "cookie.no_httponly": "httponly" not in a,
                "cookie.no_secure": rec.url.startswith("https://") and "secure" not in a,
                "cookie.no_samesite": "samesite" not in a,
                "cookie.loose_scope": "domain" in a,
            }.get(wtype, False)
            if bad:
                return True, f"cookie '{c['name']}' attributes: {', '.join(sorted(a)) or 'none'}"
        return False, "cookie not set on this response, or the flag is present"
    if wtype == "disclosure.server_version":
        v = h("server") or ""
        return bool(VERSIONED.search(v)), f"Server: {v[:60]}"
    if wtype == "disclosure.x_powered_by":
        tech = h("x-powered-by") or h("x-aspnet-version") or h("x-aspnetmvc-version")
        return tech is not None, f"technology header present: {(tech or '')[:60]}"
    if wtype == "cors.wildcard":
        return (h("access-control-allow-origin") or "").strip() == "*", "Access-Control-Allow-Origin: *"
    if wtype == "info.directory_listing":
        return bool(DIR_LISTING.search(rec.body)), "directory index markup present"
    if wtype == "info.error_disclosure":
        return bool(ERR_DISCLOSURE.search(rec.body)), "error/stack-trace pattern present in the response body"
    if wtype == "info.private_ip":
        return bool(PRIVATE_IP.search(rec.body)), "private IPv4 address present in the response body"
    if wtype in ("html.sri_missing", "html.cross_domain_script"):
        own = urlsplit(rec.url).netloc.lower()
        ext = []
        for m in SCRIPT_TAG.finditer(rec.body):
            if urlsplit(m.group(1)).netloc.lower() != own:
                if wtype == "html.cross_domain_script" or "integrity" not in m.group(0).lower():
                    ext.append(m.group(1))
        return bool(ext), f"external script(s): {', '.join(ext[:2])}"[:200]
    if wtype == "html.reverse_tabnabbing":
        own = urlsplit(rec.url).netloc.lower()
        for m in A_BLANK.finditer(rec.body):
            href = HREF.search(m.group(0))
            if (
                href
                and urlsplit(href.group(1)).netloc.lower() != own
                and not re.search(r"\brel\s*=\s*[\"']?[^\"'>]*(noopener|noreferrer)", m.group(0), re.I)
            ):
                return True, f"link to {href.group(1)[:80]} opens a new window without rel=noopener"
        return False, "no unprotected cross-origin target=_blank link"
    if wtype == "html.mixed_content":
        return rec.url.startswith("https://") and bool(
            HTTP_SUBRES.search(rec.body)
        ), "http:// sub-resource on an HTTPS page"
    return False, "no independent observation defined"


async def fetch_record(client: httpx.AsyncClient, url: str) -> ResponseRecord:
    async with client.stream("GET", url, headers={"Cache-Control": "no-cache"}) as r:
        ctype = r.headers.get("content-type", "")
        chunks, size = [], 0
        if any(ctype.lower().startswith(t) for t in TEXT_TYPES):
            async for c in r.aiter_bytes():
                chunks.append(c)
                size += len(c)
                if size >= MAX_BODY:
                    break
        body = b"".join(chunks)[:MAX_BODY].decode(r.encoding or "utf-8", "replace")
        return ResponseRecord(
            url=url,
            status=r.status_code,
            headers=list(r.headers.multi_items()),
            body=body,
            content_type=ctype,
        )


async def confirm_candidates(
    cands: list[Candidate],
    client: httpx.AsyncClient,
    *,
    max_urls: int = 2,
    request_budget: int = 60,
    delay: float = 0.15,
    is_cancelled=lambda: False,  # noqa: ANN001
) -> tuple[dict[str, Confirmation], int]:
    """Returns (confirmation per candidate key, requests used)."""
    cache: dict[str, list[ResponseRecord | None]] = {}
    used = 0
    out: dict[str, Confirmation] = {}

    async def get_twice(url: str) -> list[ResponseRecord | None] | None:
        nonlocal used
        if url in cache:
            return cache[url]
        if used + 2 > request_budget:
            return None
        recs: list[ResponseRecord | None] = []
        for _ in range(2):
            used += 1
            try:
                recs.append(await fetch_record(client, url))
            except (httpx.HTTPError, OSError):
                recs.append(None)
            await asyncio.sleep(delay)
        cache[url] = recs
        return recs

    for c in cands:
        w = CATALOG[c.wtype]
        if not w.confirmable or c.wtype.startswith("transport.") or c.wtype == "form.password_over_http":
            out[c.key] = Confirmation(
                "not_confirmable",
                "A3 cannot independently re-observe this kind of alert (banner/library/heuristic based, or confirmed by the transport probe)"
                if not w.confirmable
                else "",
            )
            continue
        runs: list[dict[str, Any]] = []
        status = "not_reproduced"
        attempted = False
        for url in c.urls[:max_urls]:
            if is_cancelled():
                break
            pair = await get_twice(url)
            if pair is None:
                continue
            attempted = True
            if any(p is None for p in pair):
                runs.append({"url": url, "observed": [None, None], "detail": "request failed"})
                status = "error"
                continue
            res = [observe(c.wtype, p, c.name) for p in pair if p is not None]
            runs.append(
                {
                    "url": url,
                    "http_status": [p.status for p in pair if p],
                    "observed": [r[0] for r in res],
                    "detail": res[0][1],
                }
            )
            if all(r[0] for r in res):
                status = "confirmed"
                break
        if not attempted:
            out[c.key] = Confirmation(
                "not_attempted", "confirmation request budget exhausted or run cancelled", runs
            )
        else:
            note = {
                "confirmed": "reproduced twice by an independent direct request (configuration observation; no exploit attempted)",
                "not_reproduced": "the scanner alert could NOT be reproduced by A3's direct requests: kept as an unconfirmed lead",
                "error": "independent confirmation requests failed",
            }[status]
            out[c.key] = Confirmation(status, note, runs)
    return out, used
