"""A3's own deterministic passive checks over observed HTTP responses (no extra requests).

They overlap with several ZAP passive rules ON PURPOSE: the two sources are merged by the deduplicator, and a finding seen by both is
better supported. They also keep A3 useful (degraded mode) when ZAP is unavailable. Every check is a pure function of the responses.

Evidence never contains cookie values or other secrets: cookies are reported by name and attribute flags only.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from app.appsec.crawler import ResponseRecord

VERSIONED = re.compile(r"\d+\.\d+")


@dataclass
class Observation:
    wtype: str
    url: str
    name: str = ""  # header / cookie name when the weakness is about one
    evidence: str = ""
    detail: str = ""
    check_id: str = ""


def parse_set_cookie(raw: str) -> dict:
    parts = [p.strip() for p in raw.split(";")]
    name, _, _ = parts[0].partition("=")
    attrs = {}
    for p in parts[1:]:
        k, _, v = p.partition("=")
        attrs[k.strip().lower()] = v.strip()
    return {"name": name.strip(), "attrs": attrs}


def csp_issues(csp: str) -> list[str]:
    """Weaknesses in a CSP policy (static analysis of the header text)."""
    directives: dict[str, list[str]] = {}
    for d in csp.split(";"):
        toks = d.strip().split()
        if toks:
            directives.setdefault(toks[0].lower(), toks[1:])
    script = directives.get("script-src", directives.get("default-src"))
    issues = []
    if script is None:
        issues.append("no script-src or default-src directive")
        return issues
    low = [t.lower() for t in script]
    if "*" in low:
        issues.append("script sources allow any origin ('*')")
    if "'unsafe-inline'" in low and not any(t.startswith(("'nonce-", "'sha")) for t in low):
        issues.append("script-src allows 'unsafe-inline'")
    if "'unsafe-eval'" in low:
        issues.append("script-src allows 'unsafe-eval'")
    if any(t in ("http:", "data:") for t in low):
        issues.append("script-src allows http:/data: sources")
    return issues


def check_headers(recs: list[ResponseRecord]) -> list[Observation]:
    out: list[Observation] = []
    for r in recs:
        if not r.is_html or r.status >= 400 or r.status in (301, 302, 303, 307, 308):
            continue
        csp = r.header("content-security-policy")
        if csp is None:
            out.append(
                Observation(
                    "hdr.csp_missing",
                    r.url,
                    "content-security-policy",
                    "header not present",
                    check_id="N-CSP-MISSING",
                )
            )
        else:
            issues = csp_issues(csp)
            if issues:
                out.append(
                    Observation(
                        "hdr.csp_weak",
                        r.url,
                        "content-security-policy",
                        "; ".join(issues),
                        check_id="N-CSP-WEAK",
                    )
                )
        has_fa = bool(csp and re.search(r"(^|;)\s*frame-ancestors\b", csp, re.I))
        if r.header("x-frame-options") is None and not has_fa:
            out.append(
                Observation(
                    "hdr.xfo_missing",
                    r.url,
                    "x-frame-options",
                    "neither X-Frame-Options nor CSP frame-ancestors present",
                    check_id="N-XFO-MISSING",
                )
            )
        if (r.header("x-content-type-options") or "").strip().lower() != "nosniff":
            out.append(
                Observation(
                    "hdr.xcto_missing",
                    r.url,
                    "x-content-type-options",
                    "header missing or not 'nosniff'",
                    check_id="N-XCTO-MISSING",
                )
            )
        if r.header("referrer-policy") is None:
            out.append(
                Observation(
                    "hdr.referrer_policy_missing",
                    r.url,
                    "referrer-policy",
                    "header not present",
                    check_id="N-REFERRER-MISSING",
                )
            )
        if r.header("permissions-policy") is None and r.header("feature-policy") is None:
            out.append(
                Observation(
                    "hdr.permissions_policy_missing",
                    r.url,
                    "permissions-policy",
                    "header not present",
                    check_id="N-PERMISSIONS-MISSING",
                )
            )
        if r.url.startswith("https://") and r.header("strict-transport-security") is None:
            out.append(
                Observation(
                    "hdr.hsts_missing",
                    r.url,
                    "strict-transport-security",
                    "header not present on an HTTPS response",
                    check_id="N-HSTS-MISSING",
                )
            )
    return out


def check_cookies(recs: list[ResponseRecord]) -> list[Observation]:
    out: list[Observation] = []
    for r in recs:
        https = r.url.startswith("https://")
        for raw in r.header_all("set-cookie"):
            c = parse_set_cookie(raw)
            n, a = c["name"], c["attrs"]
            flags = "attributes: " + (", ".join(sorted(a)) or "none")
            if "httponly" not in a:
                out.append(
                    Observation(
                        "cookie.no_httponly",
                        r.url,
                        n,
                        f"cookie '{n}' sent without HttpOnly ({flags})",
                        check_id="N-COOKIE-HTTPONLY",
                    )
                )
            if https and "secure" not in a:
                out.append(
                    Observation(
                        "cookie.no_secure",
                        r.url,
                        n,
                        f"cookie '{n}' sent without Secure on HTTPS ({flags})",
                        check_id="N-COOKIE-SECURE",
                    )
                )
            if "samesite" not in a:
                out.append(
                    Observation(
                        "cookie.no_samesite",
                        r.url,
                        n,
                        f"cookie '{n}' sent without SameSite ({flags})",
                        check_id="N-COOKIE-SAMESITE",
                    )
                )
            if "domain" in a and not n.startswith("__Host-"):
                out.append(
                    Observation(
                        "cookie.loose_scope",
                        r.url,
                        n,
                        f"cookie '{n}' has Domain={a['domain']}",
                        check_id="N-COOKIE-DOMAIN",
                    )
                )
    return out


def check_disclosure(recs: list[ResponseRecord]) -> list[Observation]:
    out: list[Observation] = []
    for r in recs:
        server = r.header("server")
        if server and VERSIONED.search(server):
            out.append(
                Observation(
                    "disclosure.server_version",
                    r.url,
                    "server",
                    f"Server: {server[:80]}",
                    check_id="N-SERVER-VERSION",
                )
            )
        for h in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
            v = r.header(h)
            if v:
                out.append(
                    Observation(
                        "disclosure.x_powered_by", r.url, h, f"{h}: {v[:80]}", check_id="N-POWERED-BY"
                    )
                )
    return out


def check_cors(recs: list[ResponseRecord]) -> list[Observation]:
    out = []
    for r in recs:
        if (r.header("access-control-allow-origin") or "").strip() == "*":
            creds = (r.header("access-control-allow-credentials") or "").strip().lower() == "true"
            out.append(
                Observation(
                    "cors.wildcard",
                    r.url,
                    "access-control-allow-origin",
                    "Access-Control-Allow-Origin: *"
                    + (
                        " together with Access-Control-Allow-Credentials: true (browsers reject this combination)"
                        if creds
                        else ""
                    ),
                    check_id="N-CORS-WILDCARD",
                )
            )
    return out


def check_forms(
    recs: list[ResponseRecord], *, loopback_dev_target: bool
) -> tuple[list[Observation], list[str]]:
    """Password form served over plain HTTP. Skipped (and reported as skipped) for loopback development targets, which are HTTP by design."""
    skipped: list[str] = []
    out: list[Observation] = []
    for r in recs:
        for f in r.forms:
            if any(fl["type"] == "password" for fl in f["fields"]):
                if loopback_dev_target:
                    skipped.append(
                        "form.password_over_http (loopback development target is plain HTTP by design)"
                    )
                    continue
                action = f["action"] or r.url
                if r.url.startswith("http://") or action.startswith("http://"):
                    out.append(
                        Observation(
                            "form.password_over_http",
                            r.url,
                            "",
                            f"password field in a form on {urlsplit(r.url).scheme.upper()} page; action={action[:80]}",
                            check_id="N-PASSWORD-HTTP",
                        )
                    )
    return out, sorted(set(skipped))


def run_native_checks(
    recs: list[ResponseRecord], *, loopback_dev_target: bool
) -> tuple[list[Observation], list[str]]:
    forms, skipped = check_forms(recs, loopback_dev_target=loopback_dev_target)
    obs = [*check_headers(recs), *check_cookies(recs), *check_disclosure(recs), *check_cors(recs), *forms]
    return obs, skipped
