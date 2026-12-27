"""The visitor's view of a scan: "Is my data safe on this site?".

Built only from findings the scan already made (the read-only analysers and A3's passive observations). It answers four plain questions and says, for each, whether a
concern was found. It never claims more than a passive look can know: a site that passes every check can still misuse data, and the note in the result says so."""

from __future__ import annotations

from typing import Any

SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# question id -> (question, finding ids of the read-only scan that answer it, A3 weakness types that answer it)
QUESTIONS: list[tuple[str, str, frozenset[str], frozenset[str]]] = [
    (
        "in_transit",
        "Is what I type protected on its way to the site?",
        frozenset({"password_form_uses_get", "password_on_http", "password_posts_to_http", "form_posts_to_http", "personal_data_over_http", "sensitive_data_unsafe_transport",
                   "http_not_redirected", "redirect_to_http", "mixed_content", "no_https", "tls_expired", "tls_not_trusted", "old_tls"}),
        frozenset({"form.password_over_http", "transport.no_tls", "transport.cert_expired", "transport.cert_untrusted", "transport.cert_hostname", "transport.legacy_tls",
                   "transport.no_https_redirect", "html.mixed_content", "hdr.hsts_missing", "transport.cert_expiring"}),
    ),
    (
        "third_parties",
        "Can other companies or outside code get at my data?",
        frozenset({"trackers_present", "many_third_parties", "tracking_cookies_on_first_response", "scripts_without_sri", "sensitive_form_other_site", "password_posts_elsewhere",
                   "hidden_iframe", "hidden_iframe_page", "outdated_library"}),
        frozenset({"html.sri_missing", "html.cross_domain_script", "hdr.csp_missing", "hdr.csp_weak", "hdr.referrer_policy_missing", "hdr.permissions_policy_missing",
                   "html.reverse_tabnabbing"}),
    ),
    (
        "session",
        "Can my login or session be taken over?",
        frozenset({"cookie_flags", "cookie_flags_other_pages", "blank_without_noopener"}),
        frozenset({"cookie.no_httponly", "cookie.no_secure", "cookie.no_samesite", "cookie.loose_scope", "hdr.xfo_missing", "hdr.xcto_missing"}),
    ),
    (
        "legitimate",
        "Does this site look legitimate, and does it say what it does with my data?",
        frozenset({"domain_new", "domain_very_new", "domain_age_unknown", "tls_new", "scam_wording", "safe_browsing_listed", "urlhaus_listed", "lookalike_domain", "crypto_miner_script", "keystroke_exfil_pattern", "obfuscated_script", "onion_link", "ip_literal_host", "punycode_host", "deep_subdomain",
                   "cross_site_redirect", "meta_refresh_other_site", "no_privacy_policy", "no_cookie_notice", "login_form", "unreachable", "blocked_hop"}),
        frozenset(),
    ),
]
_NOTE = (
    "These are passive checks of what any visitor's browser can see: nothing was typed, submitted or attacked. They show warning signs and good signs. "
    "They cannot prove that a site never misuses data, and a site that passes every check can still do so."
)


def _wtype(f: dict[str, Any]) -> str:
    return str((f.get("evidence") or {}).get("wtype") or "") if isinstance(f.get("evidence"), dict) else ""


def build(report: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, Any]] = report.get("findings") or []
    deep = report.get("deep") or {}
    a3 = next((a for a in deep.get("agents", []) if a.get("agent_id") == "a3_security"), None)
    out_q: list[dict[str, Any]] = []
    for qid, question, scan_ids, wtypes in QUESTIONS:
        items = []
        for f in findings:
            hit = f.get("id") in scan_ids or (f.get("agent") == "a3_security" and _wtype(f) in wtypes)
            if not hit:
                continue
            items.append({"finding_id": f["id"], "title": f["title"], "severity": f["severity"], "source": "A3 passive security agent" if f.get("agent") == "a3_security" else "read-only scan", "pages": (f.get("pages") or [])[:5]})
        items.sort(key=lambda i: -SEV_RANK.get(i["severity"], 0))
        worst = max((SEV_RANK.get(i["severity"], 0) for i in items), default=0)
        status = "attention" if worst >= 3 else "concern" if worst >= 1 else "ok"
        out_q.append(
            {
                "id": qid,
                "question": question,
                "status": status,
                "summary": ("A serious problem was found." if status == "attention" else f"{sum(1 for i in items if SEV_RANK.get(i['severity'], 0) >= 1)} point(s) to be aware of." if status == "concern" else "No problem was found by these checks."),
                "items": items[:12],
            }
        )
    asks = next((f for f in findings if f.get("id") == "collects_visitor_data"), None)
    asks_for = sorted({e["asks_for"] for e in (asks.get("evidence") or []) if isinstance(e, dict) and "asks_for" in e}) if asks and isinstance(asks.get("evidence"), list) else []
    worst_all = max((SEV_RANK.get(i["severity"], 0) for q in out_q for i in q["items"]), default=0)
    return {
        "verdict": "attention" if any(q["status"] == "attention" for q in out_q) else "concern" if any(q["status"] == "concern" for q in out_q) else "ok",
        "questions": out_q,
        "asks_for": asks_for,
        "a3": {"ran": bool(a3 and a3.get("state") == "completed"), "state": (a3 or {}).get("state"), "detail": (a3 or {}).get("detail")},
        "worst_severity_rank": worst_all,
        "note": _NOTE,
    }
