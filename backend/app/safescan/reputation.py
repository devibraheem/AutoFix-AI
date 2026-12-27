"""Domain registration age (RDAP) and an optional Google Safe Browsing lookup. Both are third-party services: the DOMAIN (RDAP) or the URL
(Safe Browsing) being inspected is sent to them; this is stated in the report and in docs/phase10-safe-scan.md. Failures are reported as
"not checked" with the reason, never as a clean result."""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from typing import Any

import httpx

RDAP = "https://rdap.org/domain/"
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "edu", "ac", "or", "ne", "go", "gob", "mil"}


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _candidates(host: str) -> list[str]:
    labels = host.split(".")
    out: list[str] = []
    for i in range(0, len(labels) - 1):
        cand = labels[i:]
        if (
            len(cand) == 2 and len(cand[1]) == 2 and cand[0] in SECOND_LEVEL
        ):  # "co.uk": a registry suffix, not a registrable name
            continue
        out.append(".".join(cand))
    return out[:4]


def _date(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=UTC)
    except ValueError:
        return None


def domain_age(host: str, *, client: httpx.Client | None = None, timeout: float = 6.0) -> dict[str, Any]:
    if _is_ip(host):
        return {"checked": False, "reason": "the address is a bare IP, it has no domain registration"}
    own = client is None
    c = client or httpx.Client(
        timeout=timeout,
        follow_redirects=True,
        trust_env=False,
        headers={"User-Agent": "AutoFix-SafeScan/1.0"},
    )
    last_error = "no RDAP record found for this name"
    try:
        for cand in _candidates(host):
            try:
                r = c.get(RDAP + cand)
            except httpx.HTTPError as exc:
                last_error = f"RDAP lookup failed: {type(exc).__name__}"
                continue
            if r.status_code == 404:
                continue
            if r.status_code != 200:
                last_error = f"RDAP answered HTTP {r.status_code}"
                continue
            try:
                data = r.json()
            except ValueError:
                last_error = "RDAP answered something that is not JSON"
                continue
            events = {
                e.get("eventAction"): _date(e.get("eventDate"))
                for e in data.get("events", [])
                if isinstance(e, dict)
            }
            reg, exp = events.get("registration"), events.get("expiration")
            if not reg:
                return {
                    "checked": True,
                    "queried": cand,
                    "registered": None,
                    "age_days": None,
                    "reason": "the registry did not publish a registration date",
                }
            now = datetime.now(UTC)
            return {
                "checked": True,
                "queried": cand,
                "registered": reg.isoformat(),
                "age_days": (now - reg).days,
                "expires": exp.isoformat() if exp else None,
            }
        return {"checked": False, "reason": last_error}
    finally:
        if own:
            c.close()


def safe_browsing(
    url: str, api_key: str, *, client: httpx.Client | None = None, timeout: float = 6.0
) -> dict[str, Any]:
    """Google Safe Browsing v4 `threatMatches:find`. Checked live on 2026-12-11 with a real key (Google's test pages came back MALWARE and
    SOCIAL_ENGINEERING, example.com clean); the unit tests use a stand-in transport."""
    if not api_key:
        return {
            "checked": False,
            "reason": "no Safe Browsing API key is configured on this server (SAFE_BROWSING_API_KEY)",
        }
    body = {
        "client": {"clientId": "autofix-safescan", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    own = client is None
    c = client or httpx.Client(timeout=timeout, trust_env=False)
    try:
        r = c.post(
            "https://safebrowsing.googleapis.com/v4/threatMatches:find", params={"key": api_key}, json=body
        )
    except httpx.HTTPError as exc:
        return {"checked": False, "reason": f"Safe Browsing lookup failed: {type(exc).__name__}"}
    finally:
        if own:
            c.close()
    if r.status_code != 200:
        return {"checked": False, "reason": f"Safe Browsing answered HTTP {r.status_code}"}
    try:
        matches = r.json().get("matches", [])
    except ValueError:
        return {"checked": False, "reason": "Safe Browsing answered something that is not JSON"}
    return {
        "checked": True,
        "listed": bool(matches),
        "threats": sorted({m.get("threatType", "UNKNOWN") for m in matches}),
    }
