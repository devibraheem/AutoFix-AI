"""Threat signals for the Safe Scan: look-alike domains, known mining / skimming script traits, `.onion` links and the abuse.ch URLhaus list.

Everything here is a WARNING SIGN read from what a visitor's browser can see. None of it proves intent: a finding says "this trait was seen",
never "this site is a hacker's". Static checks only, no script is executed. A lookup that could not run is reported as not checked."""

from __future__ import annotations

import re
import unicodedata
from typing import Any
from urllib.parse import urlsplit

import httpx

# A short list of very commonly impersonated names. It is a sample, NOT every brand: a look-alike of a brand that is not here is not found.
BRANDS: tuple[str, ...] = (
    "google", "gmail", "youtube", "facebook", "instagram", "whatsapp", "microsoft", "outlook", "office365", "onedrive", "apple", "icloud",
    "amazon", "paypal", "netflix", "linkedin", "twitter", "github", "dropbox", "adobe", "ebay", "walmart", "dhl", "fedex", "ups",
    "binance", "coinbase", "metamask", "blockchain", "stripe", "paytm", "alibaba", "telegram", "spotify", "steam", "chase", "wellsfargo",
    "bankofamerica", "citibank", "hsbc", "barclays", "santander", "easypaisa", "jazzcash", "hbl", "mcb",
)
# Characters often swapped for look-alike letters, applied before comparing.
_HOMOGLYPH = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "$": "s", "@": "a", "!": "i", "|": "l"})
_MULTI = (("rn", "m"), ("vv", "w"), ("cl", "d"))
# Ordinary words one letter away from a brand, so the one-letter rule must not fire on them (a sample, not a dictionary).
COMMON_WORDS = frozenset({"finance", "strip", "stripes", "applet", "apples", "walmarts", "tweeter", "linkedin1"})
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "edu", "ac", "or", "ne", "go", "gob", "mil"}


def registrable_label(host: str) -> tuple[str, str]:
    """(the name part before the public suffix, the registrable domain), e.g. ('paypa1', 'paypa1.com'). A heuristic, not the public-suffix list."""
    labels = [x for x in host.lower().strip(".").split(".") if x]
    if len(labels) < 2:
        return (labels[0] if labels else ""), host.lower()
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL:
        return labels[-3], ".".join(labels[-3:])
    return labels[-2], ".".join(labels[-2:])


def _ascii(label: str) -> str:
    try:
        label = label.encode("ascii").decode("idna") if label.startswith("xn--") else label
    except UnicodeError:
        pass
    # decompose accents and drop what is left that is not ASCII (a Cyrillic "а" is not an accent: it stays a different character and is caught below)
    return unicodedata.normalize("NFKD", label).encode("ascii", "ignore").decode()


def _distance(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def lookalike(host: str) -> dict[str, Any] | None:
    """Return {"brand", "label", "how"} when the registrable name imitates a listed brand without being that brand's own domain."""
    label, domain = registrable_label(host)
    if not label or re.fullmatch(r"[\d.]+", host):
        return None
    raw_label = label
    non_ascii = any(ord(ch) > 127 for ch in raw_label) or raw_label.startswith("xn--")
    shown = _ascii(raw_label)
    base = shown.lower()
    for brand in BRANDS:
        if base == brand and not non_ascii:
            return None  # the name itself (any suffix); a brand's own domain is not an imitation we can tell apart without a registry
    for brand in BRANDS:
        norm = base.translate(_HOMOGLYPH)
        for a, b in _MULTI:
            norm = norm.replace(a, b)
        if norm == brand and base != brand:
            return {"brand": brand, "label": raw_label, "how": "letters swapped for look-alike characters", "domain": domain}
        if non_ascii and (shown.lower() == brand or norm == brand):
            return {"brand": brand, "label": raw_label, "how": "non-Latin look-alike letters", "domain": domain}
    for brand in BRANDS:
        if base in COMMON_WORDS:
            break
        if len(brand) >= 6 and base != brand and abs(len(base) - len(brand)) <= 1 and _distance(base, brand) == 1:
            return {"brand": brand, "label": raw_label, "how": "one letter added, removed or changed", "domain": domain}
    for brand in BRANDS:
        # brand name stitched into a longer name with login-style words: paypal-secure-login.com
        parts = re.split(r"[-_]", base)
        if len(parts) >= 2 and brand in parts and base != brand and any(w in parts for w in ("login", "secure", "verify", "account", "support", "update", "signin", "wallet")):
            return {"brand": brand, "label": raw_label, "how": f"the brand name combined with '{[w for w in parts if w != brand][0]}'", "domain": domain}
    return None


# ------------------------------------------------------------------------------------------------ scripts
MINER_HOSTS = ("coinhive.com", "coin-hive.com", "authedmine.com", "jsecoin.com", "webminepool.com", "minero.cc", "crypto-loot.com", "cryptoloot.pro", "coinimp.com", "webmine.pro", "ppoi.org", "monerominer.rocks")
MINER_CODE = re.compile(r"coinhive\.|CoinHive\.Anonymous|cryptonight|webminerpool|new\s+CRLT\.|Client\.Anonymous\(|minero\.cc", re.I)
KEY_EVENT = re.compile(r"""addEventListener\(\s*['"](?:keydown|keypress|keyup)['"]|\.on(?:keydown|keypress|keyup)\s*=""", re.I)
SEND_OUT = re.compile(r"""\bfetch\s*\(|XMLHttpRequest|navigator\.sendBeacon|new\s+Image\s*\(\s*\)\.src|WebSocket\s*\(""", re.I)
PACKED = re.compile(r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)")
EVAL_DECODE = re.compile(r"eval\s*\(\s*(?:atob|unescape|decodeURIComponent)\s*\(|new\s+Function\s*\(\s*(?:atob|unescape)\s*\(", re.I)
HEX_RUN = re.compile(r"(?:\\x[0-9a-fA-F]{2}){40,}")
CHARCODE_RUN = re.compile(r"String\.fromCharCode\s*\((?:\s*\d+\s*,){25,}", re.I)
CARD_FIELD = re.compile(r"card[-_ ]?number|cc[-_ ]?num|cvv|cvc|security[-_ ]?code", re.I)


def script_signals(inline_text: str, script_srcs: list[str]) -> list[dict[str, Any]]:
    """Static look at one page's inline script text and script URLs. Returns [{"id", "severity", "what", "evidence"}]. Nothing is run."""
    out: list[dict[str, Any]] = []
    miners = []
    for s in script_srcs:
        h = (urlsplit(s).hostname or "").lower()
        if any(h == m or h.endswith("." + m) for m in MINER_HOSTS):
            miners.append(s)
    code_hit = MINER_CODE.search(inline_text or "")
    if miners or code_hit:
        out.append({"id": "crypto_miner_script", "severity": "high", "what": "A script that matches a known in-browser crypto-mining library",
                    "evidence": {"scripts": miners[:5], "inline_match": code_hit.group(0)[:60] if code_hit else None}})
    txt = inline_text or ""
    if KEY_EVENT.search(txt) and SEND_OUT.search(txt):
        out.append({"id": "keystroke_exfil_pattern", "severity": "medium", "what": "An inline script listens to key presses and also sends data out",
                    "evidence": {"note": "The two patterns appear in the same inline script. Search boxes and shortcuts do this innocently too; the data sent was NOT inspected."}})
    obf = []
    if PACKED.search(txt):
        obf.append("packed eval(function(p,a,c,k,e,d)")
    if EVAL_DECODE.search(txt):
        obf.append("eval of a decoded string")
    if HEX_RUN.search(txt):
        obf.append("long \\x-escaped string")
    if CHARCODE_RUN.search(txt):
        obf.append("String.fromCharCode building code")
    if obf:
        out.append({"id": "obfuscated_script", "severity": "low", "what": "A script is deliberately hard to read",
                    "evidence": {"techniques": obf, "note": "Minified bundles are normal; these specific techniques are used to hide what code does. They also appear in some licensing and anti-copy code."}})
    return out


ONION = re.compile(r"[a-z2-7]{16,56}\.onion\b", re.I)


def onion_links(hrefs: list[str], text: str) -> list[str]:
    found: list[str] = []
    for h in hrefs:
        host = (urlsplit(h).hostname or "").lower()
        if host.endswith(".onion"):
            found.append(host)
    for m in ONION.finditer(text or ""):
        found.append(m.group(0).lower())
    return sorted(set(found))[:10]


# ------------------------------------------------------------------------------------------------ URLhaus
URLHAUS = "https://urlhaus-api.abuse.ch/v1/url/"


def urlhaus(url: str, auth_key: str, *, client: httpx.Client | None = None, timeout: float = 6.0) -> dict[str, Any]:
    """abuse.ch URLhaus lookup of one URL. The service answers 401 without a (free) Auth-Key, so without URLHAUS_AUTH_KEY this is "not checked".
    Checked live on 2026-12-11 with a real key (a URL from URLhaus's own recent list came back listed, example.com clean); tests use a stand-in transport."""
    if not auth_key:
        return {"checked": False, "reason": "no abuse.ch Auth-Key is configured on this server (URLHAUS_AUTH_KEY); the service refuses anonymous lookups"}
    own = client is None
    c = client or httpx.Client(timeout=timeout, trust_env=False)
    try:
        r = c.post(URLHAUS, data={"url": url}, headers={"Auth-Key": auth_key})
    except httpx.HTTPError as exc:
        return {"checked": False, "reason": f"URLhaus lookup failed: {type(exc).__name__}"}
    finally:
        if own:
            c.close()
    if r.status_code != 200:
        return {"checked": False, "reason": f"URLhaus answered HTTP {r.status_code}"}
    try:
        data = r.json()
    except ValueError:
        return {"checked": False, "reason": "URLhaus answered something that is not JSON"}
    status = data.get("query_status")
    if status == "no_results":
        return {"checked": True, "listed": False}
    if status == "ok":
        return {"checked": True, "listed": True, "threat": data.get("threat"), "url_status": data.get("url_status"), "tags": (data.get("tags") or [])[:6]}
    return {"checked": False, "reason": f"URLhaus answered query_status={status!r}"}
