"""Threat signals: look-alike domains, script traits, .onion links, URLhaus. Warning signs only, so these tests also pin the false-positive side."""

from __future__ import annotations

import httpx
import pytest

from app.safescan import analyzers, threat
from app.safescan.crawl import CrawledPage
from app.safescan.html_checks import Page
from app.safescan.scan import Findings


# ---------------------------------------------------------------- look-alike domains
@pytest.mark.parametrize(
    ("host", "brand"),
    [
        ("paypa1.com", "paypal"),
        ("g00gle.com", "google"),
        ("rnicrosoft.com", "microsoft"),
        ("paypall.com", "paypal"),
        ("www.amazom.com", "amazon"),
        ("paypal-secure-login.com", "paypal"),
        ("login.netf1ix.co.uk", "netflix"),
        ("xn--pypal-4ve.com", "paypal"),  # "pаypal" with a Cyrillic а
    ],
)
def test_lookalikes_are_flagged(host, brand):
    hit = threat.lookalike(host)
    assert hit and hit["brand"] == brand, hit


@pytest.mark.parametrize(
    "host",
    ["google.com", "www.paypal.com", "example.com", "github.io", "finance.com", "strip.com", "localhost", "93.184.216.34", "my-shop.co.uk", "learn.org"],
)
def test_ordinary_names_are_not_flagged(host):
    assert threat.lookalike(host) is None


# ---------------------------------------------------------------- script traits
def test_known_miner_host_and_code():
    sig = threat.script_signals("", ["https://coinhive.com/lib/coinhive.min.js"])
    assert [s["id"] for s in sig] == ["crypto_miner_script"] and sig[0]["severity"] == "high"
    sig = threat.script_signals("var m = new CoinHive.Anonymous('key'); m.start();", [])
    assert sig and sig[0]["id"] == "crypto_miner_script"


def test_lookalike_of_a_miner_host_is_not_matched():
    assert threat.script_signals("", ["https://notcoinhive.com.example.org/a.js", "https://cdn.example.com/coinhive-blog.js"]) == []


def test_key_listener_alone_or_send_alone_is_not_flagged_together_is():
    listener = "document.addEventListener('keydown', e => highlight(e.key));"
    sender = "fetch('/api/ping', {method:'POST'});"
    assert threat.script_signals(listener, []) == []
    assert threat.script_signals(sender, []) == []
    both = threat.script_signals(listener + sender, [])
    assert [s["id"] for s in both] == ["keystroke_exfil_pattern"]
    assert both[0]["severity"] == "medium"
    assert "NOT inspected" in both[0]["evidence"]["note"]


def test_obfuscation_techniques():
    packed = "eval(function(p,a,c,k,e,d){while(c--)if(k[c])p=p.replace(new RegExp('\\\\b'+c+'\\\\b','g'),k[c]);return p}('0 1',2,2,'a|b'.split('|'),0,{}))"
    assert [s["id"] for s in threat.script_signals(packed, [])] == ["obfuscated_script"]
    assert [s["id"] for s in threat.script_signals("eval(atob('YWxlcnQoMSk='))", [])] == ["obfuscated_script"]
    assert [s["id"] for s in threat.script_signals("var s='" + "\\x41" * 50 + "';", [])] == ["obfuscated_script"]
    assert threat.script_signals("function add(a,b){return a+b}; var x=atob('aGk=');", []) == []  # decoding alone is common


# ---------------------------------------------------------------- .onion
def test_onion_links():
    v3 = "a" * 56 + ".onion"
    assert threat.onion_links([f"http://{v3}/x", "https://example.com/"], "") == [v3]
    assert threat.onion_links([], f"visit {v3} now") == [v3]
    assert threat.onion_links(["https://example.com/onion"], "we sell onion rings") == []


# ---------------------------------------------------------------- analyzer over pages
def _cp(url: str, **page_kw) -> CrawledPage:
    cp = CrawledPage(url=url, final_url=url, status=200, ok=True, error=None, depth=0, found_on=None)
    cp.page, cp.is_html = Page(**page_kw), True
    return cp


def test_analyze_threats_adds_trust_findings_with_pages():
    f = Findings()
    onion = "b" * 56 + ".onion"
    pages = [
        _cp("https://x.example/", scripts=["https://coinhive.com/a.js"], hrefs=[f"http://{onion}/"]),
        _cp("https://x.example/b", inline_script_text="eval(atob('eA=='))"),
        _cp("https://x.example/clean"),
    ]
    info = analyzers.analyze_threats(f, pages)
    by = {x["id"]: x for x in f.items}
    assert set(by) == {"crypto_miner_script", "obfuscated_script", "onion_link"}
    assert all(x["category"] == "trust" for x in f.items)
    assert by["crypto_miner_script"]["pages"] == ["https://x.example/"]
    assert by["obfuscated_script"]["pages"] == ["https://x.example/b"]
    assert by["onion_link"]["severity"] == "low"
    assert info["signals_found"] == ["crypto_miner_script", "obfuscated_script", "onion_link"]


def test_analyze_threats_clean_site_adds_nothing():
    f = Findings()
    analyzers.analyze_threats(f, [_cp("https://x.example/", scripts=["https://cdn.example.com/app.js"], inline_script_text="console.log(1)")])
    assert f.items == []


# ---------------------------------------------------------------- URLhaus (stand-in transport: NOT the live service)
def _client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_urlhaus_without_key_is_not_checked_and_makes_no_request():
    def boom(request):  # pragma: no cover - must not run
        raise AssertionError("no request without a key")

    r = threat.urlhaus("https://x.example/", "", client=_client(boom))
    assert r["checked"] is False and "URLHAUS_AUTH_KEY" in r["reason"]


def test_urlhaus_listed_clean_and_failures():
    seen = {}

    def listed(request):
        seen["key"] = request.headers.get("auth-key")
        return httpx.Response(200, json={"query_status": "ok", "threat": "malware_download", "url_status": "online", "tags": ["exe"]})

    r = threat.urlhaus("https://x.example/a", "KEY", client=_client(listed))
    assert r == {"checked": True, "listed": True, "threat": "malware_download", "url_status": "online", "tags": ["exe"]}
    assert seen["key"] == "KEY"
    assert threat.urlhaus("https://x.example/", "KEY", client=_client(lambda q: httpx.Response(200, json={"query_status": "no_results"}))) == {"checked": True, "listed": False}
    assert threat.urlhaus("u", "KEY", client=_client(lambda q: httpx.Response(401, json={"error": "Unauthorized"})))["checked"] is False
    assert threat.urlhaus("u", "KEY", client=_client(lambda q: httpx.Response(200, text="<html>")))["checked"] is False
    assert threat.urlhaus("u", "KEY", client=_client(lambda q: httpx.Response(200, json={"query_status": "invalid_url"})))["checked"] is False

    def down(request):
        raise httpx.ConnectError("x")

    assert threat.urlhaus("u", "KEY", client=_client(down))["checked"] is False
