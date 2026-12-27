"""A7 for code suggestions: the scanner's own rules are run on the suggested code."""

import pytest

from app.safescan import fixcheck as fc
from app.safescan.advice import ADVICE, advice_for

QUOTES = {
    "images_without_alt": '<img src="/a.png">',
    "mixed_content": '<img src="http://c/x.png">',
    "blank_without_noopener": '<a href="https://x" target="_blank">',
    "form_posts_to_http": '<form method="post" action="http://x/l">',
    "unlabeled_inputs": '<input type="text" name="q">',
    "empty_buttons": '<button class="b">',
    "empty_links": '<a href="/x">',
    "blocking_scripts": '<script src="/a.js">',
    "scripts_without_sri": '<script src="https://cdn.x/a.js">',
    "password_form_uses_get": '<form method="get" action="/l">',
}


@pytest.mark.parametrize("fid,quote", list(QUOTES.items()))
def test_quote_based_suggestions_remove_the_finding(fid, quote):
    code = advice_for({"id": fid, "locations": [{"snippet": quote}]})["code"]
    assert code
    assert all(c["check"]["status"] == "verified" for c in code), [c["check"] for c in code]


@pytest.mark.parametrize("fid", ["no_hsts", "no_csp", "no_clickjacking_protection", "no_nosniff", "no_referrer_policy", "cookie_flags", "no_h1", "no_main_landmark"])
def test_static_suggestions_remove_the_finding(fid):
    code = advice_for({"id": fid, "locations": []})["code"]
    assert code and all(c["check"]["status"] == "verified" for c in code), [c["check"] for c in code]


def test_a_wrong_suggestion_is_caught():
    assert fc.check_html_fix("images_without_alt", '<img src="/a.png">', '<img src="/a.png">')["status"] == "not_fixed"
    assert fc.check_html_fix("mixed_content", '<img src="http://c/x.png">', '<img src="http://c/y.png">')["status"] == "not_fixed"
    assert fc.check_header_fix("no_hsts", "X-Frame-Options: DENY")["status"] == "not_fixed"
    assert fc.check_header_fix("no_csp", "Content-Security-Policy-Report-Only: default-src 'self'")["status"] == "not_fixed"


def test_a_side_effect_is_reported():
    r = fc.check_html_fix("images_without_alt", '<img src="/a.png">', '<img src="/a.png" alt="x"><button></button>')
    assert r["status"] == "side_effect" and "empty_buttons" in r["detail"]


def test_not_checkable_is_honest():
    assert fc.check_code_item("slow_ttfb", {"language": "text", "before": "", "after": "proxy_cache app;"})["status"] == "not_checkable"
    assert fc.check_header_fix("no_hsts", "nonsense")["status"] == "not_checkable"


def test_no_catalogue_suggestion_fails_or_causes_a_side_effect():
    """Sweeps the whole catalogue: any suggestion that its own rule rejects is a bug in the catalogue."""
    bad = []
    quote = '<a href="http://x/y" target="_blank" rel="nofollow">'
    for fid, entry in ADVICE.items():
        if entry[3] is None:
            continue
        for c in advice_for({"id": fid, "locations": [{"snippet": QUOTES.get(fid, quote)}]})["code"]:
            if c["check"]["status"] in ("not_fixed", "side_effect"):
                bad.append((fid, c["check"]))
    assert not bad, bad
