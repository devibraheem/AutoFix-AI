"""Phase C checks: alt text / labels with exact places, structured data, redirects, links to other sites."""

from __future__ import annotations

from types import SimpleNamespace as N

from app.safescan import linkcheck
from app.safescan.crawl import CrawledPage, CrawlResult
from app.safescan.fetch import Deadline, FetchResult
from app.safescan.guard import PublicPolicy
from app.safescan.html_checks import parse_html
from app.safescan.scan import Findings, _accessibility

HTML = """<!doctype html><html lang="en"><head><title>T</title>
<script type="application/ld+json">{"@context":"https://schema.org","@type":"Product","name":"x"}</script>
<script type="application/ld+json">{ not json </script>
<script type="application/ld+json">{"name":"no type"}</script>
</head><body>
<img src="/a.png">
<img src="/b.png" alt="">
<img src="/c.png" alt="fine">
<form><input type="text" name="q"><input type="text" id="n" aria-label="n"></form>
<button id="go"></button>
<a href="/x"></a>
</body></html>"""


def _cp(url, final=None, hops=None, **kw):
    return CrawledPage(
        url=url,
        final_url=final or url,
        status=200,
        ok=True,
        error=kw.pop("error", None),
        depth=1,
        found_on=kw.pop("found_on", "https://s.test/"),
        hops=hops or [(url, 200)],
        redirects=max(0, len(hops or [1]) - 1),
        **kw,
    )


def test_parser_records_exact_places_for_alt_labels_and_buttons():
    pg = parse_html(HTML, "https://s.test/")
    alt = [s for s in pg.spots if s["kind"] == "img_no_alt"]
    assert len(alt) == 1 and alt[0]["selector"] == 'img[src="/a.png"]'
    assert alt[0]["line"] == 6
    assert [s["line"] for s in pg.spots if s["kind"] == "input_unlabeled"] == [9]
    eb = [s for s in pg.spots if s["kind"] == "empty_button"]
    assert eb and eb[0]["selector"] == "button#go" and eb[0]["line"] == 10
    assert [s["line"] for s in pg.spots if s["kind"] == "empty_link"] == [11]


def test_accessibility_findings_carry_locations_and_page():
    f = Findings()
    _accessibility(f, parse_html(HTML, "https://s.test/"), "https://s.test/")
    it = next(i for i in f.items if i["id"] == "images_without_alt")
    assert it["pages"] == ["https://s.test/"] and it["locations"][0]["line"] == 6


def test_structured_data_reports_only_broken_blocks_with_line():
    pg = parse_html(HTML, "https://s.test/")
    assert [b["ok"] for b in pg.structured] == [True, False, False]
    f = Findings()
    info = linkcheck.structured_findings(f, [_cp("https://s.test/", page=pg)])
    assert info["types"] == {"Product": 1}
    it = next(i for i in f.items if i["id"] == "bad_structured_data")
    assert len(it["locations"]) == 2 and it["locations"][0]["line"] == 3


def test_redirect_findings():
    pages = [
        _cp(
            "https://s.test/a",
            "https://s.test/d",
            hops=[
                ("https://s.test/a", 301),
                ("https://s.test/b", 301),
                ("https://s.test/c", 301),
                ("https://s.test/d", 200),
            ],
        ),
        _cp(
            "https://s.test/s",
            "http://s.test/s2",
            hops=[("https://s.test/s", 302), ("http://s.test/s2", 200)],
        ),
        _cp("https://s.test/loop", error="more than 8 redirects"),
    ]
    pages[2].ok = False
    f = Findings()
    linkcheck.redirect_findings(f, pages)
    ids = {i["id"] for i in f.items}
    assert {"redirect_chain", "redirect_to_http", "redirect_loop"} <= ids


def test_external_links_broken_vs_unverified(monkeypatch):
    answers = {"https://dead.test/x": 404, "https://blocked.test/": 403, "https://up.test/": 200}

    def fake(url, *a, **k):
        if "gone.test" in url:
            return FetchResult(ok=False, error="could not resolve host", start_url=url)
        return FetchResult(ok=True, status=answers[url], start_url=url, final_url=url)

    monkeypatch.setattr(linkcheck, "fetch_page", fake)
    cr = CrawlResult()
    cr.external_links = {u: "https://s.test/p" for u in [*answers, "https://gone.test/"]}
    linkcheck.check_external(cr, PublicPolicy(), None, 5.0, Deadline(30))
    v = {c["url"]: c["verdict"] for c in cr.external_checks}
    assert v == {
        "https://dead.test/x": "broken",
        "https://blocked.test/": "unverified",
        "https://up.test/": "ok",
        "https://gone.test/": "broken",
    }
    f = Findings()
    info = linkcheck.link_findings(f, cr)
    assert info == {"checked": 4, "broken": 2, "unverified": 1}
    it = next(i for i in f.items if i["id"] == "broken_external_links")
    assert it["locations"][0]["selector"].startswith('a[href="https://')


def test_external_links_limit_per_host(monkeypatch):
    seen = []
    monkeypatch.setattr(
        linkcheck,
        "fetch_page",
        lambda url, *a, **k: (seen.append(url), FetchResult(ok=True, status=200, start_url=url))[1],
    )
    cr = CrawlResult()
    cr.external_links = {f"https://one.test/{i}": "https://s.test/" for i in range(10)}
    linkcheck.check_external(cr, PublicPolicy(), None, 5.0, Deadline(30))
    assert len(seen) == linkcheck.MAX_PER_HOST
    assert N  # keep import used
