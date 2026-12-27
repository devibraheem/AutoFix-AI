"""Simple Scan multi-page crawl and the analysers. A real local web site with several pages and known, deliberately placed problems is crawled over real HTTP; every assertion is about what the
scan must find (and must NOT do: it never requests a path that robots.txt forbids, never requests another site, never reports a clean page as broken)."""

from __future__ import annotations

import http.server
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import test_safescan as T  # noqa: E402

from app.config.settings import Settings  # noqa: E402
from app.safescan import analyzers, run_safe_scan  # noqa: E402
from app.safescan.html_checks import parse_html  # noqa: E402

FAKE_KEY = "AKIAABCDEFGHIJKLMNOP"
LONG = (
    "The implementation of the aforementioned jurisdictional considerations necessitates comprehensive administrative documentation regarding organizational responsibilities, "
    "notwithstanding any contradictory contractual stipulations previously established between the respective parties involved in the arrangement. "
) * 8
EASY = (
    "We sell good shoes. They are cheap. You can buy them here. Our shop is open every day. Come and see us. We like to help. Ask us for the right size. "
    * 5
)

HOME = f"""<!doctype html><html lang="en"><head><title>Acme Shoes</title><meta name="viewport" content="width=device-width"><meta name="description" content="Shoes">
<link rel="icon" href="/f.ico"><script src="https://www.google-analytics.com/analytics.js"></script><script src="/app.js"></script></head>
<body><a href="#main">Skip</a><nav><a href="/about">About us</a> <a href="/products/1">Product</a> <a href="/blog/post-1">Blog</a> <a href="/login">Log in</a> <a href="/missing">Old offer</a>
<a href="/private/secret">Hidden</a> <a href="https://other-site.test/x">Partner</a> <a href="/index.html">Home</a> <a href="/privacy">Privacy</a> <a href="/checkout">Checkout</a></nav>
<main><h1>Acme Shoes</h1><p>{EASY}</p><form action="/search" method="get"><input type="search" name="q" aria-label="Search"></form></main></body></html>"""


def _page(title: str, body: str, extra_head: str = "") -> str:
    return f'<!doctype html><html lang="en"><head><title>{title}</title><meta name="viewport" content="width=device-width">{extra_head}</head><body><nav><a href="/">Home</a></nav><main><h1>{title}</h1>{body}</main></body></html>'


PAGES = {
    "/": HOME,
    "/index.html": HOME,
    "/about": _page("About", "<p>Lorem ipsum dolor sit amet.</p>"),
    "/products/1": _page("Product one", f"<p>{EASY}</p>", '<meta name="description" content="p">'),
    "/blog/post-1": _page(
        "Blog post", f"<p>{LONG}</p><pre>Traceback (most recent call last): File app.py</pre>"
    ),
    "/login": _page(
        "Log in",
        '<form action="/do-login" method="get"><input type="email" aria-label="Email"><input type="password" aria-label="Password"><button>Go</button></form>',
    ),
    "/privacy": _page("Privacy", f"<p>{EASY}</p>"),
    "/checkout": _page(
        "Checkout",
        '<form action="/pay" method="post"><input type="email" name="email" aria-label="Email"><input name="cardnumber" autocomplete="cc-number" aria-label="Card number"><button>Pay</button></form>',
    ),
    "/hidden-page": _page("Only in the sitemap", f"<p>{EASY}</p>"),
}


class Multi(http.server.BaseHTTPRequestHandler):
    log: list[tuple[str, str]] = []

    def log_message(self, *a) -> None:  # noqa: ANN002
        pass

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?")[0]
        Multi.log.append((self.headers.get("Host", ""), path))
        code, ctype, body = 200, "text/html; charset=utf-8", b""
        if path in PAGES:
            body = PAGES[path].encode()
        elif path == "/robots.txt":
            ctype, body = "text/plain", b"User-agent: *\nDisallow: /private/\nSitemap: /sitemap.xml\n"
        elif path == "/sitemap.xml":
            ctype, body = (
                "application/xml",
                b"<urlset><url><loc>http://site.test:%d/hidden-page</loc></url></urlset>"
                % self.server.server_address[1],
            )
        elif path == "/app.js":
            ctype, body = "application/javascript", f'var cfg={{key:"{FAKE_KEY}"}};'.encode()
        elif path.startswith("/private/"):
            body = b"<html><body>secret</body></html>"
        else:
            code, body = 404, b"nope"
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if path == "/":
            self.send_header("Set-Cookie", "_ga=GA1.2.3; Path=/")
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def crawled():  # noqa: ANN201
    srv, port = T.start(Multi)
    Multi.log.clear()
    rep = run_safe_scan(
        f"http://site.test:{port}/",
        Settings(safe_scan_max_pages=10),
        policy=T.policy_for(port),
        rdap_client=T.NO_RDAP,
    )
    yield rep, port, list(Multi.log)
    srv.shutdown()


def by_id(rep: dict, fid: str) -> dict:
    hits = [f for f in rep["findings"] if f["id"] == fid]
    assert hits, f"{fid} not found in {sorted(f['id'] for f in rep['findings'])}"
    return hits[0]


def test_crawl_reads_the_sites_own_pages_and_reports_coverage(crawled) -> None:  # noqa: ANN001
    rep, _port, _log = crawled
    urls = {p["url"].split("site.test:")[1].split("/", 1)[1] for p in rep["pages"]}
    assert {"", "about", "products/1", "blog/post-1", "login", "privacy", "hidden-page"} <= urls
    c = rep["crawl"]
    assert c["pages_crawled"] == len(rep["pages"]) >= 7
    assert c["robots"]["found"] is True and c["sitemap_urls"] == 1
    assert c["external_links_seen"] == 1 and c["links_checked"] >= 1
    assert rep["report_version"] == "safe-scan-2"


def test_it_obeys_robots_txt_never_calls_other_sites_and_counts_index_html_as_the_home_page(crawled) -> None:  # noqa: ANN001
    rep, _port, log = crawled
    assert not [p for _h, p in log if p.startswith("/private/")], (
        "a path forbidden by robots.txt was requested"
    )
    assert all(h.startswith("site.test") for h, _p in log), "a request went to another host"
    assert any(s["reason"] == "disallowed by robots.txt" for s in rep["crawl"]["skipped"])
    assert not any(p["url"].endswith("/index.html") for p in rep["pages"]), (
        "the same home page was analysed twice"
    )


def test_broken_link_is_found_and_working_pages_are_not_reported(crawled) -> None:  # noqa: ANN001
    rep, _port, _log = crawled
    f = by_id(rep, "broken_links")
    assert [e["url"].endswith("/missing") and e["status"] == 404 for e in f["evidence"]] == [True]
    assert f["agent"] == "usability" and f["pages"][0].endswith("/")


def test_security_agent_never_collects_a_sites_secrets_but_tells_the_visitor_what_data_is_asked_for_and_how_safely(
    crawled,
) -> None:  # noqa: ANN001
    rep, _port, _log = crawled
    ids = {f["id"] for f in rep["findings"]}
    assert "exposed_secret" not in ids and "error_disclosure" not in ids, "a site's keys and internal error text are not collected"
    assert FAKE_KEY not in json.dumps(rep) and "Traceback" not in json.dumps(rep)
    assert not any(u.endswith("/app.js") for _h, u in _log), "script files are no longer read to look for keys"
    assert by_id(rep, "password_form_uses_get")["severity"] == "high"
    asked = by_id(rep, "collects_visitor_data")
    assert asked["category"] == "privacy" and asked["severity"] == "info"
    assert {"password", "payment card", "email address"} <= {e["asks_for"] for e in asked["evidence"]}
    unsafe = by_id(rep, "sensitive_data_unsafe_transport")
    assert unsafe["severity"] == "high" and any(p.endswith("/checkout") for p in unsafe["pages"])
    assert by_id(rep, "password_on_http")["category"] == "trust"
    assert by_id(rep, "scripts_without_sri")["severity"] == "low"


def test_privacy_agent_names_the_tracker_and_the_cookie_set_before_consent(crawled) -> None:  # noqa: ANN001
    rep, _port, _log = crawled
    t = by_id(rep, "trackers_present")
    assert t["evidence"][0]["service"] == "Google Analytics" and t["agent"] == "privacy"
    assert "_ga" in by_id(rep, "tracking_cookies_on_first_response")["evidence"]
    assert any(f["id"] == "personal_data_forms" for f in rep["findings"])
    assert not any(f["id"] == "no_privacy_policy" and f["severity"] != "info" for f in rep["findings"]), (
        "a privacy link exists on this site"
    )


def test_content_agent_scores_readability_per_page_and_finds_placeholder_text_and_missing_descriptions(
    crawled,
) -> None:  # noqa: ANN001
    rep, _port, _log = crawled
    rows = {p["url"].rsplit("/", 1)[-1]: p for p in rep["pages"]}
    assert rows["1"]["reading_ease"] is not None and rows["post-1"]["reading_ease"] is not None
    assert rows["1"]["reading_ease"] > 60 > 30 > rows["post-1"]["reading_ease"], (
        rows["1"]["reading_ease"],
        rows["post-1"]["reading_ease"],
    )
    assert by_id(rep, "placeholder_text")["pages"][0].endswith("/about")
    assert by_id(rep, "hard_to_read")["pages"][0].endswith("/blog/post-1")
    assert len(by_id(rep, "no_meta_description")["pages"]) >= 4


def test_every_agent_reports_what_it_did_and_the_design_agent_is_pending(crawled) -> None:  # noqa: ANN001
    rep, _port, _log = crawled
    agents = {a["id"]: a for a in rep["agents"]}
    assert set(agents) == {
        "crawler",
        "trust",
        "security",
        "privacy",
        "content",
        "usability",
        "accessibility",
        "performance",
        "hci",
        "browser",
    }
    assert agents["crawler"]["status"] == "completed" and agents["hci"]["status"] == "pending"
    assert agents["security"]["checks"] and agents["privacy"]["checks"] and agents["content"]["checks"]
    assert all(f["agent"] in agents for f in rep["findings"])
    assert rep["measurements"]["site"]["pages"] == len(rep["pages"])


def test_a_single_page_scan_when_crawling_is_off_and_it_says_so() -> None:
    srv, port = T.start(Multi)
    try:
        rep = run_safe_scan(
            f"http://site.test:{port}/",
            Settings(safe_scan_max_pages=1),
            policy=T.policy_for(port),
            rdap_client=T.NO_RDAP,
        )
    finally:
        srv.shutdown()
    assert rep["crawl"] is None and rep["pages"] == []
    assert any("Other pages of the site" in n["check"] for n in rep["not_checked"])


def test_readability_is_english_only_and_says_so() -> None:
    assert analyzers.readability("Dies ist ein deutscher Satz über Schuhe. " * 30, "de")["score"] is None
    assert analyzers.readability("Short text.", "en")["score"] is None
    r = analyzers.readability(EASY, "en")
    assert r["score"] is not None and r["label"] in ("easy", "very easy", "fairly easy")


def test_an_image_with_alt_text_gives_its_link_a_name_but_an_empty_alt_does_not() -> None:
    ok = parse_html('<a href="/x"><img src="a.png" alt="Product photo"></a>', "https://s.test/")
    bad = parse_html(
        '<a href="/x"><img src="a.png" alt=""></a><a href="/y"><img src="b.png"></a>', "https://s.test/"
    )
    assert ok.links_empty == 0 and bad.links_empty == 2


def test_error_pages_are_not_analysed_as_content_and_a_missing_page_probe_runs(crawled) -> None:  # noqa: ANN001
    rep, _port, log = crawled
    assert any(p.startswith("/autofix-probe-") for _h, p in log)
    notfound = [p for p in rep["pages"] if p["status"] == 404]
    assert notfound and all(p["words"] is None and p["reading_ease"] is None for p in notfound), (
        "an error page was analysed as if it were content"
    )


def test_findings_that_come_from_the_entered_page_name_it_and_every_listed_id_really_exists() -> None:
    from app.safescan import scan as scan_module

    src = Path(scan_module.__file__).read_text(encoding="utf-8")
    for fid in scan_module.HOME_PAGE_ONLY:
        assert src.count(f'"{fid}"') >= 2, f"{fid} is listed but no finding with that id is created"


def test_the_slow_server_finding_names_the_page_it_was_measured_on(crawled) -> None:  # noqa: ANN001
    rep, _port, _log = crawled
    assert [f["pages"] for f in rep["findings"] if f["id"] == "no_compression"] in (
        [],
        [[rep["pages"][0]["url"]]],
    )


def test_every_security_finding_names_the_exact_place_not_just_the_issue(crawled) -> None:  # noqa: ANN001
    rep, _port, _log = crawled
    form = by_id(rep, "password_form_uses_get")["locations"][0]
    assert form["kind"] == "element" and form["page"].endswith("/login") and isinstance(form["line"], int)
    assert (
        form["snippet"].startswith("<form") and form["selector"] == 'form[action="/do-login"]'
    )  # as written in the page, so a browser finds it again
    # headers are checked on every page, so a missing header lists every page that lacks it
    csp = by_id(rep, "no_csp")
    assert len(csp["pages"]) >= 7 and {x["page"] for x in csp["locations"]} == set(csp["pages"])
    assert all(x["kind"] == "header" and "Content-Security-Policy" in x["what"] for x in csp["locations"])
    for f in rep["findings"]:
        assert "locations" in f and f["locations_total"] >= len(f["locations"])


class Chain(http.server.BaseHTTPRequestHandler):
    """A site of 45 pages where each page links to the next two, so a crawler that stops early would be caught."""

    N = 45

    def log_message(self, *a) -> None:  # noqa: ANN002
        pass

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?")[0]
        code, ctype, body = 200, "text/html; charset=utf-8", b""
        if path == "/":
            body = PAGES["/"].replace('<a href="/about">', '<a href="/p/1">p1</a><a href="/about">').encode()
        elif path.startswith("/p/") and path[3:].isdigit() and int(path[3:]) <= Chain.N:
            i = int(path[3:])
            nxt = f'<a href="/p/{i + 1}">next</a> <a href="/p/{i + 2}">after</a>' if i < Chain.N else ""
            body = _page(
                f"Page {i}", f"<p>Unique text for page number {i}. {EASY} {'word ' * i}</p>{nxt}"
            ).encode()
        elif path == "/robots.txt":
            code, body = 404, b""
        else:
            code, body = 404, b"nope"
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_whole_site_is_crawled_in_parallel_with_progress_and_every_page_is_analysed() -> None:
    srv, port = T.start(Chain)
    seen: list[tuple[str, int, int]] = []
    try:
        rep = run_safe_scan(
            f"http://site.test:{port}/",
            Settings(safe_scan_max_pages=300, safe_scan_workers=5),
            policy=T.policy_for(port),
            rdap_client=T.NO_RDAP,
            progress=lambda ph, d, n, u: seen.append((ph, d, n)),
        )
    finally:
        srv.shutdown()
    pages = {p["url"] for p in rep["pages"]}
    assert all(
        f"/p/{i}" in "".join(pages) or any(u.endswith(f"/p/{i}") for u in pages)
        for i in range(1, Chain.N + 1)
    )
    assert (
        rep["crawl"]["pages_crawled"] >= Chain.N + 1
        and rep["crawl"]["stopped_by"] == "no more same-site pages found"
    )
    done = [d for ph, d, _n in seen if ph == "crawling"]
    assert done and done == sorted(done) and done[-1] >= Chain.N
    assert {ph for ph, _d, _n in seen} >= {"crawling", "checking", "analysing"}
    # the per-page checks ran on every page, not just the first
    csp = by_id(rep, "no_csp")
    assert (
        len(csp["pages"])
        == len([p for p in rep["pages"] if p["ok"] and (p["status"] or 0) < 400])
        == Chain.N + 1
    )


def test_the_page_limit_is_a_hard_ceiling_and_is_reported_not_hidden() -> None:
    srv, port = T.start(Chain)
    try:
        rep = run_safe_scan(
            f"http://site.test:{port}/",
            Settings(safe_scan_max_pages=12, safe_scan_workers=5),
            policy=T.policy_for(port),
            rdap_client=T.NO_RDAP,
        )
    finally:
        srv.shutdown()
    assert (
        rep["crawl"]["pages_crawled"] == 12
        and rep["crawl"]["stopped_by"] == "page limit (12)"
        and rep["crawl"]["queue_left"] > 0
    )
    assert any("further same-site page" in x["check"] for x in rep["not_checked"])


def test_coverage_counts_never_calls_a_partial_scan_complete():
    from types import SimpleNamespace as N

    from app.safescan.scan import coverage_counts

    def pg(text, scripts):
        return N(text=text, scripts=["s"] * scripts, inline_scripts=0)

    pages = [
        N(ok=True, status=200, is_html=True, page=pg("x" * 500, 0), url="a", final_url="a"),
        N(ok=True, status=200, is_html=True, page=pg("", 3), url="b", final_url="b"),
        N(ok=True, status=403, is_html=True, page=None, url="c", final_url="c"),
    ]
    skipped = [{"reason": "same content as a"}, {"reason": "disallowed by robots.txt"}]
    cov = coverage_counts(N(skipped=skipped, queue_left=5, stopped_by="page limit (3)"), pages)
    assert cov["discovered"] == 10 and cov["crawled"] == 3 and cov["percent"] == 30.0
    assert (cov["pending"], cov["duplicate"], cov["skipped"]) == (5, 1, 1)
    assert cov["js_required"] == 1 and cov["auth_blocked"] == 1 and cov["failed"] == 1
    assert cov["complete"] is False and "page limit" in cov["why_not_complete"]
    done = coverage_counts(N(skipped=[], queue_left=0, stopped_by=None), pages[:1])
    assert done["complete"] is True and done["percent"] == 100.0


def test_stopping_mid_crawl_returns_the_pages_read_so_far_and_says_it_is_partial() -> None:
    srv, port = T.start(Chain)

    class Prog:
        def __init__(self) -> None:
            self.rounds = 0

        def __call__(self, phase: str, done: int, found: int, current: str | None) -> None:
            if phase == "crawling":
                self.rounds += 1

        def stopped(self) -> bool:
            return self.rounds >= 2  # the user pressed Stop after two rounds

    try:
        rep = run_safe_scan(
            f"http://site.test:{port}/",
            Settings(safe_scan_max_pages=300, safe_scan_workers=2),
            policy=T.policy_for(port),
            rdap_client=T.NO_RDAP,
            progress=Prog(),
        )
    finally:
        srv.shutdown()
    c = rep["crawl"]
    assert c["stopped_by"] == "stopped by you"
    assert 1 < c["pages_crawled"] < Chain.N
    assert c["coverage"]["complete"] is False and "stopped by you" in c["coverage"]["why_not_complete"]
    assert rep["pages"] and rep["findings"], "the partial report is still a real report"


class Counting(Chain):
    hits: list[str] = []

    def do_GET(self) -> None:  # noqa: N802
        Counting.hits.append(self.path.split("?")[0])
        super().do_GET()


def test_a_partial_crawl_is_saved_and_continues_without_reading_any_page_twice() -> None:
    from app.safescan.crawl_store import MemorySink, page_from_dict, page_to_dict

    srv, port = T.start(Counting)
    url = f"http://site.test:{port}/"
    sink = MemorySink()
    stats: list[dict] = []

    class Prog:
        def __call__(self, ph, d, n, u):  # noqa: ANN001, ANN204
            pass

        def stats(self, c: dict) -> None:
            stats.append(c)

    try:
        first = run_safe_scan(
            url, Settings(safe_scan_max_pages=12, safe_scan_workers=3), policy=T.policy_for(port),
            rdap_client=T.NO_RDAP, progress=Prog(), crawl_sink=sink,
        )
        assert first["crawl"]["pages_crawled"] == 12 and first["crawl"]["coverage"]["complete"] is False
        assert len(sink.pages) == 12 and sink.state, "the pages and the waiting list were saved"
        assert stats and stats[-1]["crawled"] == 12 and stats[-1]["pending"] > 0
        # the saved pages survive a round trip through JSON, like the database does
        saved = [page_from_dict(page_to_dict(p)) for p in sink.pages]
        Counting.hits.clear()
        second = run_safe_scan(
            url, Settings(safe_scan_max_pages=300, safe_scan_workers=3), policy=T.policy_for(port),
            rdap_client=T.NO_RDAP, crawl_sink=MemorySink(), crawl_resume=(sink.state, saved),
        )
    finally:
        srv.shutdown()
    paths = [p for p in Counting.hits if p.startswith("/p/")]
    assert len(paths) == len(set(paths)), "a page was requested twice"
    done_before = {p.final_url.split("/p/")[1] for p in saved if "/p/" in p.final_url}
    assert not done_before & {x.split("/p/")[1] for x in paths}, "a page read in segment 1 was read again"
    assert second["crawl"]["pages_crawled"] >= Chain.N + 1 and second["crawl"]["coverage"]["complete"] is True


def test_memory_guard_stops_a_huge_crawl_honestly_and_a_finding_lists_only_the_first_pages(monkeypatch) -> None:  # noqa: ANN001
    import app.safescan.scan as SC

    monkeypatch.setattr(SC, "MAX_PAGES_PER_FINDING", 5)
    monkeypatch.setattr(SC, "MAX_TABLE_ROWS", 7)
    srv, port = T.start(Chain)
    try:
        rep = run_safe_scan(
            f"http://site.test:{port}/", Settings(safe_scan_max_pages=300, safe_scan_workers=3, safe_scan_max_held_mb=0.002),
            policy=T.policy_for(port), rdap_client=T.NO_RDAP,
        )
        full = run_safe_scan(
            f"http://site.test:{port}/", Settings(safe_scan_max_pages=300, safe_scan_workers=3), policy=T.policy_for(port), rdap_client=T.NO_RDAP,
        )
    finally:
        srv.shutdown()
    c = rep["crawl"]
    assert "memory guard" in (c["stopped_by"] or "") and c["coverage"]["complete"] is False and c["queue_left"] > 0
    assert c["pages_crawled"] < Chain.N
    assert len(full["pages"]) == 7 and full["crawl"]["pages_table_rows"] == 7 and full["crawl"]["pages_crawled"] > Chain.N
    n_all = full["crawl"]["pages_crawled"]
    csp = by_id(full, "no_csp")
    assert len(csp["pages"]) == 5 and 5 < csp["pages_total"] <= n_all


def test_a_sensitive_form_on_https_that_posts_to_another_site_is_labelled_for_the_visitor_and_a_plain_contact_form_is_only_listed() -> None:
    from app.safescan import analyzers as A
    from app.safescan.crawl import CrawledPage
    from app.safescan.scan import Findings

    def cp(url: str, body: str) -> CrawledPage:
        return CrawledPage(url=url, final_url=url, status=200, ok=True, error=None, depth=0, found_on=None, ttfb_ms=1, total_ms=2, html_bytes=len(body),
                           transferred_bytes=len(body), content_type="text/html", redirects=[], truncated=False, headers={}, cookies_set=[], page=parse_html(body, url),
                           is_html=True, secret_spots=[], error_spot=None, hops=[])

    pay = cp("https://shop.test/pay", '<form action="https://payments.other.test/charge" method="post"><input name="card_number" autocomplete="cc-number"></form>')
    contact = cp("https://shop.test/contact", '<form action="/send" method="post"><input type="email" name="email"><textarea name="msg"></textarea></form>')
    f = Findings()
    A._visitor_data(A.Add(f, "security"), [pay, contact])  # noqa: SLF001
    got = {x["id"]: x for x in f.items}
    assert set(got) == {"collects_visitor_data", "sensitive_form_other_site"}, set(got)
    assert got["sensitive_form_other_site"]["severity"] == "low" and "payments.other.test" in got["sensitive_form_other_site"]["title"]
    assert "payment card" in got["collects_visitor_data"]["title"] and "email address" in got["collects_visitor_data"]["title"]
    # a form that is only a contact form never raises a warning
    g = Findings()
    A._visitor_data(A.Add(g, "security"), [contact])  # noqa: SLF001
    assert [x["id"] for x in g.items] == ["collects_visitor_data"] and g.items[0]["severity"] == "info"
