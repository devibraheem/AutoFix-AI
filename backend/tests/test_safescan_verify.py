"""Verification agent against a real local web server whose pages CHANGE between the first and the second reading."""

from __future__ import annotations

import http.server
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import test_safescan as T  # noqa: E402

from app.safescan import verify as V  # noqa: E402
from app.safescan.crawl import page_from_fetch  # noqa: E402
from app.safescan.fetch import fetch_page  # noqa: E402
from app.safescan.perpage import page_findings  # noqa: E402
from app.safescan.scan import Findings, _accessibility  # noqa: E402

STATE = {"fixed": False}

PAGE_BAD = (
    '<!doctype html><html lang="en"><head><title>P</title></head><body><h1>x</h1>\n<img src="/a.png">\n<p>'
    + "word " * 60
    + "</p></body></html>"
)
PAGE_FIXED = PAGE_BAD.replace('<img src="/a.png">', '<img src="/a.png" alt="A">')


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):  # noqa: D102
        pass

    def do_GET(self):  # noqa: N802
        if self.path == "/flaky":
            code, body = (200, b"fine") if STATE["fixed"] else (500, b"boom")
        elif self.path == "/dead":
            code, body = 404, b"gone"
        elif self.path == "/page":
            code, body = 200, (PAGE_FIXED if STATE["fixed"] else PAGE_BAD).encode()
        elif self.path == "/stable":
            code, body = 200, PAGE_BAD.encode()
        else:
            code, body = 404, b"no"
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body)


def _report(base: str, pol) -> dict:
    t = Findings()
    for path in ("/page", "/stable"):
        cp = page_from_fetch(base + path, fetch_page(base + path, pol))
        _accessibility(t, cp.page, cp.final_url)
        page_findings(t, cp)
    items = [x for x in t.items if x["id"] == "images_without_alt"]

    def broken_loc(p):
        return {
            "page": base + "/page",
            "kind": "element",
            "what": "link",
            "line": None,
            "snippet": None,
            "selector": None,
            "url": base + p,
        }

    items += [
        {
            "id": "broken_links",
            "category": "usability",
            "severity": "low",
            "title": "t",
            "detail": "d",
            "evidence": None,
            "agent": "usability",
            "pages": [base + "/page"],
            "locations": [broken_loc("/flaky")],
            "locations_total": 1,
        },
        {
            "id": "broken_external_links",
            "category": "usability",
            "severity": "low",
            "title": "t",
            "detail": "d",
            "evidence": None,
            "agent": "usability",
            "pages": [base + "/page"],
            "locations": [broken_loc("/dead")],
            "locations_total": 1,
        },
        {
            "id": "readability_note",
            "category": "content",
            "severity": "info",
            "title": "t",
            "detail": "d",
            "evidence": None,
            "agent": "content",
            "pages": [],
            "locations": [],
            "locations_total": 0,
        },
        {
            "id": "js_console_errors",
            "category": "usability",
            "severity": "low",
            "title": "t",
            "detail": "d",
            "evidence": None,
            "agent": "browser",
            "pages": [base + "/page"],
            "locations": [],
            "locations_total": 0,
        },
        {
            "id": "quote_only",
            "category": "security",
            "severity": "low",
            "title": "t",
            "detail": "d",
            "evidence": None,
            "agent": "security",
            "pages": [base + "/page"],
            "locations": [
                {
                    "page": base + "/page",
                    "kind": "source",
                    "what": "w",
                    "line": 2,
                    "snippet": '<img src="/a.png">',
                    "selector": None,
                    "url": None,
                }
            ],
            "locations_total": 1,
        },
    ]
    return {"findings": items}


def test_verification_confirms_what_reproduces_and_doubts_what_vanishes():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    base = f"http://site.test:{port}"
    pol = T.policy_for(port)
    STATE["fixed"] = False
    rep = _report(base, pol)
    assert any(x["id"] == "images_without_alt" for x in rep["findings"])

    # second reading while nothing changed -> confirmed
    again = lambda pages: {("js_console_errors", pages[0])}  # noqa: E731
    s1 = V.verify_report(rep, pol, browser_recheck=again)
    by = {x["id"]: x["verification"]["status"] for x in rep["findings"]}
    assert by["images_without_alt"] == "confirmed"
    assert by["broken_links"] == "confirmed"  # /flaky still answers 500
    assert by["broken_external_links"] == "confirmed"  # /dead is still 404
    assert by["readability_note"] == "needs_review"
    assert by["js_console_errors"] == "confirmed"
    assert by["quote_only"] == "confirmed"
    assert s1["counts"]["confirmed"] >= 4 and s1["total"] == len(rep["findings"])

    # the site is fixed before the second reading -> suspected, never "confirmed"
    rep2 = _report(base, pol)  # the first reading, taken while the site was still broken
    STATE["fixed"] = True
    V.verify_report(rep2, pol, browser_recheck=lambda pages: set())
    by2 = {x["id"]: x["verification"]["status"] for x in rep2["findings"]}
    assert by2["broken_links"] == "suspected"  # /flaky answers 200 now
    assert by2["broken_external_links"] == "confirmed"
    assert by2["js_console_errors"] == "suspected"
    assert by2["quote_only"] == "suspected"  # the quoted <img> without alt is gone
    alt = next(x for x in rep2["findings"] if x["id"] == "images_without_alt")
    assert (
        alt["verification"]["status"] == "confirmed"
    )  # /stable still has the problem though /page was fixed
    assert "1 of 2 page(s)" in alt["verification"]["detail"]
    assert all(
        x["verification"]["status"] in {"confirmed", "suspected", "needs_review"} for x in rep2["findings"]
    )
    srv.shutdown()


def test_browser_findings_are_needs_review_when_no_browser_pass_is_available():
    rep = {
        "findings": [
            {"id": "broken_images", "agent": "browser", "pages": ["https://a.test/"], "locations": []}
        ]
    }
    s = V.verify_report(rep, browser_recheck=None)
    assert rep["findings"][0]["verification"]["status"] == "needs_review" and s["counts"]["needs_review"] == 1
