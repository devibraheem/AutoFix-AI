"""Issue viewer data from a real browser: boxes come from the live page, a missing element gets no box, and a page outside the scan is refused."""

from __future__ import annotations

import base64
import http.server
import threading

import pytest

from app.safescan import page_view as pv
from app.safescan.design import PublicWebPolicy

HTML = """<!doctype html><html><head><title>t</title><style>body{margin:0}#hero{display:block;margin:200px 0 0 50px}.hidden{display:none}</style></head>
<body><h1>Title</h1><img id="hero" src="/hero.png" width="300" height="120" alt="">
<p>text</p><input type="text" name="secret" value="my-password-value"><a class="hidden" href="/x">hid</a></body></html>"""


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):  # noqa: D102
        pass

    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(HTML.encode())


@pytest.fixture()
def site(monkeypatch):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    pol = PublicWebPolicy(dev_local_targets=frozenset({f"127.0.0.1:{port}"}), allow_dev_local=True)
    monkeypatch.setattr(pv, "_policy", lambda: pol)
    yield f"http://127.0.0.1:{port}/"
    srv.shutdown()


def _loc(page, kind, sel, what="w"):
    return {
        "page": page,
        "kind": kind,
        "what": what,
        "line": 3,
        "snippet": None,
        "selector": sel,
        "url": None,
    }


def test_markers_use_real_boxes_and_split_out_what_cannot_be_circled(site):
    f = lambda i, sev, locs: {"id": i, "title": i, "severity": sev, "locations": locs}  # noqa: E731
    rep = {
        "url": site,
        "final_url": site,
        "findings": [
            f("images_without_alt", "medium", [_loc(site, "element", "img#hero")]),
            f("ghost", "high", [_loc(site, "element", "img#not-there")]),
            f("hidden_link", "low", [_loc(site, "element", "a.hidden")]),
            f("no_csp", "low", [_loc(site, "header", None)]),
            f("elsewhere", "low", [_loc(site + "other", "element", "img#hero")]),
        ],
    }
    v = pv.build_view(rep, site, "desktop")
    assert v["status"] == "ok", v
    assert (
        v["image"].startswith("data:image/jpeg;base64,")
        and len(base64.b64decode(v["image"].split(",")[1])) > 1000
    )
    assert [m["id"] for m in v["markers"]] == ["images_without_alt"] and v["markers"][0]["n"] == 1
    box = v["markers"][0]["boxes"][0]
    assert (
        box["x"] == 50 and box["w"] == 300 and box["h"] == 120 and box["y"] > 200
    )  # the real element, not a guess
    assert {m["id"] for m in v["not_found"]} == {"ghost", "hidden_link"}  # no box is invented
    assert [m["id"] for m in v["unplaced"]] == ["no_csp"]
    assert "elsewhere" not in str(v)


def test_mobile_viewport_and_other_origin_refusal(site):
    rep = {"url": site, "final_url": site, "findings": []}
    assert pv.build_view(rep, site, "mobile")["width"] < 600
    bad = pv.build_view(rep, "http://127.0.0.1:1/", "desktop")
    assert bad["status"] == "failed" and bad["image"] is None


def test_a_site_that_refuses_the_browser_still_lists_every_issue_with_its_place(monkeypatch):
    class Refuse(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):  # noqa: D102
            pass

        def do_GET(self):  # noqa: N802
            self.send_response(403)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"blocked")

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Refuse)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    pol = PublicWebPolicy(dev_local_targets=frozenset({f"127.0.0.1:{port}"}), allow_dev_local=True)
    monkeypatch.setattr(pv, "_policy", lambda: pol)
    u = f"http://127.0.0.1:{port}/"
    rep = {
        "url": u,
        "final_url": u,
        "findings": [
            {
                "id": "images_without_alt",
                "title": "Images have no alt",
                "severity": "medium",
                "locations": [_loc(u, "element", "img#a")],
            },
            {"id": "no_csp", "title": "No CSP", "severity": "low", "locations": [_loc(u, "header", None)]},
        ],
    }
    v = pv.build_view(rep, u, "desktop")
    srv.shutdown()
    assert v["status"] == "failed" and v["image"] is None
    assert "refused our automated browser (HTTP 403)" in v["error"]
    assert {m["id"] for m in v["unplaced"]} == {"images_without_alt", "no_csp"}, (
        "no issue may disappear because no picture could be made"
    )
