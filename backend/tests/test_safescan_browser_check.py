"""Rendered-page check against a real local site opened in a real browser: nothing is mocked except the address policy that lets the test reach 127.0.0.1."""

from __future__ import annotations

import http.server
import threading

import pytest

from app.config.settings import Settings
from app.safescan import browser_check as bc
from app.safescan.design import PublicWebPolicy

PNG_BAD = b"not really a png"

HOME = """<!doctype html><html lang="en"><head><title>Home</title><link rel="stylesheet" href="/missing.css"></head>
<body><h1>Welcome</h1><p>Plain page with enough text to be a real page. %s</p>
<img id="hero" src="/hero.png" alt="Hero"><img src="/bad.png" alt="Bad"><a href="/app">App</a>
<script>console.error("boom from the page"); setTimeout(function(){ throw new Error("late crash"); }, 50);</script></body></html>""" % (
    "word " * 80
)

APP = """<!doctype html><html lang="en"><head><title>App</title></head><body><div id="root"></div><script src="/app.js"></script></body></html>"""
APP_JS = (
    """document.getElementById('root').innerHTML = '<h1>Built by script</h1><p>%s</p><a href="/only-after-js">Hidden link</a>';"""
    % ("rendered text " * 60)
)


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):  # noqa: D102
        pass

    def do_GET(self):  # noqa: N802
        routes = {
            "/": ("text/html", HOME.encode()),
            "/app": ("text/html", APP.encode()),
            "/app.js": ("application/javascript", APP_JS.encode()),
            "/bad.png": ("image/png", PNG_BAD),
        }
        if self.path in routes:
            ct, body = routes[self.path]
            self.send_response(200)
            self.send_header("Content-Type", ct)
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"nope")


@pytest.fixture()
def site(monkeypatch):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    pol = PublicWebPolicy(dev_local_targets=frozenset({f"127.0.0.1:{port}"}), allow_dev_local=True)
    monkeypatch.setattr(bc, "_policy", lambda: pol)
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()


def test_browser_check_finds_what_only_a_browser_sees(site):
    report = {
        "url": site + "/",
        "final_url": site + "/",
        "pages": [
            {"url": site + "/", "ok": True, "status": 200, "text_chars": 500, "js_required": False},
            {"url": site + "/app", "ok": True, "status": 200, "text_chars": 0, "js_required": True},
        ],
    }
    res = bc.run_browser_check(report, Settings())
    assert res["status"] == "completed", res
    assert [p["url"] for p in res["pages"]][0] == site + "/app"  # JavaScript pages are opened first
    ids = {f["id"]: f for f in res["findings"]}
    assert {
        "js_console_errors",
        "js_uncaught_errors",
        "failed_resources",
        "broken_images",
        "content_built_by_script",
    } <= set(ids)
    imgs = ids["broken_images"]["locations"]
    assert {x["url"] for x in imgs} == {site + "/hero.png", site + "/bad.png"}
    hero = next(x for x in imgs if x["url"].endswith("hero.png"))
    assert hero["selector"] == "img#hero" and "404" in hero["what"]
    bad = next(x for x in imgs if x["url"].endswith("bad.png"))
    assert "decode" in bad["what"]
    assert any("missing.css" in (x["url"] or "") for x in ids["failed_resources"]["locations"])
    assert res["js_links_total"] >= 1 and any(u.endswith("/only-after-js") for u in res["js_links"])
    assert all(f["agent"] == "browser" for f in res["findings"])


def test_nothing_is_reported_for_a_clean_page(site, monkeypatch):
    class Clean(H):
        def do_GET(self):  # noqa: N802
            body = (
                "<!doctype html><html lang='en'><head><title>t</title></head><body><h1>Clean</h1><p>"
                + "clean text " * 100
                + "</p></body></html>"
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Clean)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    pol = PublicWebPolicy(dev_local_targets=frozenset({f"127.0.0.1:{port}"}), allow_dev_local=True)
    monkeypatch.setattr(bc, "_policy", lambda: pol)
    u = f"http://127.0.0.1:{port}/"
    res = bc.run_browser_check(
        {"url": u, "final_url": u, "pages": [{"url": u, "ok": True, "status": 200, "text_chars": 1000}]},
        Settings(),
    )
    srv.shutdown()
    assert res["status"] == "completed" and res["findings"] == []


def test_private_address_is_refused_by_default_policy():
    res = bc.run_browser_check(
        {
            "url": "http://127.0.0.1:9/",
            "final_url": "http://127.0.0.1:9/",
            "pages": [{"url": "http://127.0.0.1:9/", "ok": True, "status": 200}],
        },
        Settings(),
    )
    assert res["status"] == "failed"
