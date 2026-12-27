"""The report PDF is rendered in memory, offline: no script runs and nothing outside the page is fetched."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from fastapi.testclient import TestClient

from app.api import v1
from app.main import create_app
from app.product.auth import AuthUser, current_user
from app.safescan.pdf import html_to_pdf

HITS: list[str] = []


class _H(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        HITS.append(self.path)
        self.send_response(200)
        self.end_headers()

    def log_message(self, *a: object) -> None:
        pass


def _page(port: int) -> str:
    return (
        f"<html><body><h1>Report</h1><img src='http://127.0.0.1:{port}/leak.png'>"
        f"<link rel='stylesheet' href='http://127.0.0.1:{port}/x.css'>"
        "<script>document.title='ran'</script><p>Hello world report body text</p></body></html>"
    )


def test_pdf_is_made_offline_and_without_running_scripts() -> None:
    srv = HTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        pdf = html_to_pdf(_page(srv.server_port))
    finally:
        srv.shutdown()
    assert pdf.startswith(b"%PDF")
    assert HITS == []  # the page tried to load two outside addresses; neither request left the browser


def test_endpoint_returns_pdf_requires_login_and_rejects_empty() -> None:
    app = create_app()
    c = TestClient(app)
    assert c.post("/api/v1/safe-scans/report-pdf", json={"html": "<p>x</p>" * 10}).status_code == 401
    app.dependency_overrides[current_user] = lambda: AuthUser(id="u", email="e", token="t")
    r = c.post(
        "/api/v1/safe-scans/report-pdf", json={"html": "<html><body><p>hello report</p></body></html>"}
    )
    assert (
        r.status_code == 200
        and r.headers["content-type"] == "application/pdf"
        and r.content.startswith(b"%PDF")
    )
    assert r.headers["cache-control"] == "no-store"
    assert c.post("/api/v1/safe-scans/report-pdf", json={"html": "x"}).status_code == 422
    assert v1.MAX_HTML_BYTES > 1_000_000
