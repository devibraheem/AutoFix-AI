"""Performance benchmark site for AutoFix AI Phase 6C (stdlib only, binds 127.0.0.1).

Two profiles of the SAME page so that detection and the "nothing wrong" control can both be tested with real Lighthouse audits:

  slow       deliberately slow / wasteful: 700 ms server delay, uncompressed 100 KB HTML, a render-blocking 250 KB unminified script in <head>
             (mostly unused code, plus a 450 ms long task after load), a render-blocking 120 KB stylesheet, a 2 MB random-noise PNG shown at
             400 px as the largest element (no width/height), three more large images far below the fold loaded eagerly, a banner injected
             after 400 ms that pushes the content down (layout shift), 12 small blocking scripts, no cache headers.
  optimized  the same content done properly: gzip, small HTML, tiny deferred script, small PNG with explicit dimensions, lazy below-the-fold
             images, reserved banner space (no shift), long cache lifetime for static files, no artificial delay.

Extra routes: /blank (an empty page: Lighthouse cannot compute LCP -> unavailable metric), /hang (never answers within a test's patience: timeout test).
`server.hits` counts requests per path. Nothing here is hostile: only slow, big and badly ordered, on purpose.
"""

from __future__ import annotations

import gzip
import random
import struct
import sys
import threading
import time
import zlib
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def _png(width: int, height: int, rows) -> bytes:  # noqa: ANN001
    def chunk(tag: bytes, data: bytes) -> bytes:
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    raw = b"".join(b"\x00" + rows(y) for y in range(height))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b"")


_rng = random.Random(1234)
NOISE_PNG = _png(1000, 700, lambda y: _rng.randbytes(3000))  # incompressible: ~2.1 MB
SMALL_PNG = _png(400, 250, lambda y: bytes(((x // 40) * 25, (y // 25) * 25, 128)[i] for x in range(400) for i in range(3)))  # banded colours: ~1 KB


def _filler_js(kb: int) -> str:
    out = ["/* generated benchmark script: verbose, unminified and mostly unused on purpose */"]
    i = 0
    while sum(len(s) for s in out) < kb * 1024:
        out.append(f"function unusedFeature{i}(input) {{\n  // helper number {i}: never called by the page\n  var result = [];\n  for (var k = 0; k < input.length; k++) {{\n    result.push(input[k] * {i} + {i % 7});\n  }}\n  return result;\n}}\n")
        i += 1
    return "\n".join(out)


def _filler_css(kb: int) -> str:
    out = ["/* generated benchmark stylesheet: mostly unused rules on purpose */", "body{margin:0;font:16px/1.5 Arial,sans-serif;color:#222}"]
    i = 0
    while sum(len(s) for s in out) < kb * 1024:
        out.append(f".unused-widget-{i} {{\n  color: #{(i * 2654435761) % 0xFFFFFF:06x};\n  margin: {i % 9}px;\n  padding: {i % 5}px;\n  border: 1px solid #ccc;\n}}\n")
        i += 1
    return "\n".join(out)


SLOW_JS = _filler_js(250) + (
    "\n/* after load: a long task, then a banner that pushes the content down (layout shift after first paint) */\n"
    "window.addEventListener('load', function () {\n"
    "  setTimeout(function () { var t = Date.now(); while (Date.now() - t < 450) {} }, 300);\n"
    "  setTimeout(function () { var b = document.createElement('div'); b.id = 'promo'; b.style.cssText = 'background:#ffd54f;padding:70px 16px;font-weight:bold';"
    " b.textContent = 'Limited offer! Free shipping today'; document.body.insertBefore(b, document.body.firstChild); }, 900);\n"
    "});\n"
)
SLOW_CSS = _filler_css(120)
OPT_JS = "document.documentElement.className += ' js';\n"
OPT_CSS = "body{margin:0;font:16px/1.5 Arial,sans-serif;color:#222}h1{margin:16px}.hero{display:block;margin:16px}#promo{height:120px;background:#ffd54f}"
PARAGRAPH = "<p>Quarterly overview of regional usage, delivery times and customer support volume across all product lines.</p>\n"


def page_slow() -> bytes:
    scripts = "".join(f"<script src='/static/small{i}.js'></script>\n" for i in range(12))
    lower = "".join(f"<img src='/static/photo{i}.png?v=1' alt='report image {i}' style='width:400px;display:block;margin:900px 0 0'>\n" for i in range(3))
    body = (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'><title>Usage report (slow)</title>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<link rel='stylesheet' href='/static/big.css'><script src='/static/app.js'></script>" + scripts + "</head><body>"
        "<h1>Usage report</h1><img src='/static/hero.png' alt='Usage overview' style='width:400px;display:block'>\n"
        + PARAGRAPH * 450 + lower + "</body></html>")
    return body.encode()


def page_optimized() -> bytes:
    lower = "".join(f"<img src='/static/small.png?v=1' loading='lazy' width='400' height='250' alt='report image {i}' style='display:block;margin:900px 0 0'>\n" for i in range(3))
    body = (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'><title>Usage report (optimized)</title>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<style>" + OPT_CSS + "</style><script src='/static/app.js' defer></script></head><body>"
        "<div id='promo' role='note'>Limited offer! Free shipping today</div><h1>Usage report</h1>"
        "<img class='hero' src='/static/hero.png' width='400' height='250' alt='Usage overview' fetchpriority='high'>\n"
        + PARAGRAPH * 6 + lower + "</body></html>")
    return body.encode()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    profile = "slow"
    hits: Counter
    methods: Counter

    def log_message(self, *a) -> None:  # noqa: ANN002
        pass

    def _send(self, body: bytes, ctype: str, *, cache: str | None, compress: bool) -> None:
        enc = None
        if compress and "gzip" in (self.headers.get("Accept-Encoding") or "") and len(body) > 200:
            body, enc = gzip.compress(body, 6), "gzip"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if enc:
            self.send_header("Content-Encoding", enc)
            self.send_header("Vary", "Accept-Encoding")
        if cache:
            self.send_header("Cache-Control", cache)
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?")[0]
        self.hits[path] += 1
        self.methods[self.command] += 1
        slow = self.profile == "slow"
        static_cache = None if slow else "public, max-age=31536000, immutable"
        if path == "/":
            if slow:
                time.sleep(0.7)
            self._send(page_slow() if slow else page_optimized(), "text/html; charset=utf-8", cache=None if slow else "no-cache", compress=not slow)
        elif path == "/blank":
            self._send(b"<!doctype html><html><head><title>blank</title></head><body></body></html>", "text/html; charset=utf-8", cache=None, compress=False)
        elif path == "/hang":
            time.sleep(120)
        elif path == "/static/app.js":
            self._send((SLOW_JS if slow else OPT_JS).encode(), "application/javascript", cache=static_cache, compress=not slow)
        elif path == "/static/big.css" and slow:
            time.sleep(0.3)
            self._send(SLOW_CSS.encode(), "text/css", cache=None, compress=False)
        elif path.startswith("/static/small") and path.endswith(".js"):
            self._send(b"/* tiny */\n", "application/javascript", cache=static_cache, compress=False)
        elif path == "/static/hero.png":
            self._send(NOISE_PNG if slow else SMALL_PNG, "image/png", cache=static_cache, compress=False)
        elif path.startswith("/static/photo") and slow:
            self._send(NOISE_PNG, "image/png", cache=None, compress=False)
        elif path == "/static/small.png":
            self._send(SMALL_PNG, "image/png", cache=static_cache, compress=False)
        elif path == "/health":
            self._send(b'{"ok":true}', "application/json", cache=None, compress=False)
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()

    do_HEAD = do_GET  # noqa: N815


class PerfBenchmarkServer:
    def __init__(self, port: int = 0, profile: str = "slow") -> None:
        assert profile in ("slow", "optimized")
        self.profile = profile
        self.hits: Counter = Counter()
        self.methods: Counter = Counter()
        handler = type("H", (_Handler,), {"profile": profile, "hits": self.hits, "methods": self.methods})
        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), handler)
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def port(self) -> int:
        return int(self.httpd.server_address[1])

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> PerfBenchmarkServer:
        self.thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


if __name__ == "__main__":
    s = PerfBenchmarkServer(int(sys.argv[2]) if len(sys.argv) > 2 else 8831, sys.argv[1] if len(sys.argv) > 1 else "slow").start()
    print(f"performance benchmark ({s.profile}) on {s.url} (Ctrl+C to stop)")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        s.stop()
