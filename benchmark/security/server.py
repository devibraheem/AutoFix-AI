"""Security benchmark site for AutoFix AI Phase 6B (stdlib + `cryptography`, binds 127.0.0.1 only).

Two profiles of the SAME application, so that detection and control (no false alarm) can both be tested:

  insecure   deliberately weak CONFIGURATION: no CSP / X-Frame-Options / X-Content-Type-Options / Referrer-Policy,
             version-disclosing Server and X-Powered-By headers, session cookie without HttpOnly/Secure/SameSite, a loosely
             scoped cookie, wildcard CORS with credentials on /api/data, a password form served without TLS, a directory
             listing, a stack trace on /error, an HTML comment with a (fake) credential hint, a private IP in the markup,
             an external script without Subresource Integrity, a library file with an outdated version banner.
  secure     the control: strict security headers, hardened cookies, no version banner, no directory listing, same-origin only.

Optional TLS (`tls=` argument): "selfsigned" (valid dates), "expired" (not_after in the past), "legacy" (TLS 1.0/1.1 only, if the
local OpenSSL still allows it). A fresh throw-away key and certificate are generated per server start; nothing is persisted.

Nothing here is an exploit: there are no vulnerable code paths (no injection, no auth bypass). The weaknesses are configuration and
information exposure only. `server.requests` records (method, path) so tests can prove which requests a scanner issued.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import ssl
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

_PAGE = (
    "<!doctype html><html lang='en'><head><meta charset='utf-8'><title>{title}</title></head><body>"
    "<h1>{title}</h1><nav><a href='/'>Home</a> <a href='/login'>Login</a> <a href='/account'>Account</a> "
    "<a href='/about'>About</a> <a href='/files/'>Files</a> <a href='/error'>Status</a> <a href='/api/data'>API</a></nav>{body}</body></html>"
)

_INSECURE_ONLY = {
    "/": (
        "<p>Welcome to the demo shop.</p><!-- TODO: remove debug login before release, demo password=hunter2-demo -->"
        "<script src='/static/jquery-1.8.1.min.js'></script>"
        "<script src='http://cdn.benchmark-external.test/lib.js'></script>"
        "<p>Backend node: 10.20.30.40 (internal)</p>"
        "<a href='http://127.0.0.1:1/' target='_blank'>partner</a>"
    ),
}


def make_cert(common_name: str = "localhost", *, expired: bool = False) -> tuple[bytes, bytes]:
    """Throw-away self-signed certificate (PEM cert, PEM key) valid for localhost/127.0.0.1."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = dt.datetime.now(dt.UTC)
    start, end = (now - dt.timedelta(days=400), now - dt.timedelta(days=35)) if expired else (now - dt.timedelta(days=1), now + dt.timedelta(days=90))
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()),
    )


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    profile = "insecure"
    scheme = "http"
    requests: list[tuple[str, str]]

    def log_message(self, *a) -> None:  # noqa: ANN002
        pass

    # --- helpers
    @property
    def secure(self) -> bool:
        return self.profile == "secure"

    def _send(self, status: int, body: str, ctype: str = "text/html; charset=utf-8", extra: list[tuple[str, str]] | None = None) -> None:
        data = body.encode()
        self.send_response_only(status)
        self.send_header("Date", self.date_time_string())
        if self.secure:
            for k, v in (
                ("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"),
                ("X-Frame-Options", "DENY"), ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
                ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"), ("Cross-Origin-Opener-Policy", "same-origin"),
                ("Cross-Origin-Resource-Policy", "same-origin"), ("Cache-Control", "no-store"),
            ):
                self.send_header(k, v)
            if self.scheme == "https":
                self.send_header("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
        else:
            self.send_header("Server", "Apache/2.4.29 (Ubuntu)")
            self.send_header("X-Powered-By", "PHP/5.6.40")
        for k, v in extra or []:
            self.send_header(k, v)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _cookies(self) -> list[tuple[str, str]]:
        if self.secure:
            return [("Set-Cookie", "__Host-session=s3cure-demo-token; Path=/; Secure; HttpOnly; SameSite=Strict")]
        return [
            ("Set-Cookie", "session=demo-session-token-1234; Path=/"),
            ("Set-Cookie", "prefs=dark; Path=/; Domain=127.0.0.1"),
        ]

    # --- routes
    def do_GET(self) -> None:  # noqa: N802
        self.requests.append((self.command, self.path))
        path = self.path.split("?")[0]
        if path == "/":
            body = "<p>Welcome to the demo shop.</p>" + (_INSECURE_ONLY["/"] if not self.secure else "")
            self._send(200, _PAGE.format(title="Demo shop", body=body), extra=self._cookies())
        elif path == "/login":
            form = (
                "<form method='post' action='/login'><label>User <input name='user'></label>"
                "<label>Password <input type='password' name='password'></label><button type='submit'>Sign in</button></form>"
            )
            self._send(200, _PAGE.format(title="Login", body=form), extra=self._cookies())
        elif path == "/account":
            self._send(200, _PAGE.format(title="Account", body="<p>Account overview (demo data).</p>"), extra=self._cookies())
        elif path == "/about":
            self._send(200, _PAGE.format(title="About", body="<p>About this benchmark site.</p>"))
        elif path == "/api/data":
            extra = [("Access-Control-Allow-Origin", "https://app.example.test")] if self.secure else [
                ("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Credentials", "true")]
            self._send(200, '{"items":[1,2,3]}', "application/json", extra)
        elif path == "/files/" and not self.secure:
            self._send(200, "<html><head><title>Index of /files/</title></head><body><h1>Index of /files/</h1><pre><a href='../'>Parent Directory</a>\n"
                       "<a href='report.txt'>report.txt</a>\n</pre></body></html>")
        elif path == "/error":
            if self.secure:
                self._send(500, _PAGE.format(title="Error", body="<p>Something went wrong.</p>"))
            else:
                trace = ("Traceback (most recent call last):\n  File \"/srv/app/views.py\", line 88, in render\n    row = db.fetch(query)\n"
                         "  File \"/srv/app/db.py\", line 41, in fetch\n    raise OperationalError('no such table: orders')\nsqlite3.OperationalError: no such table: orders")
                self._send(500, f"<html><head><title>500</title></head><body><pre>{trace}</pre></body></html>")
        elif path == "/static/jquery-1.8.1.min.js" and not self.secure:
            self._send(200, "/*! jQuery v1.8.1 jquery.com | jquery.org/license */\nwindow.jQuery={fn:{jquery:'1.8.1'}};", "application/javascript")
        elif path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow:\n", "text/plain")
        else:
            self._send(404, _PAGE.format(title="Not found", body="<p>Not found.</p>"))

    do_HEAD = do_GET  # noqa: N815 - same headers, no body (see _send)

    def do_POST(self) -> None:  # noqa: N802
        self.requests.append(("POST", self.path))
        self._send(405, "no", "text/plain")


class SecurityBenchmarkServer:
    def __init__(self, port: int = 0, profile: str = "insecure", tls: str | None = None) -> None:
        assert profile in ("insecure", "secure")
        self.profile, self.tls = profile, tls
        self.requests: list[tuple[str, str]] = []
        handler = type("H", (_Handler,), {"profile": profile, "scheme": "https" if tls else "http", "requests": self.requests})
        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), handler)
        self._tmp = None
        if tls:
            self._tmp = tempfile.TemporaryDirectory()
            cert, key = make_cert(expired=(tls == "expired"))
            c, k = Path(self._tmp.name, "c.pem"), Path(self._tmp.name, "k.pem")
            c.write_bytes(cert)
            k.write_bytes(key)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            if tls == "legacy":
                ctx.set_ciphers("ALL:@SECLEVEL=0")
                ctx.minimum_version, ctx.maximum_version = ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1
            ctx.load_cert_chain(str(c), str(k))
            self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def port(self) -> int:
        return int(self.httpd.server_address[1])

    @property
    def url(self) -> str:
        return f"{'https' if self.tls else 'http'}://127.0.0.1:{self.port}"

    def start(self) -> SecurityBenchmarkServer:
        self.thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        if self._tmp:
            self._tmp.cleanup()


if __name__ == "__main__":
    prof = sys.argv[1] if len(sys.argv) > 1 else "insecure"
    s = SecurityBenchmarkServer(int(sys.argv[2]) if len(sys.argv) > 2 else 8821, prof, sys.argv[3] if len(sys.argv) > 3 else None).start()
    print(f"security benchmark ({prof}) on {s.url} (Ctrl+C to stop)")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        s.stop()
