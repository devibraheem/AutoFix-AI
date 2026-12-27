"""Phase 10 Safe Scan. Real HTTP and TLS against local servers that behave like specific kinds of sites (redirect chains, a password form that posts over http, expired and untrusted
certificates, slow and oversized responses), the SSRF guard with real resolver output, RDAP / Safe Browsing parsing against stand-in transports, and one live check against the real
internet (skipped when offline). The tests use a policy object that treats loopback as public: the production code path (API) never builds such a policy."""

from __future__ import annotations

import gzip
import http.server
import socket
import ssl
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app.config.settings import Settings
from app.safescan import reputation, run_safe_scan
from app.safescan.fetch import fetch_page
from app.safescan.guard import PublicPolicy, check_public_url, normalize
from app.safescan.html_checks import parse_html
from app.safescan.scan import summarize
from app.security.target_guard import TargetNotAllowed

GOOD_HTML = """<!doctype html><html lang="en"><head><title>Shop</title><meta name="viewport" content="width=device-width"></head>
<body><h1>Shop</h1><h2>Items</h2><img src="a.png" alt="A"><label for="q">Search</label><input id="q" type="text"><button>Go</button><a href="/x">Products</a></body></html>"""

BAD_HTML = """<html><head><meta http-equiv="refresh" content="5; url=http://elsewhere.test/land"></head><body>
<h3>Sign in</h3><img src="a.png"><img src="b.png" alt="">
<form action="http://collector.test/steal" method="post"><input type="text" name="u"><input type="password" name="p"><button></button></form>
<a href="https://other.test/"></a><iframe src="https://tracker.test/x" width="0" height="0"></iframe>
<script src="http://cdn.test/a.js"></script></body></html>"""


class Site(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a) -> None:  # noqa: ANN002
        pass

    def _send(
        self,
        code: int,
        body: bytes,
        ctype: str = "text/html; charset=utf-8",
        headers: dict[str, str] | None = None,
        cookies: list[str] | None = None,
    ) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        for c in cookies or []:
            self.send_header("Set-Cookie", c)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        port = self.server.server_address[1]
        path = self.path.split("?")[0]
        if path == "/good":
            self._send(
                200,
                GOOD_HTML.encode(),
                headers={
                    "Strict-Transport-Security": "max-age=31536000",
                    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "no-referrer",
                },
            )
        elif path == "/bad":
            self._send(
                200,
                BAD_HTML.encode(),
                headers={"Server": "nginx/1.18.0"},
                cookies=["sessionid=abc; Path=/", "theme=dark; Path=/; Secure; HttpOnly; SameSite=Lax"],
            )
        elif path == "/r1":
            self._send(302, b"", headers={"Location": "/r2"})
        elif path == "/r2":
            self._send(302, b"", headers={"Location": f"http://hop.test:{port}/final"})
        elif path == "/final":
            self._send(200, GOOD_HTML.encode())
        elif path == "/to-internal":
            self._send(302, b"", headers={"Location": f"http://internal.test:{port}/secret"})
        elif path == "/loop":
            self._send(302, b"", headers={"Location": "/loop"})
        elif path == "/slow":
            time.sleep(2.5)
            self._send(200, b"late")
        elif path == "/big":
            self._send(200, b"<html><body>" + b"x" * 3_000_000 + b"</body></html>")
        elif path == "/json":
            self._send(200, b'{"a": 1}', ctype="application/json")
        elif path == "/gzip":
            self._send(200, gzip.compress(GOOD_HTML.encode() * 400), headers={"Content-Encoding": "gzip"})
        else:
            self._send(404, b"nope")


def start(handler=Site, ctx: ssl.SSLContext | None = None) -> tuple[http.server.ThreadingHTTPServer, int]:  # noqa: ANN001
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    if ctx:
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def policy_for(
    port: int, names: dict[str, str] | None = None, blocked: set[str] | None = None
) -> PublicPolicy:
    table = {"site.test": "127.0.0.1", "hop.test": "127.0.0.1", "localhost": "127.0.0.1", **(names or {})}
    return PublicPolicy(
        allowed_ports=frozenset({port, 80, 443}),
        resolver=lambda h, p: [table[h]] if h in table else (_ for _ in ()).throw(OSError("no such host")),
        is_public=lambda ip: ip not in (blocked or set()),
    )


@pytest.fixture(scope="module")
def site():  # noqa: ANN201
    srv, port = start()
    yield port
    srv.shutdown()


def scan(port: int, path: str, **kw):  # noqa: ANN003, ANN201
    pol = kw.pop("policy", None) or policy_for(port)
    return run_safe_scan(
        f"http://site.test:{port}{path}",
        Settings(safe_scan_timeout_seconds=kw.pop("timeout", 10.0)),
        policy=pol,
        rdap_client=kw.pop("rdap", NO_RDAP),
        **kw,
    )


NO_RDAP = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404)))


def ids(rep: dict) -> set[str]:
    return {f["id"] for f in rep["findings"]}


# ---------------------------------------------------------------------------------------------------- SSRF guard (real resolver output)
@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",
        "http://localhost/",
        "http://[::1]/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5:8080/",
        "http://192.168.1.1/",
        "http://2130706433/",
        "http://0x7f.1/",
        "http://[::ffff:127.0.0.1]/",
        "http://100.64.0.1/",
        "http://0.0.0.0/",
    ],
)
def test_guard_refuses_every_non_public_spelling(url: str) -> None:
    with pytest.raises(TargetNotAllowed):
        check_public_url(url)


@pytest.mark.parametrize(
    "url,kind",
    [
        ("ftp://example.com/", "invalid"),
        ("http://user:pw@example.com/", "invalid"),
        ("file:///etc/passwd", "invalid"),
        ("javascript:alert(1)", "invalid"),
        ("http:///nohost", "invalid"),
        ("http://example.com:22/", "forbidden"),
        ("https://example.com:6379/", "forbidden"),
        ("http://example.com/" + "a" * 2100, "invalid"),
    ],
)
def test_guard_refuses_bad_schemes_credentials_ports_and_long_urls(url: str, kind: str) -> None:
    with pytest.raises(TargetNotAllowed) as e:
        check_public_url(url)
    assert e.value.kind == kind


def test_guard_accepts_a_public_address_and_normalizes_bare_hosts() -> None:
    t = check_public_url("https://example.org", PublicPolicy(resolver=lambda h, p: ["93.184.216.34"]))
    assert t.host == "example.org" and t.port == 443 and t.origin == "https://example.org"
    assert (
        normalize("example.com/path") == "https://example.com/path"
        and normalize(" http://a.b ") == "http://a.b"
    )


def test_a_name_resolving_to_both_public_and_private_is_refused() -> None:
    with pytest.raises(TargetNotAllowed, match="non-public"):
        check_public_url(
            "https://mixed.test", PublicPolicy(resolver=lambda h, p: ["93.184.216.34", "10.1.2.3"])
        )


def test_redirect_to_an_internal_host_is_stopped_before_any_request_is_sent(site: int) -> None:
    seen: list[str] = []

    class Spy(Site):
        def do_GET(self) -> None:  # noqa: N802
            seen.append(self.path)
            super().do_GET()

    internal, iport = start(Spy)
    try:
        pol = policy_for(iport, names={"internal.test": "127.0.0.9"}, blocked={"127.0.0.9"})
        rep = run_safe_scan(
            f"http://site.test:{iport}/to-internal", Settings(), policy=pol, rdap_client=NO_RDAP
        )
        assert rep["status"] == "unreachable" and "blocked_hop" in ids(rep)
        assert seen == ["/to-internal"], (
            "only the first (public) hop was requested; the internal address was never contacted"
        )
    finally:
        internal.shutdown()


def test_the_request_goes_to_the_checked_address_even_if_dns_changes(site: int) -> None:
    answers = iter([["127.0.0.1"], ["10.9.9.9"], ["10.9.9.9"]])
    pol = PublicPolicy(
        allowed_ports=frozenset({site}),
        resolver=lambda h, p: next(answers),
        is_public=lambda ip: ip == "127.0.0.1",
    )
    r = fetch_page(f"http://rebind.test:{site}/good", pol)
    assert r.ok and r.hops[0].ip == "127.0.0.1", (
        "connected to the address that passed the check; a later DNS answer is irrelevant"
    )


def test_a_refused_start_url_raises_so_the_api_can_answer_4xx() -> None:
    with pytest.raises(TargetNotAllowed):
        run_safe_scan("http://127.0.0.1:8000/", Settings())


# ---------------------------------------------------------------------------------------------------- the checks
def test_a_clean_page_has_no_trust_or_accessibility_findings(site: int) -> None:
    rep = scan(site, "/good")
    assert rep["status"] == "completed" and rep["page"]["title"] == "Shop"
    assert not [
        f for f in rep["findings"] if f["category"] in ("accessibility",) and f["severity"] != "info"
    ], rep["findings"]
    assert {"no_csp", "no_hsts", "no_clickjacking_protection"}.isdisjoint(ids(rep)), (
        "the security headers that the page sets must not be reported missing"
    )
    trust = {f["id"] for f in rep["findings"] if f["category"] == "trust" and f["severity"] != "info"}
    assert trust == {"no_https"}, "the only real signal is that this test server speaks plain http"
    assert rep["summary"]["level"] == "some_concerns" and rep["summary"]["trust_score"] == 2


def test_a_suspicious_page_produces_the_expected_trust_security_and_accessibility_findings(site: int) -> None:
    rep = scan(site, "/bad")
    got = ids(rep)
    assert {
        "no_https",
        "login_form",
        "password_on_http",
        "password_posts_elsewhere",
        "hidden_iframe",
        "meta_refresh_other_site",
        "cookie_flags",
        "version_disclosure",
        "no_csp",
    } <= got, got
    assert {
        "no_lang",
        "no_title",
        "images_without_alt",
        "unlabeled_inputs",
        "empty_buttons",
        "empty_links",
        "no_viewport",
        "no_h1",
    } <= got, got
    cookie = next(f for f in rep["findings"] if f["id"] == "cookie_flags")
    assert (
        cookie["severity"] == "medium"
        and cookie["evidence"][0]["cookie"] == "sessionid"
        and len(cookie["evidence"]) == 1
    ), "only the session cookie lacks flags, and that is the one to flag"
    assert rep["summary"]["level"] == "multiple_risk_signals"
    sev = {f["id"]: f["severity"] for f in rep["findings"]}
    assert sev["password_on_http"] == "high" and sev["images_without_alt"] == "medium"
    assert rep["findings"][0]["severity"] == "high", "findings are sorted most severe first"
    imgs = next(f for f in rep["findings"] if f["id"] == "images_without_alt")
    assert imgs["title"].startswith("1 of 2"), (
        "an empty alt is valid for decorative images and must not be counted"
    )


def test_redirect_chain_is_followed_and_reported(site: int) -> None:
    rep = scan(site, "/r1")
    assert [h["status"] for h in rep["page"]["redirects"]] == [302, 302, 200] and rep["final_url"].endswith(
        "/final"
    )
    assert rep["measurements"]["redirects"] == 2


def test_redirect_loops_and_slow_servers_end_cleanly(site: int) -> None:
    loop = scan(site, "/loop")
    assert loop["status"] == "unreachable" and "redirects" in loop["error"]
    slow = scan(site, "/slow", timeout=0.6)
    assert slow["status"] == "unreachable" and "timed out" in slow["error"]


def test_oversized_pages_are_cut_at_the_limit_and_non_html_is_not_parsed(site: int) -> None:
    big = run_safe_scan(
        f"http://site.test:{site}/big",
        Settings(safe_scan_max_body_bytes=200_000),
        policy=policy_for(site),
        rdap_client=NO_RDAP,
    )
    assert (
        big["page"]["truncated"] is True
        and big["measurements"]["html_bytes"] == 200_000
        and "large_html" in ids(big)
    )
    js = scan(site, "/json")
    assert (
        js["status"] == "completed"
        and js["page"]["title"] is None
        and not [f for f in js["findings"] if f["category"] == "accessibility"]
    )


def test_compression_is_detected_from_the_real_response(site: int) -> None:
    rep = scan(site, "/gzip")
    assert rep["measurements"]["compressed"] is True and "no_compression" not in ids(rep)
    assert rep["measurements"]["transferred_bytes"] < rep["measurements"]["html_bytes"]


def test_unreachable_host_is_reported_not_raised() -> None:
    pol = PublicPolicy(
        allowed_ports=frozenset({1}), resolver=lambda h, p: ["127.0.0.1"], is_public=lambda ip: True
    )
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()  # nothing listens on this port any more
    rep = run_safe_scan(
        f"http://closed.test:{port}/",
        Settings(),
        policy=PublicPolicy(allowed_ports=frozenset({port}), resolver=pol.resolver, is_public=pol.is_public),
        rdap_client=NO_RDAP,
    )
    assert (
        rep["status"] == "unreachable"
        and rep["error"]
        and "unreachable" in ids(rep)
        and rep["findings"][0]["severity"] == "info"
    )


# ---------------------------------------------------------------------------------------------------- TLS (real handshakes, certificates generated here)
def make_cert(
    tmp: Path, *, days_valid: int = 30, ca: tuple | None = None, name: str = "localhost"
) -> tuple[Path, Path, tuple]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(UTC)
    issuer_name, issuer_key = (ca[0], ca[1]) if ca else (subj, key)
    b = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=max(days_valid, 0) + 40 if days_valid < 0 else 1))
        .not_valid_after(now + timedelta(days=days_valid))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    )
    if ca:
        b = b.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca[1].public_key()), critical=False
        )
    cert = b.sign(issuer_key, hashes.SHA256())
    cp, kp = tmp / f"{name}-{days_valid}.crt", tmp / f"{name}-{days_valid}.key"
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cp, kp, (subj, key)


def make_ca(tmp: Path) -> tuple[Path, tuple]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "AutoFix Test CA"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AutoFix Test"),
        ]
    )
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    p = tmp / "ca.pem"
    p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return p, (name, key)


def tls_site(tmp: Path, days_valid: int, trusted_ca: bool):  # noqa: ANN201
    ca_path, ca = make_ca(tmp)
    cp, kp, _ = make_cert(tmp, days_valid=days_valid, ca=ca if trusted_ca else None)
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(cp, kp)
    srv, port = start(Site, srv_ctx)
    client_ctx = ssl.create_default_context(cafile=str(ca_path))  # trusts ONLY the test CA
    return srv, port, client_ctx


def tls_scan(port: int, ctx: ssl.SSLContext):  # noqa: ANN201
    return run_safe_scan(
        f"https://localhost:{port}/good",
        Settings(),
        policy=policy_for(port),
        ssl_context=ctx,
        rdap_client=NO_RDAP,
    )


def test_a_certificate_signed_by_a_trusted_ca_verifies_and_is_described(tmp_path: Path) -> None:
    srv, port, ctx = tls_site(tmp_path, 30, trusted_ca=True)
    try:
        rep = tls_scan(port, ctx)
        assert (
            rep["status"] == "completed"
            and rep["tls"]["verified"] is True
            and rep["tls"]["issuer"] == "AutoFix Test"
            and 28 <= rep["tls"]["days_left"] <= 30
        )
        assert rep["tls"]["protocol"] in ("TLSv1.2", "TLSv1.3") and "localhost" in rep["tls"]["names"]
        assert {"tls_not_trusted", "tls_expired"}.isdisjoint(ids(rep)) and "Verified TLS connection" not in [
            n["check"] for n in rep["not_checked"]
        ]
    finally:
        srv.shutdown()


def test_an_untrusted_certificate_is_a_high_trust_finding_and_the_page_is_still_analysed(
    tmp_path: Path,
) -> None:
    srv, port, _ = tls_site(
        tmp_path, 30, trusted_ca=False
    )  # self-signed: the client trusts the test CA only, so it does not verify
    try:
        rep = tls_scan(port, ssl.create_default_context(cafile=str(tmp_path / "ca.pem")))
        f = next(x for x in rep["findings"] if x["id"] == "tls_not_trusted")
        assert (
            f["severity"] == "high"
            and f["evidence"]["self_signed"] is True
            and rep["tls"]["verified"] is False
        )
        assert rep["status"] == "completed" and rep["page"]["title"] == "Shop", (
            "the page was read once without verification so the other checks could run"
        )
        assert "Verified TLS connection" in [n["check"] for n in rep["not_checked"]], "and the report says so"
    finally:
        srv.shutdown()


def test_an_expired_certificate_is_reported_with_how_long_ago(tmp_path: Path) -> None:
    srv, port, ctx = tls_site(tmp_path, -3, trusted_ca=True)
    try:
        rep = tls_scan(port, ctx)
        exp = next(x for x in rep["findings"] if x["id"] == "tls_expired")
        assert exp["severity"] == "high" and "3 day" in exp["detail"] and "tls_not_trusted" in ids(rep)
    finally:
        srv.shutdown()


# ---------------------------------------------------------------------------------------------------- domain age and reputation (stand-in transports)
def rdap_client(registered_days_ago: int | None, status: int = 200) -> httpx.Client:
    def handler(req: httpx.Request) -> httpx.Response:
        name = req.url.path.rsplit("/", 1)[-1]
        if name.startswith("www.") or name.count(".") > 1 and not name.endswith("co.uk"):
            return httpx.Response(404)
        if status != 200:
            return httpx.Response(status)
        events = (
            []
            if registered_days_ago is None
            else [
                {
                    "eventAction": "registration",
                    "eventDate": (datetime.now(UTC) - timedelta(days=registered_days_ago))
                    .isoformat()
                    .replace("+00:00", "Z"),
                }
            ]
        )
        return httpx.Response(200, json={"ldhName": name, "events": events})

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_domain_age_walks_up_from_subdomains_and_skips_registry_suffixes() -> None:
    assert reputation._candidates("a.b.shop.example.co.uk") == [
        "a.b.shop.example.co.uk",
        "b.shop.example.co.uk",
        "shop.example.co.uk",
        "example.co.uk",
    ]
    assert reputation._candidates("www.example.com") == [
        "www.example.com",
        "example.com",
    ] and "co.uk" not in reputation._candidates("foo.co.uk")
    age = reputation.domain_age("www.example.com", client=rdap_client(400))
    assert age["checked"] is True and age["queried"] == "example.com" and 399 <= age["age_days"] <= 400
    assert reputation.domain_age("93.184.216.34")["checked"] is False
    assert reputation.domain_age("x.com", client=rdap_client(None))["age_days"] is None
    assert reputation.domain_age("x.com", client=rdap_client(1, status=503))["checked"] is False


def test_a_very_new_domain_is_a_high_trust_finding_and_an_old_one_is_not(site: int) -> None:
    new = scan(site, "/good", rdap=rdap_client(5))
    f = next(x for x in new["findings"] if x["id"] == "domain_very_new")
    assert f["severity"] == "high" and "5 day" in f["title"]
    mid = scan(site, "/good", rdap=rdap_client(90))
    assert "domain_new" in ids(mid) and "domain_very_new" not in ids(mid)
    old = scan(site, "/good", rdap=rdap_client(4000))
    assert {"domain_new", "domain_very_new", "domain_age_unknown"}.isdisjoint(ids(old))
    unknown = scan(site, "/good", rdap=rdap_client(1, status=503))
    assert "domain_age_unknown" in ids(unknown) and any(
        n["check"] == "Domain registration age" for n in unknown["not_checked"]
    ), "a failed lookup is 'not checked', never 'old enough'"


def sb_client(body: dict | None, status: int = 200) -> httpx.Client:
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(status, json=body or {})

    c = httpx.Client(transport=httpx.MockTransport(handler))
    c.seen = seen  # type: ignore[attr-defined]
    return c


def test_safe_browsing_lookup_without_key_listed_clean_and_failing() -> None:
    assert reputation.safe_browsing("http://a.test/", "")["checked"] is False
    c = sb_client({"matches": [{"threatType": "SOCIAL_ENGINEERING"}, {"threatType": "MALWARE"}]})
    r = reputation.safe_browsing("http://a.test/", "KEY", client=c)
    assert r == {"checked": True, "listed": True, "threats": ["MALWARE", "SOCIAL_ENGINEERING"]}
    req = c.seen[0]  # type: ignore[attr-defined]
    assert req.url.params["key"] == "KEY" and b"http://a.test/" in req.content
    assert reputation.safe_browsing("http://a.test/", "KEY", client=sb_client({}))["listed"] is False
    assert reputation.safe_browsing("http://a.test/", "KEY", client=sb_client({}, 403))["checked"] is False


def test_a_safe_browsing_listing_forces_the_strongest_level(site: int) -> None:
    rep = run_safe_scan(
        f"http://site.test:{site}/good",
        Settings(safe_browsing_api_key="KEY"),
        policy=policy_for(site),
        rdap_client=rdap_client(4000),
        sb_client=sb_client({"matches": [{"threatType": "MALWARE"}]}),
    )
    assert rep["summary"]["level"] == "multiple_risk_signals" and "safe_browsing_listed" in ids(rep)
    assert any("safebrowsing" in t for t in rep["third_parties"]), (
        "the report states which third parties received the URL"
    )


def test_summary_levels_follow_the_documented_rule_and_ignore_other_categories() -> None:
    mk = lambda sev, cat="trust": {"id": "x", "category": cat, "severity": sev}  # noqa: E731
    assert summarize([], False)["level"] == "no_strong_risk_signals"
    assert summarize([mk("high", "security")] * 6, False)["level"] == "no_strong_risk_signals"
    assert summarize([mk("medium")], False)["level"] == "some_concerns"
    assert summarize([mk("high"), mk("medium")], False)["level"] == "multiple_risk_signals"
    assert summarize([mk("info")] * 9, False)["level"] == "no_strong_risk_signals"
    assert summarize([], True)["level"] == "multiple_risk_signals"


# ---------------------------------------------------------------------------------------------------- html parser details
def test_parser_label_association_and_malformed_html() -> None:
    p = parse_html(
        '<html lang=en><title> A  B </title><label>Name <input type=text></label><label for=e>E</label><input id=e><input aria-label=x><input><textarea></textarea><input type=hidden><div><a href=/x><img alt="logo"></a>',
        "https://s.test/",
    )
    assert p.title == "A B" and p.lang == "en" and p.inputs == 5 and p.inputs_unlabeled == 2, (
        p.inputs,
        p.inputs_unlabeled,
    )
    assert parse_html("<<<>>><a <b", "https://s.test/").links >= 0


def test_mixed_content_only_counts_http_resources_on_https_pages() -> None:
    page = '<img src="http://a.test/x.png"><script src="http://a.test/s.js"></script><link rel=stylesheet href="http://a.test/c.css"><img src="https://a.test/ok.png"><a href="http://a.test/">l</a>'
    assert len(parse_html(page, "https://s.test/").insecure_subresources) == 3
    assert parse_html(page, "http://s.test/").insecure_subresources == []


def test_ip_literal_and_punycode_hosts_are_trust_signals(site: int) -> None:
    pol = PublicPolicy(
        allowed_ports=frozenset({site}), resolver=lambda h, p: ["127.0.0.1"], is_public=lambda ip: True
    )
    puny = run_safe_scan(f"http://xn--pple-43d.test:{site}/good", Settings(), policy=pol, rdap_client=NO_RDAP)
    f = next(x for x in puny["findings"] if x["id"] == "punycode_host")
    dec = f["evidence"]["decoded"]
    assert dec.endswith("pple.test") and not dec.isascii() and f["severity"] == "medium", (
        "xn--pple-43d decodes to a look-alike of 'apple' written with a Cyrillic first letter"
    )
    ip = run_safe_scan(f"http://127.0.0.1:{site}/good", Settings(), policy=pol, rdap_client=NO_RDAP)
    assert "ip_literal_host" in ids(ip) and ip["findings"][0]["id"] in ("ip_literal_host", "no_https"), ip[
        "findings"
    ][0]


# ---------------------------------------------------------------------------------------------------- the real internet
def _online() -> bool:
    try:
        socket.create_connection(("example.com", 443), timeout=4).close()
        return True
    except OSError:
        return False


@pytest.mark.skipif(not _online(), reason="BLOCKED: no internet access")
def test_live_scan_of_a_real_public_site() -> None:
    rep = run_safe_scan("example.com", Settings())
    assert rep["status"] == "completed" and rep["final_url"].startswith("https://example.com")
    assert rep["tls"]["verified"] is True, rep["tls"]
    assert rep["domain"]["checked"] is True and rep["domain"]["age_days"] > 10_000, (
        "example.com was registered in 1995"
    )
    assert rep["measurements"]["ttfb_ms"] > 0 and rep["summary"]["level"] == "no_strong_risk_signals", rep[
        "findings"
    ]
    assert {"tls_not_trusted", "domain_very_new", "domain_new"}.isdisjoint(ids(rep))
