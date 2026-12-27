"""A7 must not accept a "fix" that only makes the failing request answer with nothing."""

import http.server
import threading

import pytest

from app.repair.models import HttpCheck
from app.tools.sandbox import http_probe, is_hollow_body


@pytest.mark.parametrize("body", ["", "  \n", "{}", "[]", "null", "OK", "true", '{"a": null}', '{"data": []}', '"" ', "ok."])
def test_placeholder_bodies_are_hollow(body):
    assert is_hollow_body(body)


@pytest.mark.parametrize("body", ['{"items": [1]}', "<html><body>Hello</body></html>", '{"error": "boom"}', "Welcome back, Sam"])
def test_real_content_is_not_hollow(body):
    assert not is_hollow_body(body)


class _H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):  # noqa: D401
        pass

    def do_GET(self):  # noqa: N802
        table = {"/empty": (200, "{}"), "/real": (200, '{"items": [1, 2]}'), "/nocontent": (204, ""), "/err": (500, "boom")}
        code, body = table[self.path]
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())


@pytest.fixture(scope="module")
def port():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


def test_probe_flags_a_hollow_success(port):
    r = http_probe(port, HttpCheck(path="/empty"), 3)
    assert r.ok and r.hollow


def test_probe_accepts_real_content_and_204(port):
    assert not http_probe(port, HttpCheck(path="/real"), 3).hollow
    assert not http_probe(port, HttpCheck(path="/nocontent"), 3).hollow


def test_an_explicit_expectation_turns_the_guard_off(port):
    assert not http_probe(port, HttpCheck(path="/empty", expect_status=[200]), 3).hollow
    assert not http_probe(port, HttpCheck(path="/empty", body_contains="{"), 3).hollow


def test_operator_can_declare_empty_is_legitimate(port):
    r = http_probe(port, HttpCheck(path="/empty", allow_empty=True), 3)
    assert r.ok and not r.hollow
    assert http_probe(port, HttpCheck(path="/empty"), 3).hollow  # default stays strict


def test_failure_is_not_hollow(port):
    r = http_probe(port, HttpCheck(path="/err"), 3)
    assert not r.ok and not r.hollow
