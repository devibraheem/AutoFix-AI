"""A6 proposals and A7 live re-tests without source code, against a local HTTP server treated as "public" through an injected policy (tests only)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import test_safescan as T  # noqa: E402

from app.config.settings import Settings  # noqa: E402
from app.product import live_repair as L  # noqa: E402


@pytest.fixture(scope="module")
def srv():  # noqa: ANN201
    s, port = T.start()
    yield port, T.policy_for(port)
    s.shutdown()


def http_finding(url: str) -> dict:
    return {"title": "Broken link", "description": "x", "affected_resource": url, "severity": "medium", "category": "functional",
            "reproduction": {"environment": {"kind": "http_error", "signature": {"method": "GET", "resource_url": url}}}}


def sec_finding(url: str, wtype: str) -> dict:
    return {"title": "No CSP", "description": "x", "affected_resource": url, "severity": "low", "category": "security",
            "reproduction": {"environment": {"security": {"wtype": wtype}}}}


def test_http_error_is_still_reproducible_when_the_live_address_still_fails(srv) -> None:  # noqa: ANN001
    port, pol = srv
    base = f"http://site.test:{port}/"
    r = L.retest_live(http_finding(f"http://site.test:{port}/definitely-missing"), base, pol)
    assert r["outcome"] == "still_reproducible" and "404" in r["detail"], r
    ok = L.retest_live(http_finding(f"http://site.test:{port}/good"), base, pol)
    assert ok["outcome"] == "not_reproduced", ok


def test_security_weakness_uses_the_same_rule_that_found_it(srv) -> None:  # noqa: ANN001
    port, pol = srv
    base = f"http://site.test:{port}/"
    assert L.retest_live(sec_finding(f"http://site.test:{port}/bad", "hdr.csp_missing"), base, pol)["outcome"] == "still_reproducible"
    assert L.retest_live(sec_finding(f"http://site.test:{port}/good", "hdr.csp_missing"), base, pol)["outcome"] == "not_reproduced"


def test_what_one_request_cannot_reproduce_is_not_given_a_verdict(srv) -> None:  # noqa: ANN001
    port, pol = srv
    f = {"title": "Button does nothing", "description": "x", "affected_resource": f"http://site.test:{port}/", "validation_status": "confirmed_bug", "reproduction": {}}
    r = L.retest_live(f, f"http://site.test:{port}/", pol)
    assert r["outcome"] == "not_retestable" and "confirmed_bug" in r["detail"]


def test_non_public_addresses_are_refused_by_the_guard() -> None:
    r = L.retest_live(http_finding("http://127.0.0.1:9/x"), "http://127.0.0.1:9/")
    assert r["outcome"] == "error" and "guard" in r["detail"]


def test_run_live_fixes_gives_every_finding_a_proposal_and_a_retest_and_never_claims_a_fix(srv) -> None:  # noqa: ANN001
    port, pol = srv
    rows = [
        {"id": "1", **http_finding(f"http://site.test:{port}/definitely-missing")},
        {"id": "2", **sec_finding(f"http://site.test:{port}/bad", "hdr.csp_missing")},
        {"id": "3", "title": "Info only", "severity": "info", "category": "functional", "description": "", "reproduction": {}},
    ]
    out = L.run_live_fixes(Settings(llm_provider="none"), rows, f"http://site.test:{port}/", lambda: False, policy=pol)
    assert [i["finding_id"] for i in out["items"]] == ["2", "1"] or [i["finding_id"] for i in out["items"]] == ["1", "2"]
    assert len(out["items"]) == 2, "info findings are not worked on"
    for i in out["items"]:
        assert i["a6"]["source"] == "rule_based" and i["a6"]["fixes"], "no model configured: honest rule-based advice, labelled as such"
        assert i["a7"]["outcome"] == "still_reproducible"
    assert "advice" in out["note"]


def test_queue_retries_a_transient_error_then_completes_and_reports_every_status() -> None:
    seen: list[list[str]] = []
    waits: list[float] = []
    q = L.RetestQueue(lambda items: seen.append([i["status"] for i in items]), sleep=waits.append)
    item = q.add("f1", "t", "http")
    calls = {"n": 0}

    def flaky() -> dict:
        calls["n"] += 1
        if calls["n"] < 3:
            return {"method": "m", "outcome": "error", "detail": "timed out"}
        return {"method": "m", "outcome": "not_reproduced", "detail": "ok now"}

    r = q.run(item, flaky, "h", lambda: False)
    assert r["outcome"] == "not_reproduced" and item["status"] == "completed" and item["attempts"] == 3
    assert any(w >= L.BACKOFF_SECONDS for w in waits), "no pause between the tries"
    flat = [s[0] for s in seen]
    assert flat[0] == "pending" and "running" in flat and flat[-1] == "completed"


def test_queue_marks_failed_after_the_last_retry_and_never_retries_a_guard_refusal() -> None:
    q = L.RetestQueue(sleep=lambda _s: None)
    a = q.add("a", "t", "http")
    q.run(a, lambda: {"method": None, "outcome": "error", "detail": "no answer"}, "h", lambda: False)
    assert a["status"] == "failed" and a["attempts"] == L.RETRIES + 1
    b = q.add("b", "t", "http")
    q.run(b, lambda: {"method": None, "outcome": "error", "detail": "refused by the public-internet guard: x"}, "h", lambda: False)
    assert b["status"] == "failed" and b["attempts"] == 1


def test_queue_spaces_requests_to_the_same_host() -> None:
    waits: list[float] = []
    q = L.RetestQueue(sleep=waits.append)
    for n in ("1", "2"):
        it = q.add(n, "t", "http")
        q.run(it, lambda: {"method": "m", "outcome": "not_reproduced", "detail": "d"}, "same-host", lambda: False)
    assert waits and max(waits) <= L.HOST_INTERVAL_SECONDS, "the second request to the same host was not delayed"


def test_design_findings_are_measured_again_in_a_browser_and_only_three_per_scan(monkeypatch) -> None:  # noqa: ANN001
    calls: list[str] = []

    def fake_review(url, settings, **kw):  # noqa: ANN001, ANN202, ARG001
        calls.append(url)
        return {"status": "completed", "findings": [{"check_id": "contrast", "class": "measurable_defect", "selector": ".btn", "detail": "ratio 2.1"}]}

    import app.safescan.design as D

    monkeypatch.setattr(D, "run_design_review", fake_review)

    def row(i: int, check: str) -> dict:
        return {"id": f"r{i}", "title": f"design {i}", "description": "d", "severity": "medium", "category": "usability", "affected_resource": "https://site.test/p",
                "reproduction": {"environment": {"hci": {"check_id": check, "selector": ".btn"}}}}

    rows = [row(1, "contrast"), row(2, "other"), row(3, "contrast"), row(4, "contrast")]
    snaps: list[list[dict]] = []
    out = L.run_live_fixes(Settings(), rows, "https://site.test/", lambda: False, on_queue=snaps.append, sleep=lambda _s: None, provider=None)
    by = {i["finding_id"]: i["a7"]["outcome"] for i in out["items"]}
    assert by["r1"] == "still_reproducible" and by["r2"] == "not_reproduced" and by["r3"] == "still_reproducible"
    assert by["r4"] == "not_retestable" and len(calls) == 3
    assert all(i["status"] in ("completed", "failed") for i in out["queue"]) and snaps
