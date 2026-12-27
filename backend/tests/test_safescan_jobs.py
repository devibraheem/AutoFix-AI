"""Background scans (progress, stop, one per user, owner isolation) and the exact-place data the parser records. No network."""

from __future__ import annotations

import threading
import time

import pytest

from app.safescan import jobs
from app.safescan.html_checks import parse_html
from app.safescan.patterns import SECRET_PATTERNS, find_in_source


def _wait(job: jobs.Job, status: str, secs: float = 5) -> None:
    end = time.time() + secs
    while job.status != status and time.time() < end:
        time.sleep(0.02)
    assert job.status == status, job.status


def test_job_reports_progress_and_hands_over_the_finished_scan() -> None:
    gate = threading.Event()

    def runner(progress):  # noqa: ANN001, ANN202
        progress("crawling", 3, 9, "https://a.test/x")
        gate.wait(5)
        return {"id": "scan-1"}

    j = jobs.start("u-progress", "https://a.test/", runner)
    end = time.time() + 5
    while j.pages_done != 3 and time.time() < end:
        time.sleep(0.02)
    v = jobs.get("u-progress", j.id).view()  # type: ignore[union-attr]
    assert v["status"] == "running" and v["pages_done"] == 3 and v["pages_found"] == 9 and "scan" not in v
    gate.set()
    _wait(j, "done")
    assert j.view()["scan"] == {"id": "scan-1"}


def test_only_the_owner_can_see_a_job_and_a_user_can_run_one_at_a_time() -> None:
    gate = threading.Event()
    j = jobs.start("u-owner", "https://a.test/", lambda p: (gate.wait(5), {})[1])
    assert jobs.get("someone-else", j.id) is None
    with pytest.raises(jobs.JobRefused):
        jobs.start("u-owner", "https://b.test/", lambda p: {})
    gate.set()
    _wait(j, "done")
    jobs.start("u-owner", "https://b.test/", lambda p: {})  # allowed again once the first one has finished


def test_stop_before_the_first_page_cancels_and_stop_later_lets_the_scan_finish_with_what_it_has() -> None:
    def early(progress):  # noqa: ANN001, ANN202
        for _ in range(500):
            progress("starting", 0, 0, None)
            time.sleep(0.01)
        return {}

    j = jobs.start("u-stop", "https://a.test/", early)
    time.sleep(0.1)
    j.cancel.set()
    _wait(j, "cancelled")

    def crawl_then_report(progress):  # noqa: ANN001, ANN202
        got = 0
        while not progress.stopped():  # what the crawler does between rounds
            got += 1
            progress("crawling", got, 500, None)
            time.sleep(0.01)
        return {"pages_read": got, "partial": True}

    p = jobs.start("u-partial", "https://a.test/", crawl_then_report)
    time.sleep(0.1)
    p.cancel.set()
    _wait(p, "done")
    assert p.view()["scan"]["partial"] is True and p.view()["scan"]["pages_read"] > 0

    def boom(progress):  # noqa: ANN001, ANN202
        raise RuntimeError("password=hunter2 leaked in the message")

    k = jobs.start("u-err", "https://a.test/", boom)
    _wait(k, "failed")
    assert k.view()["error"] == "the scan could not be completed (RuntimeError)" and "hunter2" not in str(
        k.view()
    )


def test_parser_records_where_each_security_relevant_element_is() -> None:
    html = (
        '<html><head><script src="http://cdn.example/a.js"></script></head>\n<body>\n'
        '<img src="http://s.example/i.png">\n<form id="login" action="http://s.example/p" method="post">'
        '<input type="password" name="p"></form>\n<a href="https://o.example/" target="_blank">x</a></body></html>'
    )
    spots = parse_html(html, "https://site.example/").spots
    by = {(s["kind"], s["line"]) for s in spots}
    assert {
        ("insecure_resource", 1),
        ("script_no_sri", 1),
        ("insecure_resource", 3),
        ("form", 4),
        ("password_field", 4),
        ("blank_link", 5),
    } <= by
    form = next(s for s in spots if s["kind"] == "form")
    assert form["selector"] == "form#login" and form["tag"].startswith("<form id=")


def test_secret_lines_are_found_with_their_line_number_and_the_value_is_hidden() -> None:
    key = "AKIAABCDEFGHIJKLMNOP"
    text = "var a = 1;\nvar b = 2;\nconst cfg = { key: '" + key + "', other: 3 };\n"
    hit = find_in_source(text, SECRET_PATTERNS)
    assert len(hit) == 1 and hit[0]["line"] == 3 and hit[0]["kind"] == "aws_access_key"
    assert key not in hit[0]["snippet"] and "AKIA" in hit[0]["snippet"] and "hidden" in hit[0]["snippet"]
