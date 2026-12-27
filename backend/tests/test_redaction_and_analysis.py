from app.agents.functional_agent.analysis import build_findings, dedup_key
from app.evidence.collector import Observation
from app.evidence.redaction import REDACTED, Redactor
from app.schemas import ValidationStatus
from app.tools.exploration import is_destructive, normalize_url


def test_redacts_secrets_in_text():
    r = Redactor(literals=["hunter2-pass"])
    out = r.text(
        "Authorization: Bearer abcdefghijklmnop123 token=abc123secret password=hunter2-pass "
        "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig mail bob@example.com card 4111 1111 1111 1111"
    )
    for leaked in [
        "abcdefghijklmnop123",
        "abc123secret",
        "hunter2-pass",
        "eyJhbGciOiJIUzI1NiJ9",
        "bob@example.com",
        "4111 1111 1111 1111",
    ]:
        assert leaked not in out
    assert REDACTED in out


def test_redacts_headers_and_urls():
    r = Redactor()
    h = r.headers(
        {
            "Set-Cookie": "session=abc",
            "Cookie": "a=b",
            "Authorization": "Bearer x",
            "Content-Type": "text/html",
        }
    )
    assert (
        h["Set-Cookie"] == h["Cookie"] == h["Authorization"] == REDACTED and h["Content-Type"] == "text/html"
    )
    assert "s3cr3t" not in r.url("https://x.test/cb?api_key=s3cr3t&page=2")
    assert "page=2" in r.url("https://x.test/cb?api_key=s3cr3t&page=2")


def test_html_input_values_stripped():
    r = Redactor()
    out = r.html("<input type='text' name='n' value='Alice Smith'><input value=\"pw123456\" type=password>")
    assert "Alice Smith" not in out and "pw123456" not in out


def test_obj_redacts_sensitive_keys():
    out = Redactor().obj({"token": "abc", "nested": {"password": "p", "ok": "fine"}, "list": ["x@y.com"]})
    assert (
        out["token"] == REDACTED and out["nested"]["password"] == REDACTED and out["nested"]["ok"] == "fine"
    )
    assert "x@y.com" not in str(out)


def _obs(kind, url, msg="m", **extra):
    return Observation(
        kind=kind, url=url, message=msg, page_url="http://h/p", extra=extra, evidence_ids=["e1"]
    )


def test_duplicates_merge_and_stay_unvalidated():
    obs = [
        _obs("api_error", "http://h/api/x?id=1", status=500, method="GET"),
        _obs("api_error", "http://h/api/x?id=2", status=500, method="GET"),
        _obs("js_exception", "http://h/a", "Cannot read x of undefined 12"),
        _obs("js_exception", "http://h/b", "Cannot read x of undefined 99"),
    ]
    assert dedup_key(obs[0]) == dedup_key(obs[1])
    f = build_findings("scan", obs, {})
    assert len(f) == 2
    assert all(x.validation_status == ValidationStatus.UNVALIDATED and not x.repair_eligible for x in f)
    api = next(x for x in f if "API" in x.title)
    assert api.reproduction.environment["occurrences"] == 2


def test_single_failed_request_is_low_confidence_and_not_called_confirmed():
    f = build_findings("s", [_obs("request_failed", "http://h/api/x", failure="net::ERR_FAILED")], {})[0]
    assert f.confidence <= 0.45
    assert "single occurrence" in f.description and "SUSPECTED" in f.description
    assert "confirmed" not in f.description.lower().replace("not been independently validated", "")


def test_auth_status_is_low_confidence_not_a_bug_claim():
    f = build_findings("s", [_obs("http_error", "http://h/admin", status=403)], {})[0]
    assert f.confidence <= 0.3 and f.severity.value == "low"


def test_finding_has_required_fields():
    f = build_findings(
        "s",
        [_obs("http_error", "http://h/x", status=404, referrer_path="Follow link")],
        {"browser": "chromium"},
    )[0]
    assert f.finding_id and f.evidence_ids == ["e1"] and f.reproduction.steps and f.affected_resource
    assert f.reproduction.expected and f.reproduction.actual == "HTTP 404"


def test_destructive_detection():
    for t in ["Delete account", "Buy now", "Log out", "Send message", "Place order", "Unsubscribe", "Pay $5"]:
        assert is_destructive(t), t
    for t in ["Show details", "Products", "Find", "Next page", "Open menu"]:
        assert not is_destructive(t), t


def test_normalize_url():
    assert normalize_url("http://H.test/a?b=2&a=1#frag") == "http://h.test/a?a=1&b=2"
    assert normalize_url("http://h.test") == "http://h.test/"
