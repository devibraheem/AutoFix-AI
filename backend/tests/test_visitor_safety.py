"""The visitor's view ("is my data safe here?") and A3's visitor mode: built from findings only, honest about what a passive look can know."""

from __future__ import annotations

from app.appsec.catalog import CATALOG, OWNER_ONLY
from app.product import visitor_safety as V


def fnd(fid: str, sev: str, *, agent: str = "security", wtype: str | None = None, ev=None) -> dict:  # noqa: ANN001
    e = ev if ev is not None else ({"wtype": wtype} if wtype else None)
    return {"id": fid, "category": "security", "severity": sev, "title": fid, "detail": "", "evidence": e, "agent": agent, "pages": ["https://x.test/"]}


def q(res: dict, qid: str) -> dict:
    return next(x for x in res["questions"] if x["id"] == qid)


def test_every_owner_only_type_exists_in_the_catalog_and_no_visitor_type_is_hidden() -> None:
    assert OWNER_ONLY <= set(CATALOG)
    for w in ("transport.no_tls", "form.password_over_http", "html.mixed_content", "cookie.no_secure", "html.sri_missing", "hdr.csp_missing"):
        assert w not in OWNER_ONLY


def test_a_clean_site_gets_ok_everywhere_and_the_note_says_a_passive_look_proves_nothing() -> None:
    r = V.build({"findings": [], "deep": {"agents": [{"agent_id": "a3_security", "state": "completed"}]}})
    assert r["verdict"] == "ok" and all(x["status"] == "ok" for x in r["questions"]) and r["a3"]["ran"] is True
    assert "cannot prove" in r["note"]


def test_findings_land_under_the_visitors_question_and_the_worst_severity_sets_the_status() -> None:
    rep = {
        "findings": [
            fnd("password_form_uses_get", "high"),
            fnd("trackers_present", "low"),
            fnd("deep-1", "medium", agent="a3_security", wtype="html.sri_missing"),
            fnd("deep-2", "low", agent="a3_security", wtype="cookie.no_httponly"),
            fnd("deep-3", "medium", agent="a3_security", wtype="disclosure.server_version"),  # a site's internals: never part of the visitor's view
            fnd("collects_visitor_data", "info", ev=[{"asks_for": "payment card", "pages": 1}, {"asks_for": "email address", "pages": 2}]),
        ],
        "deep": {"agents": [{"agent_id": "a3_security", "state": "completed"}]},
    }
    r = V.build(rep)
    assert q(r, "in_transit")["status"] == "attention" and r["verdict"] == "attention"
    assert q(r, "third_parties")["status"] == "concern" and {i["finding_id"] for i in q(r, "third_parties")["items"]} == {"trackers_present", "deep-1"}
    assert q(r, "session")["status"] == "concern"
    assert all(i["finding_id"] != "deep-3" for x in r["questions"] for i in x["items"])
    assert r["asks_for"] == ["email address", "payment card"]
    assert q(r, "third_parties")["items"][0]["source"] in ("A3 passive security agent", "read-only scan")


def test_a3_not_running_is_reported_as_not_run() -> None:
    r = V.build({"findings": [], "deep": {"agents": [{"agent_id": "a3_security", "state": "skipped", "detail": "x"}]}})
    assert r["a3"]["ran"] is False and r["a3"]["state"] == "skipped"
