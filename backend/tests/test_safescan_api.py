"""Phase 10: the Safe Scan API against the REAL Supabase project (persistence, RLS ownership, rate limit, delete, refusal of non-public URLs). The page inspection itself is covered by
test_safescan.py; here a local HTTP server stands in for "the internet" through a policy that treats loopback as public (injected in the test only), plus one live scan of a real site."""

from __future__ import annotations

import socket
import sys
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parent))
import test_safescan as T  # noqa: E402

import app.api.v1 as v1  # noqa: E402
from app.config.settings import Settings, get_settings  # noqa: E402
from app.main import create_app  # noqa: E402
from app.product import executor  # noqa: E402
from app.product.db import Supa  # noqa: E402

BASE = Settings()
pytestmark = pytest.mark.skipif(
    not (BASE.supabase_url and BASE.supabase_service_role_key and BASE.supabase_anon_key),
    reason="BLOCKED: Supabase credentials not configured",
)
PASSWORD = "Test-Pass-" + uuid.uuid4().hex[:10]


@pytest.fixture(scope="module")
def env():  # noqa: ANN201
    srv, port = T.start()
    settings = Settings(
        safe_scan_rate_per_hour=4,
        supabase_url=BASE.supabase_url,
        supabase_anon_key=BASE.supabase_anon_key,
        supabase_service_role_key=BASE.supabase_service_role_key,
        queue_mode="inline",
        api_access_key="",
        safe_browsing_api_key="",  # a real key in .env must not change what these tests assert
    )
    real = v1.run_safe_scan
    app = create_app()
    app.dependency_overrides[get_settings] = lambda: settings
    executor.reset_default_service()
    db = Supa(BASE)
    users = {}
    for name in ("a", "b"):
        email = f"autofix-test-ss-{name}-{uuid.uuid4().hex[:8]}@example.test"
        uid = db.admin_create_user(email, PASSWORD)
        users[name] = {"id": uid, "H": {"Authorization": f"Bearer {db.sign_in(email, PASSWORD)}"}}
    yield {"c": TestClient(app), "db": db, "u": users, "port": port, "real": real, "settings": settings}
    for u in users.values():
        db.delete("safe_scans", {"owner_id": f"eq.{u['id']}"})
        db.admin_delete_user(u["id"])
    srv.shutdown()
    v1.run_safe_scan = real
    executor.reset_default_service()


def local_scan(env, monkeypatch):  # noqa: ANN001, ANN201
    """Route the endpoint's scan to the local server (loopback treated as public in this test only)."""
    pol = T.policy_for(env["port"])
    monkeypatch.setattr(
        v1,
        "run_safe_scan",
        lambda url, settings: env["real"](url, settings, policy=pol, rdap_client=T.NO_RDAP),
    )


@pytest.fixture(autouse=True)
def _public_dns_for_example_com(monkeypatch):  # noqa: ANN001, ANN201
    """Some networks answer example.com with a private address; the tests only need it to look public."""
    import app.safescan.guard as G

    real_check, real_dns = G.check_public_url, G.system_resolver

    def resolver(host, port):  # noqa: ANN001, ANN202
        return ["93.184.216.34"] if host == "example.com" else real_dns(host, port)

    def check(url, policy=None):  # noqa: ANN001, ANN202
        return real_check(url, policy or G.PublicPolicy(resolver=resolver))

    monkeypatch.setattr(G, "check_public_url", check)
    yield


@pytest.fixture(autouse=True)
def _fresh_rate_window(env):  # noqa: ANN001, ANN201
    """The users live for the whole module, so scans of earlier tests would use up the hourly limit of later ones."""
    for u in env["u"].values():
        env["db"].delete("safe_scans", {"owner_id": f"eq.{u['id']}"})
    yield


def post(env, who: str, url: str):  # noqa: ANN001, ANN201
    return env["c"].post("/api/v1/safe-scans", json={"url": url}, headers=env["u"][who]["H"])


def test_requires_a_token(env) -> None:  # noqa: ANN001
    assert env["c"].post("/api/v1/safe-scans", json={"url": "https://example.com"}).status_code == 401
    assert env["c"].get("/api/v1/safe-scans").status_code == 401


def test_create_persist_list_get_and_delete(env, monkeypatch) -> None:  # noqa: ANN001
    local_scan(env, monkeypatch)
    r = post(env, "a", f"http://site.test:{env['port']}/bad")
    assert r.status_code == 201, r.text
    body = r.json()
    assert (
        body["status"] == "completed"
        and body["level"] == "multiple_risk_signals"
        and body["report"]["report_version"] == "safe-scan-2"
    )
    rows = env["db"].select("safe_scans", {"id": f"eq.{body['id']}"})
    assert rows and rows[0]["owner_id"] == env["u"]["a"]["id"] and rows[0]["report"]["findings"], (
        "the full report is stored in the database"
    )
    lst = env["c"].get("/api/v1/safe-scans", headers=env["u"]["a"]["H"]).json()
    assert [x["id"] for x in lst] == [body["id"]] and "report" not in lst[0], (
        "the list is light: no report body"
    )
    one = env["c"].get(f"/api/v1/safe-scans/{body['id']}", headers=env["u"]["a"]["H"])
    assert one.status_code == 200 and one.json()["report"]["findings"][0]["severity"] == "high"
    assert env["c"].delete(f"/api/v1/safe-scans/{body['id']}", headers=env["u"]["a"]["H"]).status_code == 204
    assert env["c"].get(f"/api/v1/safe-scans/{body['id']}", headers=env["u"]["a"]["H"]).status_code == 404
    assert env["db"].select("safe_scans", {"id": f"eq.{body['id']}"}) == []


def test_another_user_cannot_see_or_delete_a_scan(env, monkeypatch) -> None:  # noqa: ANN001
    local_scan(env, monkeypatch)
    sid = post(env, "a", f"http://site.test:{env['port']}/good").json()["id"]
    hb = env["u"]["b"]["H"]
    assert env["c"].get(f"/api/v1/safe-scans/{sid}", headers=hb).status_code == 404
    assert env["c"].delete(f"/api/v1/safe-scans/{sid}", headers=hb).status_code == 404
    assert sid not in [x["id"] for x in env["c"].get("/api/v1/safe-scans", headers=hb).json()]
    assert env["db"].select("safe_scans", {"id": f"eq.{sid}"}), "user B's delete attempt did not remove it"
    env["c"].delete(f"/api/v1/safe-scans/{sid}", headers=env["u"]["a"]["H"])


def test_non_public_and_malformed_urls_are_refused_and_not_stored(env) -> None:  # noqa: ANN001
    before = len(env["db"].select("safe_scans", {"owner_id": f"eq.{env['u']['a']['id']}"}))
    for url, code in [
        ("http://127.0.0.1:8000/", 403),
        ("http://169.254.169.254/latest/meta-data/", 403),
        ("http://localhost/", 403),
        ("http://10.0.0.1/", 403),
        ("ftp://example.com/", 400),
        ("http://user:pw@example.com/", 400),
        ("http://example.com:22/", 403),
    ]:
        r = post(env, "a", url)
        assert r.status_code == code, (url, r.status_code, r.text)
        assert r.json()["detail"].startswith("url not allowed")
    assert (
        env["c"].post("/api/v1/safe-scans", json={"url": "x"}, headers=env["u"]["a"]["H"]).status_code == 422
    )
    assert len(env["db"].select("safe_scans", {"owner_id": f"eq.{env['u']['a']['id']}"})) == before


def test_rate_limit_is_per_user(env, monkeypatch) -> None:  # noqa: ANN001
    local_scan(env, monkeypatch)
    for _ in range(4):
        assert post(env, "b", f"http://site.test:{env['port']}/good").status_code == 201
    r = post(env, "b", f"http://site.test:{env['port']}/good")
    assert r.status_code == 429 and "at most 4" in r.json()["detail"]
    assert post(env, "a", f"http://site.test:{env['port']}/good").status_code == 201, (
        "user A has its own budget"
    )


def test_capabilities_report_the_feature_honestly(env) -> None:  # noqa: ANN001
    caps = (
        env["c"].get("/api/v1/capabilities", headers=env["u"]["a"]["H"]).json()["integrations"]["safe_scan"]
    )
    assert caps == {"available": True, "reputation_lookup": False, "rate_per_hour": 4}, (
        "no Safe Browsing key configured: reputation lookup is reported as off"
    )


def _online() -> bool:
    """True only when example.com really is the public internet (some networks answer with a private address)."""
    try:
        from app.security.target_guard import is_public_ip

        ips = [i[4][0] for i in socket.getaddrinfo("example.com", 443, type=socket.SOCK_STREAM)]
        if not ips or not all(is_public_ip(ip) for ip in ips):
            return False
        socket.create_connection(("example.com", 443), timeout=4).close()
        return True
    except OSError:
        return False


@pytest.mark.skipif(not _online(), reason="BLOCKED: no internet access")
def test_live_scan_through_the_api_without_any_authorization(env) -> None:  # noqa: ANN001
    r = post(env, "a", "example.com")  # bare host, no project, no authorization, no allow-list entry
    assert r.status_code == 201, r.text
    rep = r.json()["report"]
    assert (
        rep["tls"]["verified"] is True
        and rep["domain"]["age_days"] > 10_000
        and r.json()["level"] == "no_strong_risk_signals"
    )


@pytest.mark.skipif(not _online(), reason="BLOCKED: example.com is not reachable as a public host")
def test_design_review_runs_real_browser_read_only_and_is_owner_only(env, monkeypatch):  # noqa: ANN001, ANN201
    """The Simple Scan design section: a real Chromium run (A2, GET only) over a public site, stored on the scan; another user cannot trigger or read it; a refused URL never reaches the browser."""
    monkeypatch.setattr(v1, "run_safe_scan", env["real"])
    r = post(env, "a", "https://example.com")
    assert r.status_code == 201, r.text
    sid = r.json()["id"]
    assert "design" not in r.json()["report"]
    other = env["c"].post(f"/api/v1/safe-scans/{sid}/design-review", headers=env["u"]["b"]["H"])
    assert other.status_code == 404
    d = env["c"].post(f"/api/v1/safe-scans/{sid}/design-review", headers=env["u"]["a"]["H"])
    assert d.status_code == 200, d.text
    design = d.json()["report"]["design"]
    assert design["status"] == "completed", design
    assert design["pages"] and set(design["viewports"]) == {"desktop", "tablet", "mobile"}
    assert design["requests_made"] > 0 and design["blocked_requests"] == 0
    assert all(
        f["class"] in {"measurable_defect", "heuristic_recommendation", "uncertain"}
        for f in design["findings"]
    )
    assert design["vision"]["status"] == "not_requested"
    shots = design.get("shots")
    assert shots is None or len(shots) == len(design["findings"]), "one picture slot per finding"
    stored = env["c"].get(f"/api/v1/safe-scans/{sid}", headers=env["u"]["a"]["H"]).json()["report"]["design"]
    assert stored["status"] == "completed" and "shots" not in stored and "_shots" not in stored, (
        "pictures must never be stored"
    )


@pytest.mark.skipif(not _online(), reason="BLOCKED: no internet access")
def test_browser_check_is_owner_only_stored_and_replaced_on_repeat(env, monkeypatch):  # noqa: ANN001, ANN201
    """Real Chromium with JavaScript on over a public site: findings join the scan, a second run replaces the first browser findings, another user gets 404."""
    monkeypatch.setattr(v1, "run_safe_scan", env["real"])
    r = post(env, "a", "https://example.com")
    assert r.status_code == 201, r.text
    sid = r.json()["id"]
    other = env["c"].post(f"/api/v1/safe-scans/{sid}/browser-check", headers=env["u"]["b"]["H"])
    assert other.status_code == 404
    runs = [
        env["c"].post(f"/api/v1/safe-scans/{sid}/browser-check", headers=env["u"]["a"]["H"]) for _ in range(2)
    ]
    for d in runs:
        assert d.status_code == 200, d.text
    rep = runs[1].json()["report"]
    assert rep["browser"]["pages"] and rep["browser"]["pages"][0]["ok"] is True
    agent = next(a for a in rep["agents"] if a["id"] == "browser")
    assert agent["status"] == "completed"
    ids = [f["id"] for f in rep["findings"]]
    assert len(ids) == len(set(ids)), "a repeat run must not duplicate findings"
    stored = env["c"].get(f"/api/v1/safe-scans/{sid}", headers=env["u"]["a"]["H"]).json()["report"]
    assert stored["browser"]["pages"]


@pytest.mark.skipif(not _online(), reason="BLOCKED: no internet access")
def test_verify_marks_every_finding_and_is_owner_only(env, monkeypatch):  # noqa: ANN001, ANN201
    monkeypatch.setattr(v1, "run_safe_scan", env["real"])
    r = post(env, "a", "https://example.com")
    assert r.status_code == 201, r.text
    sid = r.json()["id"]
    assert env["c"].post(f"/api/v1/safe-scans/{sid}/verify", headers=env["u"]["b"]["H"]).status_code == 404
    d = env["c"].post(f"/api/v1/safe-scans/{sid}/verify", headers=env["u"]["a"]["H"])
    assert d.status_code == 200, d.text
    rep = d.json()["report"]
    assert rep["findings"] and all(
        f["verification"]["status"] in {"confirmed", "suspected", "needs_review"} for f in rep["findings"]
    )
    v = rep["verification"]
    assert v["total"] == len(rep["findings"]) and sum(v["counts"].values()) == v["total"]
    stored = env["c"].get(f"/api/v1/safe-scans/{sid}", headers=env["u"]["a"]["H"]).json()["report"]
    assert stored["verification"]["total"] == v["total"]


@pytest.mark.skipif(not _online(), reason="BLOCKED: example.com is not reachable as a public host")
def test_crew_runs_in_background_is_owner_only_and_attaches_ai_analysis(env, monkeypatch):  # noqa: ANN001, ANN201
    import json
    import time

    from app.llm import LLMConfig, ManagedLLM
    from app.llm.mock import ScriptedProvider

    monkeypatch.setattr(v1, "run_safe_scan", env["real"])
    r = post(env, "a", "https://example.com")
    assert r.status_code == 201, r.text
    sid = r.json()["id"]
    first = r.json()["report"]["findings"][0]["id"]

    def answer(req):
        if req.purpose == "crew_plan":
            return json.dumps(
                {"strategy": "s", "priorities": [{"finding_id": first, "reason": "r"}], "pages_to_read": []}
            )
        if req.purpose == "crew_step":
            return json.dumps({"rationale": "done", "action": "conclude"})
        if req.purpose == "crew_analysis":
            return json.dumps(
                {
                    "items": [
                        {
                            "finding_id": first,
                            "root_cause": "Likely the server setup.",
                            "impact": "Visitors are exposed.",
                            "fix": "Change the setting.",
                            "confidence": "medium",
                            "evidence_refs": [f"{first}:E1"],
                        }
                    ]
                }
            )
        if req.purpose == "crew_review":
            return json.dumps({"items": [{"finding_id": first, "verdict": "accept", "reason": "supported"}]})
        return json.dumps(
            {
                "headline": "Fix it.",
                "actions": [{"title": "Do it", "why": "Matters.", "finding_ids": [first], "effort": "small"}],
                "limits": "Limited.",
            }
        )

    prov = ScriptedProvider([answer], repeat_last=True)
    real_run = v1.run_crew
    monkeypatch.setattr(
        v1,
        "run_crew",
        lambda rep, st, run: real_run(
            rep, st, run, llm=ManagedLLM(prov, LLMConfig(backoff_base_seconds=0.0))
        ),
    )
    a, b = env["u"]["a"]["H"], env["u"]["b"]["H"]
    assert env["c"].post(f"/api/v1/safe-scans/{sid}/agents", headers=b).status_code == 404
    assert env["c"].get(f"/api/v1/safe-scans/{sid}/agents", headers=b).status_code == 404
    started = env["c"].post(f"/api/v1/safe-scans/{sid}/agents", headers=a)
    assert started.status_code == 202, started.text
    done = None
    for _ in range(100):
        d = env["c"].get(f"/api/v1/safe-scans/{sid}/agents", headers=a).json()
        if d["status"] != "running":
            done = d
            break
        time.sleep(0.1)
    assert done and done["status"] == "completed", done
    assert [x["id"] for x in done["agents"]] == ["planner", "investigator", "skeptic", "reporter"]
    assert done["scan"]["report"]["crew"]["counts"]["accepted"] == 1
    f = next(x for x in done["scan"]["report"]["findings"] if x["id"] == first)
    assert f["ai"]["fix"] == "Change the setting." and f["ai"]["verdict"] == "accepted"
    stored = env["c"].get(f"/api/v1/safe-scans/{sid}", headers=a).json()["report"]
    assert stored["crew"]["brief"]["headline"] == "Fix it."
    assert env["c"].get(f"/api/v1/safe-scans/{sid}", headers=b).status_code == 404


def test_design_review_refuses_private_addresses():  # noqa: ANN201
    from app.safescan.design import run_design_review

    for url in ("http://127.0.0.1:80/", "http://169.254.169.254/", "http://localhost/"):
        res = run_design_review(url, Settings())
        assert res["status"] == "failed" and "not allowed" in res["error"] and res["requests_made"] == 0, (
            url,
            res,
        )


def test_problem_pictures_are_cropped_boxed_and_skip_elements_that_were_not_captured():  # noqa: ANN201
    import base64
    import io

    from PIL import Image

    from app.safescan.design import _crop_with_boxes

    img = Image.new("RGB", (1280, 3000), (255, 255, 255))
    buf = io.BytesIO()
    img.save(buf, "PNG")
    png = buf.getvalue()
    one = _crop_with_boxes(png, [{"x": 100, "y": 1500, "w": 200, "h": 40}])
    assert one and one["boxes"] == 1 and one["image"].startswith("data:image/jpeg;base64,")
    out = Image.open(io.BytesIO(base64.b64decode(one["image"].split(",", 1)[1])))
    assert out.height < 400 and out.width <= 900, out.size  # a crop around the problem, not the whole page
    px = Image.open(io.BytesIO(base64.b64decode(one["image"].split(",", 1)[1]))).convert("RGB")
    reds = sum(
        1
        for x in range(px.width)
        for y in range(px.height)
        if px.getpixel((x, y))[0] > 150 and px.getpixel((x, y))[1] < 120
    )
    assert reds > 100, "no red outline was drawn"
    assert _crop_with_boxes(png, [{"x": 10, "y": 5000, "w": 50, "h": 20}]) is None, (
        "an element below the captured area has no picture"
    )
    assert _crop_with_boxes(png, [{"x": 10, "y": 10, "w": 0, "h": 0}]) is None


def test_unified_endpoint_refuses_non_public_addresses_before_anything_starts(env) -> None:  # noqa: ANN001
    r = env["c"].post("/api/v1/safe-scans/unified", json={"url": "http://127.0.0.1:9/", "authorized": True}, headers=env["u"]["a"]["H"])
    assert r.status_code == 403, r.text


def test_unified_endpoint_passes_the_authorization_flag_and_returns_a_job(env, monkeypatch) -> None:  # noqa: ANN001
    import app.product.unified as U

    seen: dict = {}

    class FakeJob:
        def view(self):  # noqa: ANN202
            return {"id": "j", "status": "running", "phase": "starting", "pages_done": 0, "pages_found": 0, "current_url": None, "elapsed_seconds": 0.0}

    def fake_start(settings, svc, user, url, **kw):  # noqa: ANN001, ANN202
        seen.update(url=url, user=user.id, **kw)
        return FakeJob()

    monkeypatch.setattr(U, "start_unified", fake_start)
    for flag in (False, True):
        r = env["c"].post("/api/v1/safe-scans/unified", json={"url": "https://example.com", "authorized": flag}, headers=env["u"]["a"]["H"])
        assert r.status_code == 202, r.text
        assert seen["authorized"] is flag and seen["url"].startswith("https://example.com")
    bad = env["c"].post("/api/v1/safe-scans/unified", json={"url": "https://example.com", "nope": 1}, headers=env["u"]["a"]["H"])
    assert bad.status_code == 422


def test_unified_endpoint_checks_source_code_rules_before_starting(env) -> None:  # noqa: ANN001
    H = env["u"]["a"]["H"]
    src = {"kind": "local", "path": "C:/definitely/not/authorised"}
    base = {"url": "https://example.com", "repair_source": src}
    assert env["c"].post("/api/v1/safe-scans/unified", json={**base, "authorized": True, "repair_attestation": False}, headers=H).status_code == 422
    r = env["c"].post("/api/v1/safe-scans/unified", json={**base, "authorized": True, "repair_attestation": True}, headers=H)
    assert r.status_code == 403 and "not authorised" in r.text
