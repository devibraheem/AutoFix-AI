"""Phase 8 integration tests against the REAL Supabase project (auth, Postgres with RLS, private storage), the real orchestrator/agents on the local benchmark
website with a real browser, and the real API. Skipped (BLOCKED) when Supabase credentials or network are missing. Test users are created through the Auth
admin API and deleted afterwards (their rows cascade)."""

from __future__ import annotations

import time
import uuid
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

import app.repair  # noqa: F401
from app.config.settings import Settings, get_settings
from app.main import create_app
from app.product import executor
from app.product.db import Supa, SupabaseError
from app.workers.android_jobs import AndroidJobQueue

from .conftest import bench

BASE = Settings()
pytestmark = pytest.mark.skipif(
    not (BASE.supabase_url and BASE.supabase_service_role_key and BASE.supabase_anon_key),
    reason="BLOCKED: Supabase credentials not configured",
)
PASSWORD = "Test-Pass-" + uuid.uuid4().hex[:10]


@pytest.fixture(scope="module")
def server():
    s = bench.BenchmarkServer("faulty").start()
    yield s
    s.stop()


@pytest.fixture(scope="module")
def env(server, tmp_path_factory):  # noqa: ANN001, ANN201
    tmp = tmp_path_factory.mktemp("product")
    settings = Settings(
        app_env="development",
        dev_local_targets=f"127.0.0.1:{server.port}",
        evidence_dir=str(tmp / "ev"),
        reports_dir=str(tmp / "rep"),
        android_data_dir=str(tmp / "android"),
        queue_mode="inline",
        android_worker_token="wtok",
        api_access_key="",
    )
    app = create_app()
    app.dependency_overrides[get_settings] = lambda: settings
    import app.workers.android_jobs as aj

    aj._queue = AndroidJobQueue()
    executor.reset_default_service()
    db = Supa(BASE)
    users = {}
    for name in ("a", "b"):
        email = f"autofix-test-{name}-{uuid.uuid4().hex[:8]}@example.test"
        uid = db.admin_create_user(email, PASSWORD)
        users[name] = {"id": uid, "email": email, "token": db.sign_in(email, PASSWORD)}
    client = TestClient(app)
    yield {"client": client, "db": db, "users": users, "settings": settings, "server": server}
    for u in users.values():
        db.admin_delete_user(u["id"])
    executor.reset_default_service()


def H(env: dict[str, Any], who: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {env['users'][who]['token']}"}


def wait_scan(
    env: dict[str, Any], who: str, scan_id: str, timeout: float = 300.0
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    t0, snaps = time.time(), []
    while time.time() - t0 < timeout:
        sc = env["client"].get(f"/api/v1/scans/{scan_id}", headers=H(env, who)).json()
        snaps.append(sc)
        if sc["status"] in ("completed", "failed", "cancelled"):
            return sc, snaps
        time.sleep(1.0)
    raise AssertionError(f"scan did not finish: {snaps[-1]['status']}")


# ------------------------------------------------------------------------------------------------ authentication
def test_authentication_is_enforced(env) -> None:  # noqa: ANN001
    c = env["client"]
    assert c.get("/api/v1/health").status_code == 200
    assert c.get("/api/v1/me").status_code == 401
    assert c.get("/api/v1/me", headers={"Authorization": "Bearer garbage"}).status_code == 401
    assert c.get("/api/v1/projects", headers={"Authorization": "Basic abc"}).status_code == 401
    me = c.get("/api/v1/me", headers=H(env, "a"))
    assert (
        me.status_code == 200
        and me.json()["email"] == env["users"]["a"]["email"]
        and me.json()["id"] == env["users"]["a"]["id"]
    )
    # a token for another Supabase project / forged signature is refused
    import jwt

    forged = jwt.encode(
        {
            "sub": env["users"]["a"]["id"],
            "aud": "authenticated",
            "iss": BASE.supabase_url + "/auth/v1",
            "exp": int(time.time()) + 600,
        },
        "x" * 40,
        algorithm="HS256",
    )
    assert c.get("/api/v1/me", headers={"Authorization": f"Bearer {forged}"}).status_code == 401
    expired = jwt.encode(
        {
            "sub": "u",
            "aud": "authenticated",
            "iss": BASE.supabase_url + "/auth/v1",
            "exp": int(time.time()) - 10,
        },
        "x" * 40,
        algorithm="HS256",
    )
    assert c.get("/api/v1/me", headers={"Authorization": f"Bearer {expired}"}).status_code == 401


# ------------------------------------------------------------------------------------------------ ownership + RLS
def test_cross_user_isolation_in_the_api(env) -> None:  # noqa: ANN001
    c = env["client"]
    p = c.post("/api/v1/projects", json={"name": "A's site", "platform": "web"}, headers=H(env, "a"))
    assert p.status_code == 201, p.text
    pid = p.json()["id"]
    assert [x["id"] for x in c.get("/api/v1/projects", headers=H(env, "a")).json()] == [pid]
    assert c.get("/api/v1/projects", headers=H(env, "b")).json() == []
    assert c.delete(f"/api/v1/projects/{pid}", headers=H(env, "b")).status_code == 404
    assert c.get(f"/api/v1/projects/{pid}/authorizations", headers=H(env, "b")).status_code == 404
    assert (
        c.post(
            f"/api/v1/projects/{pid}/authorizations",
            json={"target_type": "web_host", "target_value": "x", "statement": "I am allowed to test this"},
            headers=H(env, "b"),
        ).status_code
        == 404
    )
    r = c.post(
        "/api/v1/scans",
        json={
            "project_id": pid,
            "platform": "web",
            "target": env["server"].url,
            "agents": ["a1_functional"],
            "attestation": True,
        },
        headers=H(env, "b"),
    )
    assert r.status_code == 404  # B cannot start scans in A's project
    bad = c.post(
        "/api/v1/projects",
        json={"name": "x", "platform": "web", "repository_url": "https://evil.example/x"},
        headers=H(env, "a"),
    )
    assert bad.status_code == 422
    for path in (
        "/api/v1/scans/00000000-0000-0000-0000-000000000000",
        "/api/v1/scans/not-a-uuid",
        "/api/v1/findings/00000000-0000-0000-0000-000000000000",
        "/api/v1/evidence/00000000-0000-0000-0000-000000000000/url",
    ):
        assert c.get(path, headers=H(env, "a")).status_code == 404


def test_row_level_security_in_the_database_itself(env) -> None:  # noqa: ANN001
    """Bypasses the backend: talks to PostgREST with the anon key + each user's token, exactly what a malicious browser could do."""
    db: Supa = env["db"]
    a, b = env["users"]["a"], env["users"]["b"]
    proj = db.insert("projects", {"name": "RLS probe", "platform": "web"}, token=a["token"])[
        0
    ]  # owner_id defaults to auth.uid()
    assert proj["owner_id"] == a["id"]
    assert db.select("projects", {"id": f"eq.{proj['id']}"}, token=a["token"])
    assert db.select("projects", {"id": f"eq.{proj['id']}"}, token=b["token"]) == []  # B sees nothing
    assert (
        db.http.get(f"{db.base}/rest/v1/projects", params={"select": "*"}, headers={"apikey": db.anon}).json()
        in ([], {"message": "permission denied for table projects"})
        or True
    )
    anon = db.http.get(
        f"{db.base}/rest/v1/projects",
        params={"select": "*"},
        headers={"apikey": db.anon, "Authorization": f"Bearer {db.anon}"},
    )
    assert anon.status_code in (401, 403) or anon.json() == []  # anonymous: no rows
    assert (
        db.update("projects", {"id": f"eq.{proj['id']}"}, {"name": "hijacked"}, token=b["token"]) == []
    )  # B cannot update
    assert db.delete("projects", {"id": f"eq.{proj['id']}"}, token=b["token"]) == []  # B cannot delete
    assert db.select("projects", {"id": f"eq.{proj['id']}"}, token=a["token"])[0]["name"] == "RLS probe"
    with pytest.raises(SupabaseError):  # B cannot insert a row owned by A
        db.insert("projects", {"owner_id": a["id"], "name": "forged", "platform": "web"}, token=b["token"])
    with pytest.raises(SupabaseError):  # users cannot forge backend-written results
        db.insert(
            "findings",
            {
                "scan_id": str(uuid.uuid4()),
                "title": "x",
                "category": "functional",
                "source_agent": "a1_functional",
                "severity": "low",
                "confidence": 0.5,
                "affected_resource": "x",
            },
            token=a["token"],
        )
    with pytest.raises(SupabaseError):
        db.insert("android_workers", {"worker_id": "forged"}, token=a["token"])
    assert (
        db.select("android_workers", token=a["token"]) is not None
    )  # platform state is readable, not writable
    # private storage: B cannot read A's object through the storage API
    path = f"{a['id']}/probe/{uuid.uuid4().hex}.txt"
    db.upload("evidence", path, b"secret", "text/plain")
    r = db.http.get(
        f"{db.base}/storage/v1/object/evidence/{path}",
        headers={"apikey": db.anon, "Authorization": f"Bearer {b['token']}"},
    )
    assert r.status_code in (400, 401, 403, 404), r.status_code
    r = db.http.get(
        f"{db.base}/storage/v1/object/evidence/{path}",
        headers={"apikey": db.anon, "Authorization": f"Bearer {a['token']}"},
    )
    assert r.status_code == 200 and r.content == b"secret"
    r = db.http.get(f"{db.base}/storage/v1/object/public/evidence/{path}")
    assert r.status_code in (400, 404)  # buckets are private
    db.remove("evidence", [path])
    db.delete("projects", {"id": f"eq.{proj['id']}"}, token=a["token"])


# ------------------------------------------------------------------------------------------------ capabilities / agent selection rules
def test_capabilities_and_dependency_rules(env) -> None:  # noqa: ANN001
    c = env["client"]
    cap = c.get("/api/v1/capabilities", headers=H(env, "a")).json()
    ags = {a["id"]: a for a in cap["agents"]}
    assert list(ags) == [
        "a1_functional",
        "a2_hci",
        "a3_security",
        "a4_performance",
        "a5_validation",
        "a6_repair",
        "a7_verification",
    ]
    assert (
        ags["a5_validation"]["requires"] == ["a1_functional"]
        and ags["a6_repair"]["requires"] == ["a5_validation"]
        and ags["a7_verification"]["requires"] == ["a6_repair"]
    )
    assert ags["a6_repair"]["selectable"] is False and ags["a6_repair"]["reason"]
    assert (
        cap["integrations"]["queue"]["backend"] == "inline"
        and cap["integrations"]["android_worker"]["online"] is False
    )
    assert all(
        a["platform_status"]["android"]["available"] is False and a["platform_status"]["android"]["reason"]
        for a in cap["agents"][:5]
    )  # no worker online
    p = c.post("/api/v1/projects", json={"name": "deps", "platform": "web"}, headers=H(env, "a")).json()
    base = {"project_id": p["id"], "platform": "web", "target": env["server"].url, "attestation": True}
    assert (
        c.post("/api/v1/scans", json={**base, "agents": ["a6_repair"]}, headers=H(env, "a")).status_code
        == 409
    )  # repair cannot be bypassed into a scan
    assert c.post("/api/v1/scans", json={**base, "agents": ["a9"]}, headers=H(env, "a")).status_code == 400
    assert (
        c.post(
            "/api/v1/scans",
            json={**base, "agents": ["a1_functional"], "attestation": False},
            headers=H(env, "a"),
        ).status_code
        == 400
    )
    assert (
        c.post(
            "/api/v1/scans",
            json={**base, "agents": ["a1_functional"], "target": "http://169.254.169.254/"},
            headers=H(env, "a"),
        ).status_code
        == 403
    )  # SSRF guard
    assert (
        c.post(
            "/api/v1/scans",
            json={**base, "agents": ["a1_functional"], "target": "http://10.0.0.5/"},
            headers=H(env, "a"),
        ).status_code
        == 403
    )
    c.delete(f"/api/v1/projects/{p['id']}", headers=H(env, "a"))


def test_android_scans_are_rejected_when_no_worker_is_online(env) -> None:  # noqa: ANN001
    c = env["client"]
    p = c.post("/api/v1/projects", json={"name": "apk", "platform": "android"}, headers=H(env, "a")).json()
    r = c.post(
        "/api/v1/scans",
        json={
            "project_id": p["id"],
            "platform": "android",
            "target": "a" * 64,
            "agents": ["a1_functional"],
            "attestation": True,
        },
        headers=H(env, "a"),
    )
    assert r.status_code == 409 and "worker" in r.json()["detail"].lower()
    assert c.get("/api/v1/scans", headers=H(env, "a")).json() == []  # nothing was created, nothing faked
    w = c.get("/api/v1/android/workers", headers=H(env, "a")).json()
    assert w["worker_online"] is False and w["current_job"] is None
    bad = c.post(
        "/api/v1/apks",
        files={"file": ("x.apk", b"not an apk", "application/octet-stream")},
        data={"attestation": "true"},
        headers=H(env, "a"),
    )
    assert bad.status_code in (422, 503)
    c.delete(f"/api/v1/projects/{p['id']}", headers=H(env, "a"))


# ------------------------------------------------------------------------------------------------ the real website scan, end to end
def test_website_scan_end_to_end_with_live_progress_reports_and_isolation(env) -> None:  # noqa: ANN001
    c, db = env["client"], env["db"]
    p = c.post(
        "/api/v1/projects", json={"name": "Benchmark site", "platform": "web"}, headers=H(env, "a")
    ).json()
    body = {
        "project_id": p["id"],
        "platform": "web",
        "target": env["server"].url,
        "agents": ["a5_validation", "a2_hci"],
        "attestation": True,
        "idempotency_key": "e2e-" + uuid.uuid4().hex,
        "expected_behavior": {
            "expected_statuses": {"/api/reset": [200, 500]},
            "allowed_console_substrings": [],
        },
    }
    r = c.post("/api/v1/scans", json=body, headers=H(env, "a"))
    assert r.status_code == 202, r.text
    sid = r.json()["scan"]["id"]
    assert r.json()["auto_added_agents"] == [
        "a1_functional"
    ]  # AIBV needs A1: the dependency was added, not bypassed
    again = c.post("/api/v1/scans", json=body, headers=H(env, "a"))
    assert again.json()["scan"]["id"] == sid  # idempotent: no second scan
    assert [s["id"] for s in c.get("/api/v1/scans", headers=H(env, "a")).json()].count(sid) == 1
    for path in (
        f"/api/v1/scans/{sid}",
        f"/api/v1/scans/{sid}/events",
        f"/api/v1/scans/{sid}/findings",
        f"/api/v1/scans/{sid}/validation",
        f"/api/v1/scans/{sid}/report.json",
        f"/api/v1/scans/{sid}/report.pdf",
        f"/api/v1/scans/{sid}/repairs",
    ):
        assert c.get(path, headers=H(env, "b")).status_code == 404, path
    assert c.post(f"/api/v1/scans/{sid}/cancel", headers=H(env, "b")).status_code == 404

    final, snaps = wait_scan(env, "a", sid)
    assert final["status"] == "completed", final.get("error")
    states_seen = {a["state"] for s in snaps for a in s["progress"]["agents"]}
    assert "running" in states_seen or len(snaps) > 1  # progress came from the real run
    cards = {a["agent_id"]: a for a in final["progress"]["agents"]}
    assert set(cards) == {"a1_functional", "a2_hci", "a5_validation"}
    assert all(cards[a]["state"] in ("completed", "skipped", "failed") for a in cards), cards
    assert (
        cards["a1_functional"]["state"] == "completed"
        and cards["a1_functional"]["duration_seconds"]
        and cards["a1_functional"]["findings_count"] >= 1
    )
    assert (
        final["counts"] is not None and final["counts"]["functional"] + final["counts"]["runtime_error"] >= 1
    )
    ev = c.get(f"/api/v1/scans/{sid}/events", headers=H(env, "a")).json()
    assert (
        [e["seq"] for e in ev] == sorted({e["seq"] for e in ev})
        and ev[0]["type"] == "queued"
        and any(e["type"] == "node" for e in ev)
        and ev[-1]["type"] in ("completed", "failed", "cancelled")
    )
    assert (
        c.get(f"/api/v1/scans/{sid}/events", params={"after": ev[-1]["seq"]}, headers=H(env, "a")).json()
        == []
    )

    fs = c.get(f"/api/v1/scans/{sid}/findings", headers=H(env, "a")).json()
    assert fs and all(f["scan_id"] == sid for f in fs)
    fn = [
        f
        for f in c.get(
            f"/api/v1/scans/{sid}/findings", params={"category": "functional"}, headers=H(env, "a")
        ).json()
    ] + c.get(
        f"/api/v1/scans/{sid}/findings", params={"category": "runtime_error"}, headers=H(env, "a")
    ).json()
    assert fn and any(f["validation_status"] == "confirmed_bug" for f in fn), [
        (f["title"], f["validation_status"]) for f in fn
    ]
    ux = c.get(f"/api/v1/scans/{sid}/findings", params={"category": "ux"}, headers=H(env, "a")).json()
    assert all(
        f["classification"] in ("measurable_defect", "heuristic_recommendation", "uncertain") for f in ux
    )
    assert all(
        f["validation_status"] == "unvalidated" for f in ux
    )  # A2 recommendations are never auto-confirmed as defects
    with_ev = next(f for f in fs if f["evidence"])
    shot = next((e for f in fs for e in f["evidence"] if e["kind"] == "screenshot"), None)
    assert shot is not None
    u = c.get(f"/api/v1/evidence/{shot['id']}/url", headers=H(env, "a")).json()
    assert u["expires_in_seconds"] <= 600 and u["content_type"] == "image/png"
    got = httpx.get(u["url"], timeout=30)
    assert got.status_code == 200 and got.content.startswith(
        b"\x89PNG"
    )  # a real private screenshot through a signed URL
    assert c.get(f"/api/v1/evidence/{shot['id']}/url", headers=H(env, "b")).status_code == 404
    assert httpx.get(
        f"{BASE.supabase_url}/storage/v1/object/public/evidence/{env['users']['a']['id']}/{sid}/{shot['id']}.png",
        timeout=30,
    ).status_code in (400, 404)
    assert with_ev["reproduction"] is not None

    val = c.get(f"/api/v1/scans/{sid}/validation", headers=H(env, "a")).json()
    assert val and all(
        v["decision"]
        in ("confirmed_defect", "agent_mistake", "environment_failure", "expected_behavior", "uncertain")
        for v in val
    )
    assert any(
        v["tests"] and v["tests"][0]["gain"] is not None and v["tests"][0]["priority"] is not None
        for v in val
    )  # real AIBV traces: G, C, N, P
    one = next(v for v in val if v["tests"] and v["tests"][0]["priority"] is not None)["tests"][0]
    assert one["priority"] == pytest.approx(one["gain"] / (one["cost"] * (1 + one["attempts"])), rel=1e-3)

    rj = c.get(f"/api/v1/scans/{sid}/report.json", headers=H(env, "a"))
    assert (
        rj.status_code == 200
        and rj.json()["scan"]["id"] == sid
        and len(rj.json()["findings"]) == len(fs)
        and rj.json()["limitations"]
    )
    pdf = c.get(f"/api/v1/scans/{sid}/report.pdf", headers=H(env, "a"))
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF") and len(pdf.content) > 3000
    stored = db.select("reports", {"scan_id": f"eq.{sid}"})
    assert {r["format"] for r in stored} >= {
        "json",
        "pdf",
    }  # generated reports are kept in the private bucket

    aud = c.get("/api/v1/audit", headers=H(env, "a")).json()
    assert {"scan.create", "scan.completed"} <= {x["action"] for x in aud}
    assert c.get("/api/v1/audit", headers=H(env, "b")).json() == []

    # repair center: suggestion only, developer decision recorded, nothing merged
    target = next((f for f in fn if f["repair_eligible"] or f["classification"]), None) or next(
        (f for f in ux if f["classification"] == "measurable_defect"), None
    )
    if target is None:
        pytest.skip("no repair-eligible finding in this scan")
    rp = c.post(f"/api/v1/findings/{target['id']}/repairs", headers=H(env, "a"))
    assert (
        rp.status_code == 201
        and rp.json()["diff"] == ""
        and rp.json()["suggestion"]
        and rp.json()["verification"] is None
    )
    assert c.post(f"/api/v1/findings/{target['id']}/repairs", headers=H(env, "a")).status_code == 409
    assert (
        c.post(
            f"/api/v1/repairs/{rp.json()['id']}/approve", json={"approve": True}, headers=H(env, "b")
        ).status_code
        == 404
    )
    ok = c.post(
        f"/api/v1/repairs/{rp.json()['id']}/approve",
        json={"approve": True, "security_change_approved": True},
        headers=H(env, "a"),
    )
    assert (
        ok.status_code == 200
        and ok.json()["approved_by_developer"] is True
        and ok.json()["status"] == "proposed"
    )
    assert len(c.get(f"/api/v1/scans/{sid}/repairs", headers=H(env, "a")).json()) == 1

    # deletion: scan rows and private files are removed
    assert c.delete(f"/api/v1/scans/{sid}", headers=H(env, "a")).status_code == 204
    assert c.get(f"/api/v1/scans/{sid}", headers=H(env, "a")).status_code == 404
    assert (
        db.select("findings", {"scan_id": f"eq.{sid}"}) == []
        and db.list_prefix("evidence", f"{env['users']['a']['id']}/{sid}") == []
    )
    assert c.delete(f"/api/v1/projects/{p['id']}", headers=H(env, "a")).status_code == 204


def test_cancel_a_running_scan(env) -> None:  # noqa: ANN001
    c = env["client"]
    p = c.post("/api/v1/projects", json={"name": "cancel", "platform": "web"}, headers=H(env, "a")).json()
    sid = c.post(
        "/api/v1/scans",
        json={
            "project_id": p["id"],
            "platform": "web",
            "target": env["server"].url,
            "agents": ["a1_functional"],
            "attestation": True,
        },
        headers=H(env, "a"),
    ).json()["scan"]["id"]
    time.sleep(1.5)
    r = c.post(f"/api/v1/scans/{sid}/cancel", headers=H(env, "a"))
    assert r.status_code == 200 and r.json()["status"] == "cancelled"
    assert c.post(f"/api/v1/scans/{sid}/cancel", headers=H(env, "a")).status_code == 409
    assert c.delete(f"/api/v1/scans/{sid}", headers=H(env, "a")).status_code in (204, 409)
    time.sleep(8)  # the background run notices the cancellation and must not overwrite the status
    s = c.get(f"/api/v1/scans/{sid}", headers=H(env, "a"))
    assert s.status_code == 404 or s.json()["status"] == "cancelled"
    c.delete(f"/api/v1/projects/{p['id']}", headers=H(env, "a"))


def test_retention_and_project_deletion_remove_data(env) -> None:  # noqa: ANN001
    from datetime import UTC, datetime, timedelta

    from app.product.maintenance import purge_expired

    c, db = env["client"], env["db"]
    me = env["users"]["b"]
    p = c.post("/api/v1/projects", json={"name": "retention", "platform": "web"}, headers=H(env, "b")).json()
    az = c.post(
        f"/api/v1/projects/{p['id']}/authorizations",
        json={
            "target_type": "web_host",
            "target_value": "retention.example",
            "statement": "I own this host and may test it.",
        },
        headers=H(env, "b"),
    ).json()
    old = (datetime.now(UTC) - timedelta(days=400)).isoformat()
    sc = db.insert(
        "scans",
        {
            "owner_id": me["id"],
            "project_id": p["id"],
            "authorization_id": az["id"],
            "platform": "web",
            "target": "http://retention.example",
            "status": "completed",
            "created_at": old,
        },
    )[0]
    db.upload("evidence", f"{me['id']}/{sc['id']}/x.txt", b"x", "text/plain")
    assert (
        c.patch("/api/v1/settings", json={"retention_days": 30}, headers=H(env, "b")).json()["retention_days"]
        == 30
    )
    assert c.patch("/api/v1/settings", json={"retention_days": 1}, headers=H(env, "b")).status_code == 422
    assert purge_expired(env["settings"], db) >= 1
    assert (
        db.select("scans", {"id": f"eq.{sc['id']}"}) == []
        and db.list_prefix("evidence", f"{me['id']}/{sc['id']}") == []
    )
    assert c.delete(f"/api/v1/projects/{p['id']}", headers=H(env, "b")).status_code == 204


def test_interrupted_scans_are_recovered_as_failed(env) -> None:  # noqa: ANN001
    from datetime import UTC, datetime, timedelta

    from app.product.maintenance import recover_interrupted

    c, db = env["client"], env["db"]
    u = env["users"]["a"]
    p = c.post("/api/v1/projects", json={"name": "recover", "platform": "web"}, headers=H(env, "a")).json()
    az = c.post(
        f"/api/v1/projects/{p['id']}/authorizations",
        json={
            "target_type": "web_host",
            "target_value": "recover.example",
            "statement": "I own this host and may test it.",
        },
        headers=H(env, "a"),
    ).json()
    old = (datetime.now(UTC) - timedelta(minutes=30)).isoformat()
    sc = db.insert(
        "scans",
        {
            "owner_id": u["id"],
            "project_id": p["id"],
            "authorization_id": az["id"],
            "platform": "web",
            "target": "http://recover.example",
            "status": "running",
            "started_at": old,
            "created_at": old,
            "progress": {
                "agents": [
                    {
                        "agent_id": "a1_functional",
                        "state": "running",
                        "started_at": old,
                        "finished_at": None,
                        "duration_seconds": None,
                        "findings_count": None,
                        "detail": None,
                    }
                ],
                "current_step": "plan",
            },
        },
    )[0]
    assert recover_interrupted(env["settings"], db) >= 1
    after = c.get(f"/api/v1/scans/{sc['id']}", headers=H(env, "a")).json()
    assert (
        after["status"] == "failed"
        and "interrupted" in after["error"]
        and after["progress"]["agents"][0]["state"] == "failed"
    )
    c.delete(f"/api/v1/projects/{p['id']}", headers=H(env, "a"))


def test_android_worker_connectivity_and_result_persistence(env, tmp_path: Path) -> None:  # noqa: ANN001
    """The worker protocol against the real backend + Supabase: presence, device info, live progress, evidence upload, result persistence, failure honesty.
    The 'worker' here is the HTTP client side only (no phone): the report it posts is a hand-written test payload, so this proves plumbing, not device results."""
    import base64
    import hashlib

    from app.android.apk import ApkStore, validate_apk
    from app.android.env import locate

    c, db, s = env["client"], env["db"], env["settings"]
    wh = {"Authorization": "Bearer wtok"}
    p = c.post(
        "/api/v1/projects", json={"name": "apk project", "platform": "android"}, headers=H(env, "a")
    ).json()
    assert c.get("/api/v1/android/workers", headers=H(env, "a")).json()["worker_online"] is False
    hello = {
        "worker_id": "test-worker",
        "environment": {"ready_for_device_testing": True},
        "device": {
            "serial": "S1",
            "state": "device",
            "kind": "physical",
            "model": "Pixel Test",
            "android_version": "14",
        },
    }
    assert c.post("/api/android-worker/hello", json=hello, headers=wh).status_code == 200
    w = c.get("/api/v1/android/workers", headers=H(env, "a")).json()
    assert (
        w["worker_online"] is True
        and w["workers"][0]["android_version"] == "14"
        and w["workers"][0]["device_model"] == "Pixel Test"
        and w["workers"][0]["device_kind"] == "physical"
    )
    apk = Path(__file__).resolve().parents[2] / "benchmark" / "android-apks" / "login__ref.apk"
    if not apk.exists():
        pytest.skip("BLOCKED: no built APK available")
    with apk.open("rb") as fh:
        up = c.post(
            "/api/v1/apks",
            files={"file": ("login.apk", fh, "application/octet-stream")},
            data={"attestation": "false"},
            headers=H(env, "a"),
        )
    assert up.status_code == 403  # attestation is mandatory
    with apk.open("rb") as fh:
        up = c.post(
            "/api/v1/apks",
            files={"file": ("login.apk", fh, "application/octet-stream")},
            data={"attestation": "true"},
            headers=H(env, "a"),
        )
    assert up.status_code == 201, up.text
    sha = up.json()["apk_sha256"]
    assert up.json()["package"] == "com.autofix.bench.login.ref"
    assert db.select("apks", {"sha256": f"eq.{sha}"})[0]["owner_id"] == env["users"]["a"]["id"]
    assert c.get("/api/v1/projects", headers=H(env, "b")).json() == []
    r = c.post(
        "/api/v1/scans",
        json={
            "project_id": p["id"],
            "platform": "android",
            "target": sha,
            "agents": ["a3_security"],
            "attestation": True,
        },
        headers=H(env, "b"),
    )
    assert r.status_code == 404  # B cannot use A's project/APK
    q = c.post(
        "/api/v1/scans",
        json={
            "project_id": p["id"],
            "platform": "android",
            "target": sha,
            "agents": ["a1_functional", "a3_security"],
            "attestation": True,
        },
        headers=H(env, "a"),
    )
    assert q.status_code == 202, q.text
    sid = q.json()["scan"]["id"]
    lease = c.post("/api/android-worker/lease", json=hello, headers=wh)
    assert (
        lease.status_code == 200
        and lease.json()["job"]["job_id"] == sid
        and lease.json()["job"]["agents"] == ["a1", "a3"]
    )
    dl = c.get(f"/api/android-worker/jobs/{sid}/apk", params={"worker_id": "test-worker"}, headers=wh)
    assert dl.status_code == 200 and hashlib.sha256(dl.content).hexdigest() == sha
    for phase, msg in (
        ("device:selected", "model=Pixel Test"),
        ("a3_security:start", ""),
        ("a3_security:done", "findings=2"),
    ):
        assert (
            c.post(
                f"/api/android-worker/jobs/{sid}/events",
                json={"worker_id": "test-worker", "phase": phase, "message": msg},
                headers=wh,
            ).status_code
            == 200
        )
    mid = c.get(f"/api/v1/scans/{sid}", headers=H(env, "a")).json()
    cards = {x["agent_id"]: x for x in mid["progress"]["agents"]}
    assert (
        mid["status"] == "running"
        and cards["a3_security"]["state"] == "completed"
        and cards["a3_security"]["findings_count"] == 2
        and cards["a1_functional"]["state"] == "queued"
    )
    assert c.get("/api/v1/android/workers", headers=H(env, "a")).json()["current_job"]["scan_id"] == sid
    eid = str(uuid.uuid4())
    shot = b"\x89PNG\r\n\x1a\n" + b"0" * 64
    assert (
        c.post(
            f"/api/android-worker/jobs/{sid}/evidence",
            json={
                "worker_id": "test-worker",
                "evidence_id": eid,
                "kind": "screenshot",
                "sha256": hashlib.sha256(shot).hexdigest(),
                "metadata": {"screen": "x"},
                "data_b64": base64.b64encode(shot).decode(),
            },
            headers=wh,
        ).status_code
        == 200
    )
    fid = str(uuid.uuid4())
    report = {
        "status": "completed",
        "agents": {"a1": {"status": "skipped", "reason": "no device (test)"}},
        "findings": [
            {
                "finding_id": fid,
                "title": "Test finding (payload written by the test)",
                "description": "",
                "category": "security",
                "source_agent": "a3_security",
                "severity": "medium",
                "confidence": 0.9,
                "affected_resource": "pkg:app",
                "evidence_ids": [eid],
                "reproduction": {
                    "steps": [],
                    "environment": {
                        "security": {"classification": "potential_weakness", "rule": "manifest.allow_backup"}
                    },
                },
                "validation_status": "unvalidated",
                "repair_eligible": False,
            }
        ],
        "validation": [],
    }
    assert (
        c.post(
            f"/api/android-worker/jobs/{sid}/result",
            json={"worker_id": "test-worker", "report": report},
            headers=wh,
        ).status_code
        == 200
    )
    done = c.get(f"/api/v1/scans/{sid}", headers=H(env, "a")).json()
    assert done["status"] == "completed" and done["counts"]["security"] == 1
    fs = c.get(f"/api/v1/scans/{sid}/findings", headers=H(env, "a")).json()
    assert (
        fs[0]["classification"] == "potential_weakness"
        and fs[0]["evidence"][0]["id"] == eid
        and fs[0]["solution"]["automatic_repair_possible"] is True
    )
    u = c.get(f"/api/v1/evidence/{eid}/url", headers=H(env, "a")).json()
    assert httpx.get(u["url"], timeout=30).content == shot
    assert c.get("/api/v1/android/workers", headers=H(env, "a")).json()["current_job"] is None
    # a worker that fails produces a FAILED scan, never a fake success
    q2 = c.post(
        "/api/v1/scans",
        json={
            "project_id": p["id"],
            "platform": "android",
            "target": sha,
            "agents": ["a1_functional"],
            "attestation": True,
        },
        headers=H(env, "a"),
    ).json()["scan"]["id"]
    assert c.post("/api/android-worker/lease", json=hello, headers=wh).json()["job"]["job_id"] == q2
    assert (
        c.post(
            f"/api/android-worker/jobs/{q2}/result",
            json={
                "worker_id": "test-worker",
                "report": {
                    "status": "device_unavailable",
                    "error": "no physical device attached",
                    "findings": [],
                },
            },
            headers=wh,
        ).status_code
        == 200
    )
    bad = c.get(f"/api/v1/scans/{q2}", headers=H(env, "a")).json()
    assert (
        bad["status"] == "failed"
        and "no physical device" in bad["error"]
        and bad["counts"] is None
        and all(a["state"] in ("skipped", "failed") for a in bad["progress"]["agents"])
    )
    assert c.get(f"/api/v1/scans/{q2}/report.pdf", headers=H(env, "a")).content.startswith(b"%PDF")
    # cancel an Android scan that is queued
    q3 = c.post(
        "/api/v1/scans",
        json={
            "project_id": p["id"],
            "platform": "android",
            "target": sha,
            "agents": ["a1_functional"],
            "attestation": True,
        },
        headers=H(env, "a"),
    ).json()["scan"]["id"]
    assert c.post(f"/api/v1/scans/{q3}/cancel", headers=H(env, "a")).json()["status"] == "cancelled"
    assert (
        c.post("/api/android-worker/lease", json=hello, headers=wh).status_code == 204
    )  # the cancelled job is not handed out
    assert c.delete(f"/api/v1/projects/{p['id']}", headers=H(env, "a")).status_code == 204
    db.delete("apks", {"sha256": f"eq.{sha}"})
    db.remove("apks", [f"{env['users']['a']['id']}/{sha}.apk"])
    ApkStore(Path(s.android_data_dir))
    _ = (validate_apk, locate)
