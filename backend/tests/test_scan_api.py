"""API-level tests (FastAPI TestClient + real browser scans)."""

from __future__ import annotations

import time

import pytest

pytestmark = pytest.mark.browser


def _wait(client, scan_id, timeout=120):
    t0 = time.time()
    while time.time() - t0 < timeout:
        s = client.get(f"/api/scans/{scan_id}").json()
        if s["status"] not in ("queued", "running"):
            return s
        time.sleep(0.5)
    raise AssertionError("timeout waiting for scan")


def test_full_scan_flow(api_client, correct_server):
    r = api_client.post(
        "/api/scans",
        json={
            "target_url": correct_server.url,
            "attestation": True,
            "limits": {"max_pages": 4, "max_actions": 6, "max_seconds": 60, "nav_timeout_ms": 8000},
        },
    )
    assert r.status_code == 202, r.text
    sid = r.json()["scan_id"]
    assert r.json()["status"] in ("queued", "running")
    done = _wait(api_client, sid)
    assert done["status"] == "completed" and done["finding_count"] == 0

    rep = api_client.get(f"/api/scans/{sid}/report")
    assert rep.status_code == 200 and rep.json()["scan_id"] == sid
    ev = api_client.get(f"/api/scans/{sid}/evidence").json()
    assert len(ev) > 5
    shot = next(e for e in ev if e["kind"] == "screenshot")
    c = api_client.get(f"/api/scans/{sid}/evidence/{shot['evidence_id']}")
    assert c.status_code == 200 and c.headers["content-type"] == "image/png" and c.content[:4] == b"\x89PNG"
    dom = next(e for e in ev if e["kind"] == "dom")
    d = api_client.get(f"/api/scans/{sid}/evidence/{dom['evidence_id']}")
    assert d.headers["content-type"].startswith("text/plain")  # never rendered as HTML


def test_status_and_cancel_endpoints(api_client, faulty_server):
    r = api_client.post(
        "/api/scans",
        json={
            "target_url": faulty_server.url + "/hang",
            "attestation": True,
            "limits": {"max_seconds": 60, "nav_timeout_ms": 30000},
        },
    )
    sid = r.json()["scan_id"]
    time.sleep(2)
    assert api_client.get(f"/api/scans/{sid}").json()["status"] == "running"
    c = api_client.post(f"/api/scans/{sid}/cancel")
    assert c.status_code == 200
    assert _wait(api_client, sid, 30)["status"] == "cancelled"
    assert api_client.get(f"/api/scans/{sid}/report").status_code == 200


def test_report_not_ready_returns_409(api_client, faulty_server):
    sid = api_client.post(
        "/api/scans",
        json={
            "target_url": faulty_server.url + "/hang",
            "attestation": True,
            "limits": {"max_seconds": 30, "nav_timeout_ms": 30000},
        },
    ).json()["scan_id"]
    assert api_client.get(f"/api/scans/{sid}/report").status_code == 409
    api_client.post(f"/api/scans/{sid}/cancel")
    _wait(api_client, sid, 30)


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:9/",
        "http://localhost/",
        "http://10.0.0.1/",
        "http://192.168.1.1/",
        "http://[::1]/",
        "http://2130706433/",
        "https://example.com/",
        "http://0x7f000001/",
    ],
)
def test_unauthorized_and_internal_targets_rejected_403(api_client, url):
    r = api_client.post("/api/scans", json={"target_url": url, "attestation": True})
    assert r.status_code == 403, (url, r.text)
    assert "target not allowed" in r.json()["detail"]


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "ftp://example.com/",
        "javascript:alert(1)",
        "http://user:pw@example.com/",
        "not-a-valid-url",
    ],
)
def test_invalid_urls_rejected_400(api_client, url):
    r = api_client.post("/api/scans", json={"target_url": url, "attestation": True})
    assert r.status_code == 400, (url, r.text)


def test_attestation_required(api_client, correct_server):
    r = api_client.post("/api/scans", json={"target_url": correct_server.url, "attestation": False})
    assert r.status_code == 400
    assert api_client.post("/api/scans", json={"target_url": correct_server.url}).status_code == 422


def test_unknown_and_malformed_ids_404(api_client):
    for sid in ["00000000-0000-0000-0000-000000000000", "../../etc/passwd", "abc"]:
        assert api_client.get(f"/api/scans/{sid}").status_code == 404
        assert api_client.get(f"/api/scans/{sid}/report").status_code == 404


def test_evidence_path_traversal_blocked(api_client, correct_server):
    sid = api_client.post(
        "/api/scans",
        json={
            "target_url": correct_server.url,
            "attestation": True,
            "limits": {"max_pages": 1, "max_actions": 0, "max_seconds": 30, "nav_timeout_ms": 8000},
        },
    ).json()["scan_id"]
    _wait(api_client, sid)
    for eid in ["../index", "..%2F..%2Fsecret", "index.json", "x" * 36]:
        assert api_client.get(f"/api/scans/{sid}/evidence/{eid}").status_code == 404


def test_extra_fields_rejected(api_client, correct_server):
    r = api_client.post("/api/scans", json={"target_url": correct_server.url, "attestation": True, "evil": 1})
    assert r.status_code == 422


def test_api_key_enforced_when_configured(api_client, monkeypatch, correct_server):
    from app.config.settings import get_settings

    monkeypatch.setenv("API_ACCESS_KEY", "k-123456")
    get_settings.cache_clear()
    body = {
        "target_url": correct_server.url,
        "attestation": True,
        "limits": {"max_pages": 1, "max_actions": 0, "max_seconds": 30},
    }
    assert api_client.post("/api/scans", json=body).status_code == 401
    assert api_client.post("/api/scans", json=body, headers={"X-API-Key": "wrong"}).status_code == 401
    ok = api_client.post("/api/scans", json=body, headers={"X-API-Key": "k-123456"})
    assert ok.status_code == 202
    sid = ok.json()["scan_id"]
    assert api_client.get(f"/api/scans/{sid}").status_code == 401
    api_client.post(f"/api/scans/{sid}/cancel", headers={"X-API-Key": "k-123456"})


def test_dev_local_targets_ignored_in_production_mode(api_client, monkeypatch, correct_server):
    from app.config.settings import get_settings

    monkeypatch.setenv("APP_ENV", "production")
    get_settings.cache_clear()
    r = api_client.post("/api/scans", json={"target_url": correct_server.url, "attestation": True})
    assert r.status_code == 403
