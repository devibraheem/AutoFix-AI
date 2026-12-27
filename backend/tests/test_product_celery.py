"""Phase 8: the REAL queue path. Starts a portable Redis and a Celery worker process (threads pool), then runs scans through Redis/Celery:
routing to separate queues, idempotent redelivery, interrupted-worker recovery and the behaviour when Redis is down."""

from __future__ import annotations

import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import app.repair  # noqa: F401
from app.config.settings import Settings, get_settings
from app.main import create_app
from app.product import executor, queueing
from app.product.db import Supa
from app.product.maintenance import recover_interrupted
from app.product.service import queue_name
from app.workers.android_jobs import AndroidJobQueue

from .conftest import bench

ROOT = Path(__file__).resolve().parents[2]
REDIS = ROOT / "tools" / "redis" / "redis-server.exe"
BASE = Settings()
pytestmark = [
    pytest.mark.skipif(
        not REDIS.exists(), reason="BLOCKED: portable Redis not installed (scripts/install_redis.py)"
    ),
    pytest.mark.skipif(
        not (BASE.supabase_url and BASE.supabase_service_role_key),
        reason="BLOCKED: Supabase credentials not configured",
    ),
]
PORT = 6391
PASSWORD = "Test-Pass-" + uuid.uuid4().hex[:10]
WORKER_CODE = (
    "import app.repair; from app.product.queueing import celery_app; "
    "celery_app.worker_main(['worker','-Q','web,security,performance,repair','-P','threads','-c','3','--loglevel=warning','-n','test@%h'])"
)


def kill_tree(p: subprocess.Popen) -> None:
    if p.poll() is None:
        subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"], capture_output=True, check=False)  # noqa: S603, S607
        p.wait(timeout=15)


@pytest.fixture(scope="module")
def stack(tmp_path_factory):  # noqa: ANN001, ANN201
    tmp = tmp_path_factory.mktemp("celery")
    srv = bench.BenchmarkServer("faulty").start()
    redis_p = subprocess.Popen(
        [str(REDIS), "--port", str(PORT), "--save", "", "--appendonly", "no"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    url = f"redis://127.0.0.1:{PORT}/0"
    env = {
        **os.environ,
        "REDIS_URL": url,
        "APP_ENV": "development",
        "DEV_LOCAL_TARGETS": f"127.0.0.1:{srv.port}",
        "EVIDENCE_DIR": str(tmp / "ev"),
        "REPORTS_DIR": str(tmp / "rep"),
        "QUEUE_MODE": "celery",
        "PYTHONPATH": str(ROOT / "backend"),
    }
    settings = Settings(
        redis_url=url,
        app_env="development",
        dev_local_targets=f"127.0.0.1:{srv.port}",
        evidence_dir=str(tmp / "ev"),
        reports_dir=str(tmp / "rep"),
        queue_mode="celery",
        android_data_dir=str(tmp / "a"),
        api_access_key="",
    )

    def start_worker() -> subprocess.Popen:
        w = subprocess.Popen(
            [sys.executable, "-c", WORKER_CODE],
            cwd=ROOT / "backend",
            env=env,
            stdout=(tmp / "worker.log").open("ab"),
            stderr=subprocess.STDOUT,
        )
        deadline = time.time() + 90
        while time.time() < deadline:
            if w.poll() is not None:
                raise AssertionError(
                    "celery worker exited: " + (tmp / "worker.log").read_text(errors="replace")[-600:]
                )
            try:
                if queueing.celery_app.control.ping(timeout=1.5):
                    return w
            except Exception:  # noqa: BLE001, S110
                pass
        raise AssertionError("celery worker did not come up")

    try:
        deadline = time.time() + 20
        while time.time() < deadline and not queueing.redis_online(settings):
            time.sleep(0.3)
        assert queueing.redis_online(settings), "redis did not start"
        queueing.celery_app.conf.broker_url = url
        holder = {"worker": start_worker(), "start_worker": start_worker}
    except BaseException:
        kill_tree(redis_p)  # never leave an orphan Redis behind
        srv.stop()
        raise
    app = create_app()
    app.dependency_overrides[get_settings] = lambda: settings
    import app.workers.android_jobs as aj

    aj._queue = AndroidJobQueue()
    executor.reset_default_service()
    db = Supa(BASE)
    email = f"autofix-test-c-{uuid.uuid4().hex[:8]}@example.test"
    uid = db.admin_create_user(email, PASSWORD)
    tok = db.sign_in(email, PASSWORD)
    yield {
        "client": TestClient(app),
        "db": db,
        "H": {"Authorization": f"Bearer {tok}"},
        "settings": settings,
        "server": srv,
        "redis": redis_p,
        "w": holder,
    }
    kill_tree(holder["worker"])
    kill_tree(redis_p)
    db.admin_delete_user(uid)
    srv.stop()
    executor.reset_default_service()


def wait(c, h, sid, timeout=280.0):  # noqa: ANN001, ANN201
    t0 = time.time()
    while time.time() - t0 < timeout:
        sc = c.get(f"/api/v1/scans/{sid}", headers=h).json()
        if sc["status"] in ("completed", "failed", "cancelled"):
            return sc
        time.sleep(1.0)
    raise AssertionError("scan did not finish")


def test_scan_runs_through_redis_and_celery_with_idempotent_redelivery(stack) -> None:  # noqa: ANN001
    c, h, db = stack["client"], stack["H"], stack["db"]
    cap = c.get("/api/v1/capabilities", headers=h).json()
    assert cap["integrations"]["queue"] == {
        "backend": "celery+redis",
        "online": True,
        "queues": ["web", "security", "performance", "repair"],
    }
    assert (
        queue_name(["a1_functional"]),
        queue_name(["a1_functional", "a3_security"]),
        queue_name(["a1_functional", "a4_performance"]),
    ) == ("web", "security", "performance")  # separate workloads
    p = c.post("/api/v1/projects", json={"name": "celery", "platform": "web"}, headers=h).json()
    sid = c.post(
        "/api/v1/scans",
        json={
            "project_id": p["id"],
            "platform": "web",
            "target": stack["server"].url,
            "agents": ["a1_functional"],
            "attestation": True,
        },
        headers=h,
    ).json()["scan"]["id"]
    final = wait(c, h, sid)
    assert final["status"] == "completed", final.get("error")
    assert (
        final["progress"]["agents"][0]["state"] == "completed"
        and final["counts"]["functional"] + final["counts"]["runtime_error"] >= 1
    )
    # the same task delivered again (acks-late redelivery) must not run the scan a second time
    assert executor.run_web_scan(stack["settings"], sid) == "skipped"
    assert len(db.select("findings", {"scan_id": f"eq.{sid}"})) == sum(
        final["counts"][k] for k in ("functional", "runtime_error", "ux", "security", "performance")
    )
    c.delete(f"/api/v1/projects/{p['id']}", headers=h)


def test_interrupted_worker_is_recovered_as_failed_and_work_resumes_after_restart(stack) -> None:  # noqa: ANN001
    c, h, db = stack["client"], stack["H"], stack["db"]
    p = c.post("/api/v1/projects", json={"name": "interrupt", "platform": "web"}, headers=h).json()
    sid = c.post(
        "/api/v1/scans",
        json={
            "project_id": p["id"],
            "platform": "web",
            "target": stack["server"].url,
            "agents": ["a1_functional"],
            "attestation": True,
        },
        headers=h,
    ).json()["scan"]["id"]
    t0 = time.time()
    ev: list = []
    while time.time() - t0 < 90:  # wait until the worker really started it (a node event exists)
        ev = c.get(f"/api/v1/scans/{sid}/events", headers=h).json()
        if any(e["type"] == "node" for e in ev):
            break
        time.sleep(0.5)
    assert any(e["type"] == "node" for e in ev)
    kill_tree(stack["w"]["worker"])  # simulate a crash of the worker machine
    assert c.get(f"/api/v1/scans/{sid}", headers=h).json()["status"] == "running"
    queueing._redis(stack["settings"]).delete(
        f"autofix:hb:{sid}"
    )  # the heartbeat key would expire by itself after 90 s
    assert recover_interrupted(stack["settings"], db, min_age_seconds=0) >= 1
    after = c.get(f"/api/v1/scans/{sid}", headers=h).json()
    assert after["status"] == "failed" and "interrupted" in after["error"] and after["counts"] is None
    stack["w"]["worker"] = stack["w"]["start_worker"]()  # a restarted worker works again
    sid2 = c.post(
        "/api/v1/scans",
        json={
            "project_id": p["id"],
            "platform": "web",
            "target": stack["server"].url,
            "agents": ["a1_functional"],
            "attestation": True,
        },
        headers=h,
    ).json()["scan"]["id"]
    assert wait(c, h, sid2)["status"] == "completed"
    c.delete(f"/api/v1/projects/{p['id']}", headers=h)


def test_scan_is_refused_honestly_when_the_queue_is_down(stack) -> None:  # noqa: ANN001
    c, h = stack["client"], stack["H"]
    kill_tree(stack["redis"])
    p = c.post("/api/v1/projects", json={"name": "down", "platform": "web"}, headers=h).json()
    r = c.post(
        "/api/v1/scans",
        json={
            "project_id": p["id"],
            "platform": "web",
            "target": stack["server"].url,
            "agents": ["a1_functional"],
            "attestation": True,
        },
        headers=h,
    )
    assert r.status_code == 503 and "queue" in r.json()["detail"]
    scans = [s for s in c.get("/api/v1/scans", headers=h).json() if s["project_id"] == p["id"]]
    assert scans and all(
        s["status"] == "failed" and "Redis" in (s["error"] or "") for s in scans
    )  # recorded as failed, never left queued or faked
    assert c.get("/api/v1/capabilities", headers=h).json()["integrations"]["queue"]["online"] is False
    c.delete(f"/api/v1/projects/{p['id']}", headers=h)
