"""Phase 9: a repair run through the REAL queue path (portable Redis + a Celery worker process consuming the `repair` queue) with the real Supabase project and a real
local git repository. The worker process is started with a scripted patch author (MOCK provider, patched in that process only: the pipeline is real, the patch is
hand-written; no Gemini). Proves queue routing for repairs, execution in a separate process, persistence and the interrupted-run recovery."""

from __future__ import annotations

import os
import subprocess
import sys
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parent))
import repair_support as S  # noqa: E402

import app.repair  # noqa: E402, F401
from app.config.settings import Settings, get_settings  # noqa: E402
from app.main import create_app  # noqa: E402
from app.product import executor, queueing  # noqa: E402
from app.product.db import Supa  # noqa: E402
from app.product.maintenance import recover_interrupted_repairs  # noqa: E402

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
    pytest.mark.skipif(not __import__("shutil").which("node"), reason="node is required"),
]
PORT = 6392
PASSWORD = "Test-Pass-" + uuid.uuid4().hex[:10]
WORKER_CODE = (
    "import sys; sys.path.insert(0, r'{tests}'); import repair_support as S; import app.repair; import app.product.repairs as rp; "
    "from app.llm.mock import ScriptedProvider; "
    "rp.build_provider = lambda s: ScriptedProvider([S.edit(S.PROFILE, S.BUGGY, S.GOOD_FIX)], model='scripted-mock', repeat_last=True); "
    "from app.product.queueing import celery_app; "
    "celery_app.worker_main(['worker','-Q','repair','-P','threads','-c','2','--loglevel=warning','-n','repairtest@%h'])"
)


def kill_tree(p: subprocess.Popen) -> None:
    if p.poll() is None:
        subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"], capture_output=True, check=False)  # noqa: S603, S607
        p.wait(timeout=15)


@pytest.fixture(scope="module")
def stack(tmp_path_factory):  # noqa: ANN001, ANN201
    tmp = tmp_path_factory.mktemp("repair-celery")
    url = f"redis://127.0.0.1:{PORT}/0"
    redis_p = subprocess.Popen(
        [str(REDIS), "--port", str(PORT), "--save", "", "--appendonly", "no"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    ws = tmp / "ws"
    env = {
        **os.environ,
        "REDIS_URL": url,
        "QUEUE_MODE": "celery",
        "PYTHONPATH": str(ROOT / "backend"),
        "REPAIR_AUTHORIZED_LOCAL_ROOTS": str(tmp / "repos"),
        "REPAIR_WORKSPACE_DIR": str(ws),
        "REPAIR_ALLOW_UNISOLATED": "true",
        "REPAIR_BACKEND": "process",
        "REPAIR_CMD_TIMEOUT_SECONDS": "90",
        "LLM_PROVIDER": "gemini",
        "GEMINI_API_KEY": "unused-scripted",
        "REPORTS_DIR": str(tmp / "rep"),
    }
    settings = S.settings_for(
        tmp,
        redis_url=url,
        queue_mode="celery",
        api_access_key="",
        llm_provider="gemini",
        gemini_api_key="unused-scripted",
        repair_workspace_dir=str(ws),
    )
    worker = None
    try:
        deadline = time.time() + 20
        while time.time() < deadline and not queueing.redis_online(settings):
            time.sleep(0.3)
        assert queueing.redis_online(settings), "redis did not start"
        queueing.celery_app.conf.broker_url = url
        # another test module may already have used this shared app against ITS broker: drop the cached connection/producer pools,
        # otherwise ping/enqueue keep talking to the old Redis and the worker never "comes up"
        for pool_owner, attr in ((queueing.celery_app, "_pool"), (queueing.celery_app.amqp, "_producer_pool")):
            old_pool = getattr(pool_owner, attr, None)
            if old_pool is not None:
                try:
                    old_pool.force_close_all()
                except Exception:  # noqa: BLE001, S110
                    pass
                setattr(pool_owner, attr, None)
        worker = subprocess.Popen(
            [sys.executable, "-c", WORKER_CODE.format(tests=str(Path(__file__).parent))],
            cwd=ROOT / "backend",
            env=env,
            stdout=(tmp / "worker.log").open("ab"),
            stderr=subprocess.STDOUT,
        )
        deadline = time.time() + 90
        while time.time() < deadline:
            assert worker.poll() is None, (
                "worker exited: " + (tmp / "worker.log").read_text(errors="replace")[-600:]
            )
            try:
                if queueing.celery_app.control.ping(timeout=1.5):
                    break
            except Exception:  # noqa: BLE001, S110
                pass
        else:
            raise AssertionError("celery worker did not come up")
    except BaseException:
        if worker:
            kill_tree(worker)
        kill_tree(redis_p)
        raise
    app = create_app()
    app.dependency_overrides[get_settings] = lambda: settings
    executor.reset_default_service()
    db = Supa(BASE)
    email = f"autofix-test-rc-{uuid.uuid4().hex[:8]}@example.test"
    uid = db.admin_create_user(email, PASSWORD)
    tok = db.sign_in(email, PASSWORD)
    yield {
        "client": TestClient(app),
        "db": db,
        "H": {"Authorization": f"Bearer {tok}"},
        "uid": uid,
        "tmp": tmp,
        "settings": settings,
    }
    kill_tree(worker)
    kill_tree(redis_p)
    db.admin_delete_user(uid)
    executor.reset_default_service()


def seed(stack):  # noqa: ANN001, ANN201
    c, db, h = stack["client"], stack["db"], stack["H"]
    p = c.post("/api/v1/projects", json={"name": "repair-celery", "platform": "web"}, headers=h).json()
    az = c.post(
        f"/api/v1/projects/{p['id']}/authorizations",
        json={
            "target_type": "web_host",
            "target_value": "rc.example",
            "statement": "I own this host and may test it.",
        },
        headers=h,
    ).json()
    sc = db.insert(
        "scans",
        {
            "owner_id": stack["uid"],
            "project_id": p["id"],
            "authorization_id": az["id"],
            "platform": "web",
            "target": "http://rc.example",
            "status": "completed",
        },
    )[0]
    f = S.finding()
    fr = db.insert(
        "findings",
        {
            "owner_id": stack["uid"],
            "scan_id": sc["id"],
            "title": f["title"],
            "description": f["description"],
            "category": "functional",
            "source_agent": "a1_functional",
            "severity": "high",
            "confidence": 0.7,
            "affected_resource": f["affected_resource"],
            "evidence_ids": [],
            "reproduction": f["reproduction"],
            "validation_status": "confirmed_bug",
            "repair_eligible": True,
        },
    )[0]
    return sc, fr


def test_repair_runs_in_a_separate_celery_worker_and_publishes_a_new_branch(stack) -> None:  # noqa: ANN001
    c, h = stack["client"], stack["H"]
    assert (
        c.get("/api/v1/capabilities", headers=h).json()["integrations"]["queue"]["backend"] == "celery+redis"
    )
    repo = S.make_repo(stack["tmp"], "express-api", "celery-flow")
    main_before = S.git(repo, "rev-parse", "main")
    _sc, fr = seed(stack)
    r = c.post(
        f"/api/v1/findings/{fr['id']}/repairs",
        json={
            "source": {"kind": "local", "path": str(repo)},
            "app": S.express_spec().model_dump(),
            "attestation": True,
        },
        headers=h,
    )
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    assert r.json()["status"] == "queued", "the API only enqueues; the worker process does the work"
    t0, rep = time.time(), {}
    while time.time() - t0 < 400:
        rep = c.get(f"/api/v1/repairs/{rid}", headers=h).json()
        if rep["status"] not in ("queued", "running"):
            break
        time.sleep(1.0)
    assert rep["status"] == "awaiting_approval", rep
    assert rep["verification"]["fixed"] is True and "404" in rep["diff"]
    assert (
        c.post(f"/api/v1/repairs/{rid}/approve", json={"approve": True}, headers=h).json()["status"]
        == "approved"
    )
    pub = c.post(f"/api/v1/repairs/{rid}/publish-branch", headers=h)
    assert pub.status_code == 200 and pub.json()["status"] == "branch_published"
    assert (
        S.git(repo, "branch", "--list", rep["repair_branch"]) != ""
        and S.git(repo, "rev-parse", "main") == main_before
    )


def test_repairs_left_running_by_a_dead_worker_are_recovered_as_failed(stack) -> None:  # noqa: ANN001
    c, db = stack["client"], stack["db"]
    sc, fr = seed(stack)
    old = (datetime.now(UTC) - timedelta(minutes=30)).isoformat()
    row = db.insert(
        "repairs",
        {
            "owner_id": stack["uid"],
            "finding_id": fr["id"],
            "scan_id": sc["id"],
            "root_cause": "x",
            "diff": "",
            "status": "running",
            "started_at": old,
            "created_at": old,
            "source": {"kind": "local", "path": "x"},
            "app_spec": {},
            "attestation": True,
        },
    )[0]
    assert recover_interrupted_repairs(stack["settings"], db) >= 1
    after = c.get(f"/api/v1/repairs/{row['id']}", headers=stack["H"]).json()
    assert after["status"] == "failed" and "interrupted" in after["reason"]
