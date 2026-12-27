"""Android endpoints.

User side (API key): upload + validate an APK, queue a scan, read status/report, cancel.
Worker side (bearer token, outbound connection from the developer's computer): hello, lease, download the APK, events, result.
APKs are stored privately; unknown APKs are rejected at scan time (authorization), uploads are never executed by the backend.
"""

from __future__ import annotations

import hmac
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, Form, Header, HTTPException, UploadFile
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, ConfigDict, Field

from app.android.apk import ApkNotAuthorized, ApkRejected, ApkStore, authorize_apk, validate_apk
from app.android.engine import LIMITATIONS
from app.android.env import locate
from app.api.scans import require_api_key
from app.config.settings import Settings, get_settings
from app.workers.android_jobs import AndroidJobQueue, QueueFull, get_queue

router = APIRouter(tags=["android"])
HOOKS: dict[
    str, Any
] = {}  # set by the product layer (worker presence, live progress, evidence, result persistence)


def _hook(name: str, *args: Any) -> None:
    fn = HOOKS.get(name)
    if fn is not None:
        try:
            fn(*args)
        except Exception:  # noqa: BLE001 - the worker protocol must not fail because persistence did
            import logging

            logging.getLogger("autofix.android").exception("hook %s failed", name)


_SHA = re.compile(r"^[0-9a-f]{64}$")
_ID = re.compile(r"^[0-9a-fA-F-]{36}$")
AGENTS = {"a1", "a2", "a3", "a4", "a5"}


class Step(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: str = Field(
        pattern=r"^(tap|type|back|expect_visible|expect_absent|expect_text|expect_enabled|expect_disabled)$"
    )
    target: str = Field(default="", max_length=120, pattern=r"^[A-Za-z0-9_.:-]*$")
    value: str | None = Field(default=None, max_length=200)
    equals: str | None = Field(default=None, max_length=200)
    contains: str | None = Field(default=None, max_length=200)


class Scenario(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,40}$")
    steps: list[Step] = Field(min_length=1, max_length=40)


class ScanCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    apk_sha256: str
    attestation: bool = False
    agents: list[str] = Field(default_factory=lambda: ["a1", "a2", "a3", "a4", "a5"])
    scenarios: list[Scenario] = Field(default_factory=list, max_length=20)
    test_data: dict[str, str] = Field(default_factory=dict)
    explore_steps: int = Field(default=25, ge=1, le=60)
    explore_seconds: float = Field(default=180, ge=10, le=600)
    perf_runs: int = Field(default=3, ge=1, le=7)


def store(settings: Settings = Depends(get_settings)) -> ApkStore:
    return ApkStore(Path(settings.android_data_dir))


def queue() -> AndroidJobQueue:
    return get_queue()


def worker_auth(authorization: str = Header(default=""), settings: Settings = Depends(get_settings)) -> None:
    if not settings.android_worker_token:
        raise HTTPException(
            status_code=503, detail="the Android worker connection is disabled (ANDROID_WORKER_TOKEN not set)"
        )
    token = authorization.removeprefix("Bearer ").strip()
    if not hmac.compare_digest(token.encode(), settings.android_worker_token.encode()):
        raise HTTPException(status_code=401, detail="invalid worker token")


# ------------------------------------------------------------------------------------------------ user side
@router.get("/android/status", dependencies=[Depends(require_api_key)])
def status(q: AndroidJobQueue = Depends(queue), settings: Settings = Depends(get_settings)) -> dict[str, Any]:
    tc = locate(settings)
    return {
        "worker": q.snapshot(),
        "backend_validation_tools": {"aapt2": bool(tc.aapt2), "apksigner": bool(tc.apksigner)},
        "public_uploads_enabled": settings.android_allow_public_uploads,
        "trusted_package_prefixes": settings.android_trusted_prefixes,
        "limitations": LIMITATIONS,
    }


@router.post("/android/apks", status_code=201, dependencies=[Depends(require_api_key)])
async def upload_apk(
    file: UploadFile = File(...),  # noqa: B008
    attestation: bool = Form(False),
    st: ApkStore = Depends(store),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:  # noqa: B008
    tc = locate(settings)
    limit = settings.android_max_apk_mb * 1024 * 1024
    tmp = Path(tempfile.mkdtemp(prefix="apk-upload-", dir=st.root / "work"))
    try:
        p = tmp / "upload.apk"
        size = 0
        with p.open("wb") as fh:
            while chunk := await file.read(1 << 20):
                size += len(chunk)
                if size > limit:
                    raise HTTPException(
                        status_code=413, detail=f"file larger than {settings.android_max_apk_mb} MB"
                    )
                fh.write(chunk)
        try:
            info = validate_apk(p, tc, settings)
        except ApkRejected as exc:
            raise HTTPException(status_code=503 if exc.kind == "tool" else 422, detail=exc.reason) from exc
        try:
            reason = authorize_apk(info, attestation=attestation, settings=settings)
        except ApkNotAuthorized as exc:
            raise HTTPException(status_code=403, detail=exc.reason) from exc
        st.put(p, info)
        return {
            "apk_sha256": info.sha256,
            "package": info.package,
            "version": info.version_name,
            "authorization": reason,
            "apk": info.to_dict(),
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@router.post("/android/scans", status_code=202, dependencies=[Depends(require_api_key)])
def create_scan(
    body: ScanCreate,
    st: ApkStore = Depends(store),
    q: AndroidJobQueue = Depends(queue),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    if not _SHA.match(body.apk_sha256):
        raise HTTPException(status_code=400, detail="invalid apk_sha256")
    bad = set(body.agents) - AGENTS
    if bad:
        raise HTTPException(status_code=400, detail=f"unknown agents: {sorted(bad)}")
    stored = st.get(body.apk_sha256)
    if stored is None:
        raise HTTPException(status_code=404, detail="APK not uploaded")
    try:
        authorize_apk(stored[1], attestation=body.attestation, settings=settings)
    except ApkNotAuthorized as exc:
        raise HTTPException(status_code=403 if body.attestation else 400, detail=exc.reason) from exc
    try:
        rec = q.submit(
            {
                "apk_sha256": body.apk_sha256,
                "attestation": body.attestation,
                "agents": body.agents,
                "scenarios": [
                    {"id": s.id, "steps": [x.model_dump(exclude_none=True) for x in s.steps]}
                    for s in body.scenarios
                ],
                "test_data": body.test_data,
                "explore_steps": body.explore_steps,
                "explore_seconds": body.explore_seconds,
                "perf_runs": body.perf_runs,
                "timeout_seconds": settings.android_job_timeout_seconds,
            }
        )
    except QueueFull as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    return {"job_id": rec.job_id, "status": rec.status, "worker_online": q.snapshot()["worker_online"]}


def _rec(q: AndroidJobQueue, job_id: str):  # noqa: ANN202
    rec = q.get(job_id) if _ID.match(job_id) else None
    if rec is None:
        raise HTTPException(status_code=404, detail="scan not found")
    return rec


@router.get("/android/scans/{job_id}", dependencies=[Depends(require_api_key)])
def get_scan(job_id: str, q: AndroidJobQueue = Depends(queue)) -> dict[str, Any]:
    r = _rec(q, job_id)
    return {
        "job_id": r.job_id,
        "status": r.status,
        "error": r.error,
        "cancel_requested": r.cancel_requested,
        "events": r.events[-20:],
        "summary": (r.report or {}).get("summary"),
        "agents": (r.report or {}).get("agents"),
    }


@router.get("/android/scans/{job_id}/report", dependencies=[Depends(require_api_key)])
def get_report(job_id: str, q: AndroidJobQueue = Depends(queue)) -> dict[str, Any]:
    r = _rec(q, job_id)
    if r.report is None:
        raise HTTPException(status_code=409, detail=f"no report yet (status {r.status})")
    return r.report


@router.post("/android/scans/{job_id}/cancel", dependencies=[Depends(require_api_key)])
def cancel_scan(job_id: str, q: AndroidJobQueue = Depends(queue)) -> dict[str, Any]:
    _rec(q, job_id)
    r = q.cancel(job_id)
    assert r is not None
    return {"job_id": r.job_id, "status": r.status, "cancel_requested": r.cancel_requested}


# ------------------------------------------------------------------------------------------------ worker side
class Hello(BaseModel):
    model_config = ConfigDict(extra="forbid")
    worker_id: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,64}$")
    environment: dict[str, Any] = Field(default_factory=dict)
    device: dict[str, Any] = Field(default_factory=dict)


class WorkerEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    worker_id: str
    phase: str = Field(default="", max_length=60)
    message: str = Field(default="", max_length=300)


class WorkerResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    worker_id: str
    report: dict[str, Any]


@router.post("/android-worker/hello", dependencies=[Depends(worker_auth)])
def hello(body: Hello, q: AndroidJobQueue = Depends(queue)) -> dict[str, Any]:
    q.hello(body.worker_id, {"environment": body.environment, "device": body.device})
    _hook("worker", body.worker_id, body.environment, body.device)
    return {"ok": True}


@router.post("/android-worker/lease", dependencies=[Depends(worker_auth)], response_model=None)
def lease(body: Hello, q: AndroidJobQueue = Depends(queue)) -> Response | dict[str, Any]:
    q.hello(body.worker_id, {"environment": body.environment, "device": body.device})
    _hook("worker", body.worker_id, body.environment, body.device)
    rec = q.lease(body.worker_id)
    if rec is None:
        return Response(status_code=204)
    return {"job": rec.job}


@router.get("/android-worker/jobs/{job_id}/apk", dependencies=[Depends(worker_auth)])
def download_apk(
    job_id: str, worker_id: str, q: AndroidJobQueue = Depends(queue), st: ApkStore = Depends(store)
) -> FileResponse:
    r = _rec(q, job_id)
    if r.worker_id != worker_id or r.status not in ("leased", "running"):
        raise HTTPException(status_code=403, detail="job is not leased to this worker")
    s = st.get(r.job["apk_sha256"])
    if s is None:
        raise HTTPException(status_code=404, detail="APK missing")
    return FileResponse(
        s[0], media_type="application/vnd.android.package-archive", filename=f"{r.job['apk_sha256']}.apk"
    )


@router.post("/android-worker/jobs/{job_id}/events", dependencies=[Depends(worker_auth)])
def event(job_id: str, body: WorkerEvent, q: AndroidJobQueue = Depends(queue)) -> dict[str, Any]:
    r = q.event(job_id, body.worker_id, body.model_dump())
    if r is None:
        raise HTTPException(
            status_code=409, detail="job is not active for this worker (cancelled, expired or finished)"
        )
    _hook("event", job_id, body.worker_id, body.phase, body.message)
    return {"cancel": r.cancel_requested}


@router.post("/android-worker/jobs/{job_id}/result", dependencies=[Depends(worker_auth)])
def result(job_id: str, body: WorkerResult, q: AndroidJobQueue = Depends(queue)) -> dict[str, Any]:
    if not q.complete(job_id, body.worker_id, body.report):
        raise HTTPException(status_code=409, detail="job is not active for this worker")
    _hook("result", job_id, body.worker_id, body.report)
    return {"ok": True}


class WorkerEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")
    worker_id: str
    evidence_id: str = Field(pattern=r"^[0-9a-fA-F-]{36}$")
    kind: str = Field(max_length=20)
    sha256: str | None = Field(default=None, max_length=64)
    metadata: dict[str, Any] = Field(default_factory=dict)
    data_b64: str = Field(max_length=12_000_000)


@router.post("/android-worker/jobs/{job_id}/evidence", dependencies=[Depends(worker_auth)])
def upload_evidence(job_id: str, body: WorkerEvidence, q: AndroidJobQueue = Depends(queue)) -> dict[str, Any]:
    r = _rec(q, job_id)
    if r.worker_id != body.worker_id or r.status not in ("leased", "running"):
        raise HTTPException(status_code=409, detail="job is not active for this worker")
    fn = HOOKS.get("evidence")
    if fn is not None:
        try:
            fn(job_id, body.evidence_id, body.kind, body.sha256, body.metadata, body.data_b64)
        except ValueError as exc:
            raise HTTPException(status_code=413, detail=str(exc)) from exc
    return {"ok": True}
