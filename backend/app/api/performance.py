"""Performance (A4) endpoints: real Lighthouse lab measurements. Target authorization and quota are enforced before a run is accepted."""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse

from app.api.scans import require_api_key
from app.appsec.quota import QuotaExceeded
from app.config.settings import Settings, get_settings
from app.llm import LLMNotConfigured, build_provider
from app.perf.android import PLANNED_TOOLING, get_android_adapter
from app.perf.catalog import DISCLAIMER
from app.perf.engine import LIMITATIONS, get_perf_quota
from app.perf.lighthouse import LighthouseUnavailable, locate
from app.perf.models import PerfRequest
from app.security.target_guard import TargetNotAllowed
from app.workers.perf_manager import PerfManager, get_perf_manager
from app.workers.workload_gate import get_gate

router = APIRouter(prefix="/performance", tags=["performance"], dependencies=[Depends(require_api_key)])
_ID = re.compile(r"^[0-9a-fA-F-]{36}$")


def manager(settings: Settings = Depends(get_settings)) -> PerfManager:
    return get_perf_manager(settings)


def _rec(mgr: PerfManager, run_id: str):  # noqa: ANN202
    rec = mgr.get(run_id) if _ID.match(run_id) else None
    if rec is None:
        raise HTTPException(status_code=404, detail="performance run not found")
    return rec


def _view(rec) -> dict:  # noqa: ANN001
    return {
        "run_id": rec.run_id,
        "status": rec.status,
        "target_url": rec.target_url,
        "created_at": rec.created_at,
        "finished_at": rec.finished_at,
        "error": rec.error,
        "summary": rec.summary,
        "disclaimer": DISCLAIMER,
    }


@router.get("/tools")
def tools(settings: Settings = Depends(get_settings)) -> dict:
    try:
        t = locate(settings)
        lh = {"status": "installed", "lighthouse": t.version, "node": "found", "chrome": "found"}
    except LighthouseUnavailable as exc:
        lh = {"status": "unavailable", "reason": exc.reason}
    ok, why = get_android_adapter().availability()
    return {
        "lighthouse": lh,
        "android": {
            "status": "available" if ok else "unavailable",
            "reason": why,
            "planned_tooling": PLANNED_TOOLING,
        },
        "quota": get_perf_quota(settings).snapshot(),
        "workload_gate": get_gate().snapshot(),
        "limitations": LIMITATIONS,
    }


@router.post("/runs", status_code=202)
async def start(
    body: PerfRequest, mgr: PerfManager = Depends(manager), settings: Settings = Depends(get_settings)
) -> dict:
    try:
        pre = await mgr.preauthorize(body)
    except PermissionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except TargetNotAllowed as exc:
        raise HTTPException(
            status_code=400 if exc.kind == "invalid" else 403, detail=f"target not allowed: {exc.reason}"
        ) from exc
    except QuotaExceeded as exc:
        raise HTTPException(status_code=429, detail=exc.reason) from exc
    provider = None
    if body.use_llm:
        try:
            provider = mgr._provider or build_provider(settings)  # noqa: SLF001
        except LLMNotConfigured as exc:
            pre[1].release()
            raise HTTPException(status_code=400, detail=f"LLM not configured: {exc}") from exc
        if provider is None:
            pre[1].release()
            raise HTTPException(
                status_code=400, detail="use_llm needs LLM_PROVIDER=gemini and GEMINI_API_KEY"
            )
    return _view(mgr.create(body, pre, provider))


@router.get("/runs/{run_id}")
def status(run_id: str, mgr: PerfManager = Depends(manager)) -> dict:
    return _view(_rec(mgr, run_id))


@router.post("/runs/{run_id}/cancel")
def cancel(run_id: str, mgr: PerfManager = Depends(manager)) -> dict:
    _rec(mgr, run_id)
    return _view(mgr.cancel(run_id))  # type: ignore[arg-type]


@router.get("/runs/{run_id}/report")
def report(run_id: str, mgr: PerfManager = Depends(manager)):  # noqa: ANN201
    rec = _rec(mgr, run_id)
    if rec.report_path is None or not rec.report_path.exists():
        raise HTTPException(status_code=409, detail=f"report not ready (status: {rec.status})")
    return FileResponse(rec.report_path, media_type="application/json")
