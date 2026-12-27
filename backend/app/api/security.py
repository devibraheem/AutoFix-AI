"""Security (A3) endpoints: authorized PASSIVE assessment. Authorization and quota are enforced before a run is accepted."""

from __future__ import annotations

import asyncio
import re

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field

from app.api.scans import require_api_key
from app.appsec.authorization import ScanNotAuthorized, ownership_challenge
from app.appsec.engine import DISCLAIMER, LIMITATIONS
from app.appsec.mobsf import get_mobile_scanner
from app.appsec.models import SecurityRequest
from app.appsec.quota import QuotaExceeded, get_quota
from app.appsec.zap import ZapUnavailable, locate_zap
from app.config.settings import Settings, get_settings
from app.llm import LLMNotConfigured, build_provider
from app.security.target_guard import TargetNotAllowed, TargetPolicy, check_url
from app.workers.security_manager import SecurityManager, get_security_manager

router = APIRouter(prefix="/security", tags=["security"], dependencies=[Depends(require_api_key)])
_ID = re.compile(r"^[0-9a-fA-F-]{36}$")


def manager(settings: Settings = Depends(get_settings)) -> SecurityManager:
    return get_security_manager(settings)


def _rec(mgr: SecurityManager, run_id: str):  # noqa: ANN202
    rec = mgr.get(run_id) if _ID.match(run_id) else None
    if rec is None:
        raise HTTPException(status_code=404, detail="security run not found")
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


class ChallengeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_url: str = Field(min_length=8, max_length=2048)


@router.get("/scanners")
def scanners(settings: Settings = Depends(get_settings)) -> dict:
    try:
        jar, java = locate_zap(settings)
        zap = {"status": "installed", "jar": jar.name, "java": "found"}
    except ZapUnavailable as exc:
        zap = {"status": "unavailable", "reason": exc.reason}
    ok, why = get_mobile_scanner(settings).availability()
    return {
        "zap": zap,
        "mobsf": {"status": "available" if ok else "unavailable", "reason": why},
        "mode": "passive only",
        "quota": get_quota(settings).snapshot(),
        "limitations": LIMITATIONS,
    }


@router.post("/ownership/challenge")
def challenge(
    body: ChallengeRequest,
    mgr: SecurityManager = Depends(manager),
    settings: Settings = Depends(get_settings),
) -> dict:
    try:
        t = check_url(body.target_url, TargetPolicy.from_settings(settings))
    except TargetNotAllowed as exc:
        raise HTTPException(
            status_code=400 if exc.kind == "invalid" else 403, detail=f"target not allowed: {exc.reason}"
        ) from exc
    ch = ownership_challenge(t.host, mgr.secret)
    return {
        "host": ch["host"],
        "publish_at": f"{t.origin}{ch['path']}",
        "file_content": ch["content"],
        "next": "serve this exact content at the URL, then start a run with authorization.basis='verified_ownership'",
    }


@router.post("/runs", status_code=202)
async def start(
    body: SecurityRequest, mgr: SecurityManager = Depends(manager), settings: Settings = Depends(get_settings)
) -> dict:
    try:
        pre = await mgr.preauthorize(body)
    except ScanNotAuthorized as exc:
        raise HTTPException(status_code=400 if exc.kind == "invalid" else 403, detail=exc.reason) from exc
    except QuotaExceeded as exc:
        raise HTTPException(status_code=429, detail=exc.reason) from exc
    provider = None
    if body.use_llm:
        try:
            provider = mgr._provider or build_provider(settings)  # noqa: SLF001
        except LLMNotConfigured as exc:
            pre[2].release()
            raise HTTPException(status_code=400, detail=f"LLM not configured: {exc}") from exc
        if provider is None:
            pre[2].release()
            raise HTTPException(
                status_code=400, detail="use_llm needs LLM_PROVIDER=gemini and GEMINI_API_KEY"
            )
    await asyncio.sleep(0)
    return _view(mgr.create(body, pre, provider))


@router.get("/runs/{run_id}")
def status(run_id: str, mgr: SecurityManager = Depends(manager)) -> dict:
    return _view(_rec(mgr, run_id))


@router.post("/runs/{run_id}/cancel")
def cancel(run_id: str, mgr: SecurityManager = Depends(manager)) -> dict:
    _rec(mgr, run_id)
    return _view(mgr.cancel(run_id))  # type: ignore[arg-type]


@router.get("/runs/{run_id}/report")
def report(run_id: str, mgr: SecurityManager = Depends(manager)):  # noqa: ANN201
    rec = _rec(mgr, run_id)
    if rec.report_path is None or not rec.report_path.exists():
        raise HTTPException(status_code=409, detail=f"report not ready (status: {rec.status})")
    return FileResponse(rec.report_path, media_type="application/json")
