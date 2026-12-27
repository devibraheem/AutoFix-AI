"""Orchestrated (adaptive, multi-agent) run endpoints."""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse

from app.api.scans import require_api_key
from app.config.settings import Settings, get_settings
from app.llm import LLMNotConfigured
from app.orchestrator import OrchestratorRunCreate
from app.security.target_guard import TargetNotAllowed, TargetPolicy, check_url
from app.workers.orchestrator_manager import OrchestratorManager, get_orchestrator_manager

router = APIRouter(
    prefix="/orchestrator/runs", tags=["orchestrator"], dependencies=[Depends(require_api_key)]
)
_ID = re.compile(r"^[0-9a-fA-F-]{36}$")


def manager(settings: Settings = Depends(get_settings)) -> OrchestratorManager:
    return get_orchestrator_manager(settings)


def _view(rec) -> dict:  # noqa: ANN001
    return {
        "run_id": rec.run_id,
        "status": rec.status,
        "target_url": rec.target_url,
        "planner": rec.planner,
        "created_at": rec.created_at,
        "finished_at": rec.finished_at,
        "stop_reason": rec.stop_reason,
        "error": rec.error,
        "summary": rec.summary,
    }


def _get(mgr: OrchestratorManager, run_id: str):  # noqa: ANN202
    rec = mgr.get(run_id) if _ID.match(run_id) else None
    if rec is None:
        raise HTTPException(status_code=404, detail="run not found")
    return rec


@router.post("", status_code=202)
def start_run(
    body: OrchestratorRunCreate,
    mgr: OrchestratorManager = Depends(manager),
    settings: Settings = Depends(get_settings),
) -> dict:
    if not body.attestation:
        raise HTTPException(
            status_code=400, detail="attestation must be true: you must be authorized to test this target"
        )
    try:
        check_url(body.target_url, TargetPolicy.from_settings(settings))
    except TargetNotAllowed as exc:
        raise HTTPException(
            status_code=400 if exc.kind == "invalid" else 403, detail=f"target not allowed: {exc.reason}"
        ) from exc
    try:
        provider = mgr.provider_for(body)
    except LLMNotConfigured as exc:
        raise HTTPException(status_code=400, detail=f"LLM not configured: {exc}") from exc
    return _view(mgr.create(body, provider))


@router.get("/{run_id}")
def run_status(run_id: str, mgr: OrchestratorManager = Depends(manager)) -> dict:
    return _view(_get(mgr, run_id))


@router.post("/{run_id}/cancel")
def cancel_run(run_id: str, mgr: OrchestratorManager = Depends(manager)) -> dict:
    _get(mgr, run_id)
    return _view(mgr.cancel(run_id))  # type: ignore[arg-type]


@router.get("/{run_id}/report")
def run_report(run_id: str, mgr: OrchestratorManager = Depends(manager)):
    rec = _get(mgr, run_id)
    if rec.report_path is None or not rec.report_path.exists():
        raise HTTPException(status_code=409, detail=f"report not ready (status: {rec.status})")
    return FileResponse(rec.report_path, media_type="application/json")
