"""HCI & UX evaluation (A2) endpoints."""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse

from app.api.scans import require_api_key
from app.config.settings import Settings, get_settings
from app.hci.models import HciRequest
from app.hci.rubric import DISCLAIMER, rubric_markdown
from app.llm import LLMNotConfigured, build_provider
from app.security.target_guard import TargetNotAllowed, TargetPolicy, check_url
from app.workers.hci_manager import HciManager, get_hci_manager

router = APIRouter(prefix="/hci", tags=["hci"], dependencies=[Depends(require_api_key)])
_ID = re.compile(r"^[0-9a-fA-F-]{36}$")


def manager(settings: Settings = Depends(get_settings)) -> HciManager:
    return get_hci_manager(settings)


def _rec(mgr: HciManager, run_id: str):  # noqa: ANN202
    rec = mgr.get(run_id) if _ID.match(run_id) else None
    if rec is None:
        raise HTTPException(status_code=404, detail="hci run not found")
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


@router.get("/rubric")
def rubric() -> dict:
    return {"markdown": rubric_markdown(), "disclaimer": DISCLAIMER}


@router.post("/runs", status_code=202)
def start(
    body: HciRequest, mgr: HciManager = Depends(manager), settings: Settings = Depends(get_settings)
) -> dict:
    if not body.attestation:
        raise HTTPException(
            status_code=400, detail="attestation must be true: you must be authorized to test this target"
        )
    policy = TargetPolicy.from_settings(settings)
    for u in [body.target_url, *body.pages]:
        try:
            check_url(u, policy)
        except TargetNotAllowed as exc:
            raise HTTPException(
                status_code=400 if exc.kind == "invalid" else 403, detail=f"target not allowed: {exc.reason}"
            ) from exc
    provider = None
    if body.use_vision:
        try:
            provider = mgr._provider or build_provider(settings)  # noqa: SLF001
        except LLMNotConfigured as exc:
            raise HTTPException(status_code=400, detail=f"LLM not configured: {exc}") from exc
        if provider is None:
            raise HTTPException(
                status_code=400, detail="use_vision needs LLM_PROVIDER=gemini and GEMINI_API_KEY"
            )
    return _view(mgr.create(body, provider))


@router.get("/runs/{run_id}")
def status(run_id: str, mgr: HciManager = Depends(manager)) -> dict:
    return _view(_rec(mgr, run_id))


@router.post("/runs/{run_id}/cancel")
def cancel(run_id: str, mgr: HciManager = Depends(manager)) -> dict:
    _rec(mgr, run_id)
    return _view(mgr.cancel(run_id))  # type: ignore[arg-type]


@router.get("/runs/{run_id}/report")
def report(run_id: str, mgr: HciManager = Depends(manager)):  # noqa: ANN201
    rec = _rec(mgr, run_id)
    if rec.report_path is None or not rec.report_path.exists():
        raise HTTPException(status_code=409, detail=f"report not ready (status: {rec.status})")
    return FileResponse(rec.report_path, media_type="application/json")


@router.get("/runs/{run_id}/evidence/{evidence_id}")
def evidence(run_id: str, evidence_id: str, mgr: HciManager = Depends(manager)):  # noqa: ANN201
    _rec(mgr, run_id)
    if not _ID.match(evidence_id):
        raise HTTPException(status_code=404, detail="evidence not found")
    p = mgr.store.path_for(run_id, evidence_id)
    if p is None or p.suffix != ".png":
        raise HTTPException(status_code=404, detail="screenshot not found")
    return FileResponse(p, media_type="image/png")
