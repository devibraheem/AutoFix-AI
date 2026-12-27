"""Repair (A6/A7) endpoints: start a repair run, review it, and record the developer's decision."""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.api.scans import require_api_key
from app.config.settings import Settings, get_settings
from app.llm import LLMNotConfigured, build_provider
from app.repair import RepairRequest
from app.workers.repair_manager import RepairManager, StateError, get_repair_manager

router = APIRouter(prefix="/repair/runs", tags=["repair"], dependencies=[Depends(require_api_key)])
_ID = re.compile(r"^[0-9a-fA-F-]{36}$")


class Approval(BaseModel):
    approver: str = Field(min_length=1, max_length=80)
    confirm: bool = False  # must be true: explicit developer approval


def manager(settings: Settings = Depends(get_settings)) -> RepairManager:
    return get_repair_manager(settings)


def _rec(mgr: RepairManager, run_id: str):  # noqa: ANN202
    rec = mgr.get(run_id) if _ID.match(run_id) else None
    if rec is None:
        raise HTTPException(status_code=404, detail="repair run not found")
    return rec


def _view(rec) -> dict:  # noqa: ANN001
    return {
        "run_id": rec.run_id,
        "finding_id": rec.finding_id,
        "status": rec.status,
        "reason": rec.reason,
        "error": rec.error,
        "created_at": rec.created_at,
        "finished_at": rec.finished_at,
        "approved_by": rec.approved_by,
        "publication": rec.publication,
        "attempts": len(rec.report.get("attempts", [])),
    }


@router.post("", status_code=202)
def start(
    body: RepairRequest, mgr: RepairManager = Depends(manager), settings: Settings = Depends(get_settings)
) -> dict:
    try:
        provider = mgr._provider or build_provider(settings)  # noqa: SLF001
    except LLMNotConfigured as exc:
        raise HTTPException(status_code=400, detail=f"LLM not configured: {exc}") from exc
    return _view(mgr.create(body, provider))


@router.get("/{run_id}")
def status(run_id: str, mgr: RepairManager = Depends(manager)) -> dict:
    return _view(_rec(mgr, run_id))


@router.post("/{run_id}/cancel")
def cancel(run_id: str, mgr: RepairManager = Depends(manager)) -> dict:
    _rec(mgr, run_id)
    return _view(mgr.cancel(run_id))  # type: ignore[arg-type]


@router.get("/{run_id}/review")
def review(run_id: str, mgr: RepairManager = Depends(manager)) -> dict:
    """Everything a developer needs: original code, modified code, diff, evidence, verification results."""
    rec = _rec(mgr, run_id)
    if not rec.report:
        raise HTTPException(status_code=409, detail="run has not produced a report yet")
    keys = (
        "finding",
        "repository",
        "localization",
        "review",
        "attempts",
        "baseline",
        "sandbox",
        "suggested_fixes",
        "limitations",
        "llm_usage",
    )
    return {"status": rec.status, "reason": rec.reason, **{k: rec.report.get(k) for k in keys}}


def _decide(fn, *args) -> dict:  # noqa: ANN001
    try:
        return _view(fn(*args))
    except StateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/{run_id}/approve")
def approve(run_id: str, body: Approval, mgr: RepairManager = Depends(manager)) -> dict:
    _rec(mgr, run_id)
    if not body.confirm:
        raise HTTPException(
            status_code=400, detail="confirm must be true: explicit developer approval is required"
        )
    return _decide(mgr.approve, run_id, body.approver)


@router.post("/{run_id}/reject")
def reject(run_id: str, mgr: RepairManager = Depends(manager)) -> dict:
    _rec(mgr, run_id)
    return _decide(mgr.reject, run_id)


@router.post("/{run_id}/publish-branch")
def publish_branch(run_id: str, mgr: RepairManager = Depends(manager)) -> dict:
    _rec(mgr, run_id)
    return _decide(mgr.publish_branch, run_id)


@router.post("/{run_id}/pull-request")
def pull_request(run_id: str, mgr: RepairManager = Depends(manager)) -> dict:
    _rec(mgr, run_id)
    return _decide(mgr.create_pull_request, run_id)
