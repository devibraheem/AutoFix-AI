"""Website scan endpoints (Phase 2)."""

from __future__ import annotations

import hmac
import re

from fastapi import APIRouter, Depends, Header, HTTPException
from fastapi.responses import FileResponse, JSONResponse

from app.config.settings import Settings, get_settings
from app.schemas.web_scan import ScanStatusResponse, WebScanCreate
from app.security.target_guard import TargetNotAllowed
from app.workers.scan_manager import ScanManager, get_manager

router = APIRouter(prefix="/scans", tags=["scans"])
_ID = re.compile(r"^[0-9a-fA-F-]{36}$")


def require_api_key(
    x_api_key: str | None = Header(default=None), settings: Settings = Depends(get_settings)
) -> None:
    """When API_ACCESS_KEY is configured every scan endpoint requires it (constant-time compare)."""
    if settings.api_access_key and not hmac.compare_digest(x_api_key or "", settings.api_access_key):
        raise HTTPException(status_code=401, detail="missing or invalid API key")


def manager(settings: Settings = Depends(get_settings)) -> ScanManager:
    return get_manager(settings)


def _get(mgr: ScanManager, scan_id: str):
    if not _ID.match(scan_id):
        raise HTTPException(status_code=404, detail="scan not found")
    rec = mgr.get(scan_id)
    if rec is None:
        raise HTTPException(status_code=404, detail="scan not found")
    return rec


@router.post("", status_code=202, response_model=ScanStatusResponse, dependencies=[Depends(require_api_key)])
def start_scan(body: WebScanCreate, mgr: ScanManager = Depends(manager)) -> ScanStatusResponse:
    if not body.attestation:
        raise HTTPException(
            status_code=400, detail="attestation must be true: you must be authorized to test this target"
        )
    try:
        mgr.validate_target(body.target_url)
    except TargetNotAllowed as exc:
        code = 400 if exc.kind == "invalid" else 403
        raise HTTPException(status_code=code, detail=f"target not allowed: {exc.reason}") from exc
    return mgr.status(mgr.create(body))


@router.get("/{scan_id}", response_model=ScanStatusResponse, dependencies=[Depends(require_api_key)])
def scan_status(scan_id: str, mgr: ScanManager = Depends(manager)) -> ScanStatusResponse:
    return mgr.status(_get(mgr, scan_id))


@router.post("/{scan_id}/cancel", response_model=ScanStatusResponse, dependencies=[Depends(require_api_key)])
def cancel_scan(scan_id: str, mgr: ScanManager = Depends(manager)) -> ScanStatusResponse:
    _get(mgr, scan_id)
    return mgr.status(mgr.cancel(scan_id))  # type: ignore[arg-type]


@router.get("/{scan_id}/report", dependencies=[Depends(require_api_key)])
def scan_report(scan_id: str, mgr: ScanManager = Depends(manager)):
    rec = _get(mgr, scan_id)
    if rec.report_path is None or not rec.report_path.exists():
        raise HTTPException(status_code=409, detail=f"report not ready (status: {rec.status.value})")
    return FileResponse(rec.report_path, media_type="application/json")


@router.get("/{scan_id}/evidence", dependencies=[Depends(require_api_key)])
def list_evidence(scan_id: str, mgr: ScanManager = Depends(manager)):
    _get(mgr, scan_id)
    return JSONResponse([e.model_dump(mode="json") for e in mgr.store.list(scan_id)])


@router.get("/{scan_id}/evidence/{evidence_id}", dependencies=[Depends(require_api_key)])
def evidence_content(scan_id: str, evidence_id: str, mgr: ScanManager = Depends(manager)):
    _get(mgr, scan_id)
    if not _ID.match(evidence_id):
        raise HTTPException(status_code=404, detail="evidence not found")
    path = mgr.store.path_for(scan_id, evidence_id)
    if path is None:
        raise HTTPException(status_code=404, detail="evidence not found")
    media = {".png": "image/png", ".html": "text/plain", ".json": "application/json"}.get(
        path.suffix, "application/octet-stream"
    )
    # DOM snapshots are served as text/plain so stored page markup can never execute in the viewer.
    return FileResponse(path, media_type=media, headers={"Content-Security-Policy": "default-src 'none'"})
