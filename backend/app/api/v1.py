"""Product API v1 (see docs/api-v1.md). Every route except /health needs a Supabase access token; reads run with the USER's token (Row Level Security
enforces ownership in the database), writes by the service role only after the backend verified ownership. Other users' resources answer 404."""

from __future__ import annotations

import copy
import json
import shutil
import tempfile
import threading
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from app.android.apk import ApkNotAuthorized, ApkRejected, ApkStore, authorize_apk, validate_apk
from app.android.env import locate as locate_android
from app.config.settings import Settings, get_settings
from app.product import agents as ag
from app.product import android_bridge, queueing
from app.product import repairs as rp
from app.product.auth import AuthUser, current_user
from app.product.db import SupabaseError, eq, is_uuid
from app.product.executor import default_service
from app.product.maintenance import delete_scan_files
from app.product.reports import build_json, build_pdf, finding_view
from app.product.service import Events, ProductService, audit, now_iso, queue_name, scan_view
from app.repair.models import AppSpec, RepoSource
from app.repair.review import comparison
from app.safescan import jobs as safe_jobs
from app.safescan import run_safe_scan
from app.safescan.advice import advice_for
from app.safescan.browser_check import browser_recheck, run_browser_check
from app.safescan.codesuggest import suggest_code
from app.safescan.crew import CrewRun, run_crew
from app.safescan.design import pick_pages, run_design_review
from app.safescan.evidence_shots import run_security_evidence
from app.safescan.page_view import Busy, build_view
from app.safescan.pdf import MAX_HTML_BYTES, PdfBusy, html_to_pdf
from app.security.target_guard import TargetNotAllowed

router = APIRouter(prefix="/v1", tags=["product"])
REPO = Path(__file__).resolve().parents[3]


def svc(settings: Settings = Depends(get_settings)) -> ProductService:
    return default_service(settings)


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": "v1"}


# ------------------------------------------------------------------------------------------------ identity / settings
class ProfilePatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    display_name: str = Field(min_length=1, max_length=100)


@router.get("/me")
def me(user: AuthUser = Depends(current_user), s: ProductService = Depends(svc)) -> dict[str, Any]:
    rows = s.db.select("profiles", {"id": eq(user.id)}, token=user.token)
    if not rows:
        raise HTTPException(status_code=404, detail="profile not found")
    p = rows[0]
    return {
        "id": p["id"],
        "email": p["email"],
        "display_name": p.get("display_name"),
        "created_at": p["created_at"],
    }


@router.patch("/me")
def patch_me(
    body: ProfilePatch, user: AuthUser = Depends(current_user), s: ProductService = Depends(svc)
) -> dict[str, Any]:
    s.db.update("profiles", {"id": eq(user.id)}, {"display_name": body.display_name})
    audit(s.db, user.id, "profile.update", "profile", user.id)
    return me(user, s)


def _llm(settings: Settings) -> dict[str, Any]:
    return {
        "configured": bool(settings.llm_provider not in ("", "none") and settings.gemini_api_key),
        "provider": settings.llm_provider,
    }


@router.get("/capabilities")
def capabilities(
    user: AuthUser = Depends(current_user),
    settings: Settings = Depends(get_settings),
    s: ProductService = Depends(svc),
) -> dict[str, Any]:
    caps = ag.capabilities(settings, s.android_online(), queueing.queue_status(settings), _llm(settings))
    caps["integrations"]["repair"] = rp.repair_capability(settings)
    caps["integrations"]["safe_scan"] = {
        "available": True,
        "reputation_lookup": bool(settings.safe_browsing_api_key),
        "rate_per_hour": settings.safe_scan_rate_per_hour,
    }
    return caps


class SettingsPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    retention_days: int | None = Field(default=None, ge=7, le=365)


@router.get("/settings")
def get_user_settings(
    user: AuthUser = Depends(current_user),
    settings: Settings = Depends(get_settings),
    s: ProductService = Depends(svc),
) -> dict[str, Any]:
    p = s.db.select("profiles", {"id": eq(user.id)}, token=user.token)[0]
    return {
        "profile": {"id": p["id"], "email": p["email"], "display_name": p.get("display_name")},
        "retention_days": p["retention_days"],
        "integrations": ag.capabilities(
            settings, s.android_online(), queueing.queue_status(settings), _llm(settings)
        )["integrations"],
    }


@router.patch("/settings")
def patch_settings(
    body: SettingsPatch,
    user: AuthUser = Depends(current_user),
    settings: Settings = Depends(get_settings),
    s: ProductService = Depends(svc),
) -> dict[str, Any]:
    if body.retention_days is not None:
        s.db.update("profiles", {"id": eq(user.id)}, {"retention_days": body.retention_days})
        audit(
            s.db, user.id, "settings.retention", "profile", user.id, {"retention_days": body.retention_days}
        )
    return get_user_settings(user, settings, s)


@router.get("/audit")
def audit_log(
    limit: int = Query(50, ge=1, le=200),
    user: AuthUser = Depends(current_user),
    s: ProductService = Depends(svc),
) -> list[dict[str, Any]]:
    rows = s.db.select(
        "audit_logs", {"owner_id": eq(user.id)}, order="created_at.desc", limit=limit, token=user.token
    )
    return [
        {
            "id": r["id"],
            "action": r["action"],
            "entity_type": r.get("entity_type"),
            "entity_id": r.get("entity_id"),
            "created_at": r["created_at"],
            "details": r.get("details") or {},
        }
        for r in rows
    ]


# ------------------------------------------------------------------------------------------------ projects / authorizations
class ProjectCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=200)
    platform: Literal["web", "android"]
    repository_url: str | None = Field(
        default=None, max_length=500, pattern=r"^https://github\.com/[\w.-]+/[\w.-]+/?$"
    )


@router.get("/projects")
def list_projects(
    user: AuthUser = Depends(current_user), s: ProductService = Depends(svc)
) -> list[dict[str, Any]]:
    projects = s.db.select("projects", order="created_at.desc", token=user.token)
    scans = s.db.select("scans", columns="project_id,created_at", token=user.token)
    out = []
    for p in projects:
        mine = [x for x in scans if x["project_id"] == p["id"]]
        out.append(
            {
                **{k: p[k] for k in ("id", "name", "platform", "repository_url", "created_at")},
                "scan_count": len(mine),
                "last_scan_at": max((x["created_at"] for x in mine), default=None),
            }
        )
    return out


@router.post("/projects", status_code=201)
def create_project(
    body: ProjectCreate, user: AuthUser = Depends(current_user), s: ProductService = Depends(svc)
) -> dict[str, Any]:
    p = s.db.insert(
        "projects",
        {
            "owner_id": user.id,
            "name": body.name,
            "platform": body.platform,
            "repository_url": body.repository_url,
        },
    )[0]
    audit(s.db, user.id, "project.create", "project", p["id"])
    return {
        **{k: p[k] for k in ("id", "name", "platform", "repository_url", "created_at")},
        "scan_count": 0,
        "last_scan_at": None,
    }


@router.delete("/projects/{project_id}", status_code=204)
def delete_project(
    project_id: str,
    user: AuthUser = Depends(current_user),
    s: ProductService = Depends(svc),
    settings: Settings = Depends(get_settings),
) -> Response:
    s.own(user, "projects", project_id, what="project")
    for sc in s.db.select("scans", {"project_id": eq(project_id)}, columns="id", token=user.token):
        rp.cleanup_for_rows(
            settings, s.db.select("repairs", {"scan_id": eq(sc["id"])}, columns="id,workspace_path")
        )
        delete_scan_files(s.db, user.id, sc["id"])
    s.db.delete("projects", {"id": eq(project_id), "owner_id": eq(user.id)})
    audit(
        s.db,
        user.id,
        "project.delete",
        "project",
        project_id,
        {"note": "uploaded APKs are kept until deleted or retention expires"},
    )
    return Response(status_code=204)


class AuthorizationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_type: Literal["web_host", "android_package", "repository"]
    target_value: str = Field(min_length=1, max_length=300)
    statement: str = Field(min_length=10, max_length=1000)
    expires_at: str | None = None


@router.get("/projects/{project_id}/authorizations")
def list_authorizations(
    project_id: str, user: AuthUser = Depends(current_user), s: ProductService = Depends(svc)
) -> list[dict[str, Any]]:
    s.own(user, "projects", project_id, what="project")
    return [
        {
            k: r.get(k)
            for k in (
                "id",
                "target_type",
                "target_value",
                "statement",
                "granted_at",
                "expires_at",
                "revoked_at",
            )
        }
        for r in s.db.select(
            "target_authorizations", {"project_id": eq(project_id)}, order="granted_at.desc", token=user.token
        )
    ]


@router.post("/projects/{project_id}/authorizations", status_code=201)
def add_authorization(
    project_id: str,
    body: AuthorizationCreate,
    user: AuthUser = Depends(current_user),
    s: ProductService = Depends(svc),
) -> dict[str, Any]:
    s.own(user, "projects", project_id, what="project")
    r = s.db.insert(
        "target_authorizations",
        {"owner_id": user.id, "project_id": project_id, **body.model_dump(exclude_none=True)},
    )[0]
    audit(
        s.db, user.id, "authorization.grant", "target_authorization", r["id"], {"target": body.target_value}
    )
    return {
        k: r.get(k)
        for k in ("id", "target_type", "target_value", "statement", "granted_at", "expires_at", "revoked_at")
    }


# ------------------------------------------------------------------------------------------------ APK upload
@router.post("/apks", status_code=201)
async def upload_apk(
    file: UploadFile = File(...),  # noqa: B008
    attestation: bool = Form(False),
    user: AuthUser = Depends(current_user),
    settings: Settings = Depends(get_settings),
    s: ProductService = Depends(svc),
) -> dict[str, Any]:  # noqa: B008
    tc = locate_android(settings)
    store = ApkStore(Path(settings.android_data_dir))
    limit = settings.android_max_apk_mb * 1024 * 1024
    tmp = Path(tempfile.mkdtemp(prefix="apk-upload-", dir=store.root / "work"))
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
            audit(
                s.db,
                user.id,
                "apk.rejected",
                "apk",
                info.sha256,
                {"package": info.package, "reason": exc.reason},
            )
            raise HTTPException(status_code=403, detail=exc.reason) from exc
        store.put(p, info)
        path = f"{user.id}/{info.sha256}.apk"
        s.db.upload("apks", path, p.read_bytes(), "application/vnd.android.package-archive")
        s.db.insert(
            "apks",
            {
                "owner_id": user.id,
                "sha256": info.sha256,
                "package": info.package,
                "version": info.version_name,
                "storage_path": path,
                "info": info.to_dict(),
            },
            upsert="owner_id,sha256",
        )
        audit(s.db, user.id, "apk.upload", "apk", info.sha256, {"package": info.package})
        return {
            "apk_sha256": info.sha256,
            "package": info.package,
            "version": info.version_name,
            "authorization": reason,
            "apk": info.to_dict(),
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------------------------------------ scans
class ExpectedBehavior(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_statuses: dict[str, list[int]] = Field(default_factory=dict, max_length=50)
    allowed_console_substrings: list[str] = Field(default_factory=list, max_length=50)


class SecurityAuth(BaseModel):
    model_config = ConfigDict(extra="allow")
    kind: Literal["verified_ownership", "documented_authorization"]


class ScanCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    project_id: str
    platform: Literal["web", "android"]
    target: str = Field(min_length=3, max_length=2048)
    agents: list[str] = Field(min_length=1, max_length=7)
    attestation: bool
    objective: str | None = Field(default=None, max_length=500)
    expected_behavior: ExpectedBehavior | None = None
    security_authorization: dict[str, Any] | None = None
    idempotency_key: str | None = Field(default=None, min_length=8, max_length=100)


@router.post("/scans", status_code=202)
async def create_scan(
    body: ScanCreate,
    user: AuthUser = Depends(current_user),
    settings: Settings = Depends(get_settings),
    s: ProductService = Depends(svc),
) -> dict[str, Any]:
    row, auto, created = await s.create_scan(user, body.model_dump())
    if created and row["status"] == "queued":
        if row["platform"] == "android":
            android_bridge.submit(settings, row, body.target, row["enabled_agents"], user.id)
        else:
            if settings.queue_mode != "inline" and not queueing.redis_online(settings):
                s.finish(
                    row["id"],
                    "failed",
                    "the job queue (Redis) is offline: the scan could not be queued",
                    row["progress"],
                    None,
                )
                raise HTTPException(
                    status_code=503, detail="the job queue is offline; the scan was not started"
                )
            queueing.enqueue(settings, row["id"], queue_name(row["enabled_agents"]))
    return {"scan": scan_view(row), "auto_added_agents": auto}


@router.get("/scans")
def list_scans(
    project_id: str | None = None, user: AuthUser = Depends(current_user), s: ProductService = Depends(svc)
) -> list[dict[str, Any]]:
    f = {"project_id": eq(project_id)} if project_id and is_uuid(project_id) else None
    return [
        scan_view(r)
        for r in s.db.select(
            "scans",
            f,
            columns="id,project_id,platform,target,status,enabled_agents,created_at,started_at,finished_at,error,progress,counts",
            order="created_at.desc",
            limit=200,
            token=user.token,
        )
    ]


@router.get("/scans/{scan_id}")
def get_scan(
    scan_id: str, user: AuthUser = Depends(current_user), s: ProductService = Depends(svc)
) -> dict[str, Any]:
    return scan_view(s.own(user, "scans", scan_id, what="scan"))


@router.get("/scans/{scan_id}/events")
def scan_events(
    scan_id: str, after: int = 0, user: AuthUser = Depends(current_user), s: ProductService = Depends(svc)
) -> list[dict[str, Any]]:
    s.own(user, "scans", scan_id, what="scan")
    rows = s.db.select(
        "scan_events",
        {"scan_id": eq(scan_id), "seq": f"gt.{max(0, after)}"},
        order="seq.asc",
        limit=500,
        token=user.token,
    )
    return [
        {
            "seq": r["seq"],
            "ts": r["ts"],
            "agent_id": r.get("agent_id"),
            "type": r["type"],
            "message": r["message"],
        }
        for r in rows
    ]


@router.post("/scans/{scan_id}/cancel")
def cancel_scan(
    scan_id: str, user: AuthUser = Depends(current_user), s: ProductService = Depends(svc)
) -> dict[str, Any]:
    row = s.own(user, "scans", scan_id, what="scan")
    if row["status"] not in ("queued", "running"):
        raise HTTPException(status_code=409, detail=f"scan is already {row['status']}")
    if row["platform"] == "android":
        s.q.cancel(scan_id)
    s.db.update(
        "scans",
        {"id": eq(scan_id), "status": "in.(queued,running)"},
        {"status": "cancelled", "finished_at": now_iso(), "error": "cancelled by the user"},
    )
    Events.add(s.db, user.id, scan_id, "cancelled", "scan cancelled by the user")
    audit(s.db, user.id, "scan.cancel", "scan", scan_id)
    return scan_view(s.own(user, "scans", scan_id, what="scan"))


@router.delete("/scans/{scan_id}", status_code=204)
def delete_scan(
    scan_id: str,
    user: AuthUser = Depends(current_user),
    s: ProductService = Depends(svc),
    settings: Settings = Depends(get_settings),
) -> Response:
    row = s.own(user, "scans", scan_id, what="scan")
    if row["status"] in ("queued", "running"):
        raise HTTPException(status_code=409, detail="cancel the scan before deleting it")
    rp.cleanup_for_rows(
        settings, s.db.select("repairs", {"scan_id": eq(scan_id)}, columns="id,workspace_path")
    )
    delete_scan_files(s.db, user.id, scan_id)
    s.db.delete("scans", {"id": eq(scan_id), "owner_id": eq(user.id)})
    audit(s.db, user.id, "scan.delete", "scan", scan_id)
    return Response(status_code=204)


# ------------------------------------------------------------------------------------------------ results
def _findings(
    s: ProductService, user: AuthUser, scan_id: str, category: str | None = None
) -> list[dict[str, Any]]:
    f = {"scan_id": eq(scan_id)}
    if category:
        f["category"] = eq(category)
    rows = s.db.select("findings", f, order="created_at.asc", token=user.token)
    ev = s.db.select("evidence", {"scan_id": eq(scan_id)}, columns="id,kind,metadata", token=user.token)
    return [finding_view(r, ev) for r in rows]


@router.get("/scans/{scan_id}/findings")
def scan_findings(
    scan_id: str,
    category: Literal["functional", "runtime_error", "ux", "security", "performance"] | None = None,
    user: AuthUser = Depends(current_user),
    s: ProductService = Depends(svc),
) -> list[dict[str, Any]]:
    s.own(user, "scans", scan_id, what="scan")
    return _findings(s, user, scan_id, category)


@router.get("/findings/{finding_id}")
def get_finding(
    finding_id: str, user: AuthUser = Depends(current_user), s: ProductService = Depends(svc)
) -> dict[str, Any]:
    row = s.own(user, "findings", finding_id, what="finding")
    ev = s.db.select(
        "evidence", {"scan_id": eq(row["scan_id"])}, columns="id,kind,metadata", token=user.token
    )
    return finding_view(row, ev)


@router.get("/evidence/{evidence_id}/url")
def evidence_url(
    evidence_id: str,
    user: AuthUser = Depends(current_user),
    settings: Settings = Depends(get_settings),
    s: ProductService = Depends(svc),
) -> dict[str, Any]:
    row = s.own(user, "evidence", evidence_id, what="evidence")
    ttl = settings.signed_url_ttl_seconds
    ctype = {"screenshot": "image/png", "dom": "text/html", "video": "video/mp4"}.get(
        row["kind"], "application/json"
    )
    return {
        "url": s.db.signed_url("evidence", row["storage_path"], ttl),
        "expires_in_seconds": ttl,
        "kind": row["kind"],
        "content_type": ctype,
    }


@router.get("/scans/{scan_id}/validation")
def scan_validation(
    scan_id: str, user: AuthUser = Depends(current_user), s: ProductService = Depends(svc)
) -> list[dict[str, Any]]:
    row = s.own(user, "scans", scan_id, what="scan")
    titles = {
        f["id"]: f["title"]
        for f in s.db.select("findings", {"scan_id": eq(scan_id)}, columns="id,title", token=user.token)
    }
    tests = s.db.select("validation_tests", {"scan_id": eq(scan_id)}, order="seq.asc", token=user.token)
    out = []
    for d in (row.get("report") or {}).get("validation_decisions", []):
        steps = [t for t in tests if t["finding_id"] == d["finding_id"]]
        out.append(
            {
                "finding_id": d["finding_id"],
                "title": titles.get(d["finding_id"], ""),
                "decision": d["decision"],
                "evidence_level": d.get("evidence_level"),
                "stop_reason": d.get("stop_reason"),
                "total_cost": d.get("total_cost"),
                "tests": [
                    {
                        "test_id": t["test_id"],
                        "description": t["description"],
                        "gain": float(t["diagnostic_gain"]),
                        "cost": float(t["estimated_cost"]),
                        "attempts": t["previous_attempts"],
                        "priority": float(t["priority"]) if t.get("priority") is not None else None,
                        "outcome": t["outcome"],
                        "phase": t.get("phase"),
                    }
                    for t in steps
                ]
                or [
                    {
                        "test_id": x,
                        "description": x,
                        "gain": None,
                        "cost": None,
                        "attempts": None,
                        "priority": None,
                        "outcome": None,
                        "phase": None,
                    }
                    for x in d.get("tests", [])
                ],
            }
        )
    return out


@router.get("/scans/{scan_id}/performance")
def scan_performance(
    scan_id: str, user: AuthUser = Depends(current_user), s: ProductService = Depends(svc)
) -> dict[str, Any] | None:
    row = s.own(user, "scans", scan_id, what="scan")
    if "a4_performance" not in (row.get("enabled_agents") or []):
        return None
    fs = [
        f
        for f in s.db.select(
            "findings", {"scan_id": eq(scan_id), "source_agent": eq("a4_performance")}, token=user.token
        )
    ]
    rep = row.get("report") or {}
    metrics = [
        {
            "title": f["title"],
            "severity": f["severity"],
            "confidence": float(f["confidence"]),
            "resource": f["affected_resource"],
            "performance": (f.get("reproduction") or {}).get("environment", {}).get("performance")
            or (f.get("reproduction") or {}).get("environment", {}),
        }
        for f in fs
    ]
    return {
        "metrics": metrics,
        "environment": {
            "device": rep.get("device"),
            "configuration": (rep.get("performance") or {}).get("configuration"),
            "limitations": (rep.get("performance") or {}).get("limitations"),
        },
        "android": rep.get("performance"),
        "lab_vs_field": "lab data only: field (real-user) data is not collected",
    }


def _report_inputs(s: ProductService, user: AuthUser, scan_id: str) -> dict[str, Any]:
    row = s.own(user, "scans", scan_id, what="scan")
    ev = s.db.select("evidence", {"scan_id": eq(scan_id)}, columns="id,kind,metadata", token=user.token)
    fs = s.db.select("findings", {"scan_id": eq(scan_id)}, order="created_at.asc", token=user.token)
    reps = _repairs(s, user, scan_id)
    vr = (
        s.db.select(
            "verification_runs", {"finding_id": f"in.({','.join(f['id'] for f in fs)})"}, token=user.token
        )
        if fs
        else []
    )
    return build_json(row, fs, ev, reps, vr)


@router.get("/scans/{scan_id}/report.json")
def report_json(
    scan_id: str, user: AuthUser = Depends(current_user), s: ProductService = Depends(svc)
) -> Response:
    rep = _report_inputs(s, user, scan_id)
    data = json.dumps(rep, indent=2, ensure_ascii=False, default=str).encode()
    _store_report(s, user, scan_id, "json", data, "application/json")
    return Response(
        data,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="autofix-{scan_id[:8]}.json"'},
    )


@router.get("/scans/{scan_id}/report.pdf")
def report_pdf(
    scan_id: str, user: AuthUser = Depends(current_user), s: ProductService = Depends(svc)
) -> Response:
    data = build_pdf(_report_inputs(s, user, scan_id))
    _store_report(s, user, scan_id, "pdf", data, "application/pdf")
    return Response(
        data,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="autofix-{scan_id[:8]}.pdf"'},
    )


def _store_report(s: ProductService, user: AuthUser, scan_id: str, fmt: str, data: bytes, ctype: str) -> None:
    try:  # reports live in the private 'reports' bucket (<owner>/<scan>/<file>)
        path = f"{user.id}/{scan_id}/report-{now_iso().replace(':', '').replace('+', '')}.{fmt}"
        s.db.upload("reports", path, data, ctype)
        s.db.insert("reports", {"owner_id": user.id, "scan_id": scan_id, "format": fmt, "storage_path": path})
    except SupabaseError:
        pass


# ------------------------------------------------------------------------------------------------ repairs / verification
def _repair_view(r: dict[str, Any], titles: dict[str, str], v: dict[str, Any] | None) -> dict[str, Any]:
    rep = r.get("report") or {}
    return {
        "id": r["id"],
        "finding_id": r["finding_id"],
        "finding_title": titles.get(r["finding_id"], ""),
        "status": r["status"],
        "reason": r.get("reason"),
        "root_cause": r["root_cause"],
        "explanation": r.get("explanation"),
        "diff": r["diff"],
        "target_branch": r.get("target_branch"),
        "suggestion": r.get("suggestion"),
        "approved_by_developer": bool(r.get("approved_by_developer")),
        "created_at": r["created_at"],
        "finished_at": r.get("finished_at"),
        "source": r.get("source"),
        "changed_files": r.get("changed_files") or [],
        "original_code": r.get("original_code"),
        "modified_code": r.get("modified_code"),
        "base_branch": r.get("base_branch"),
        "repair_branch": r.get("repair_branch"),
        "patch_commit": r.get("patch_commit"),
        "publication": r.get("publication"),
        "attempts": [
            {
                "attempt": a.get("attempt"),
                "outcome": a.get("outcome"),
                "violations": a.get("patch_violations") or [],
                "verdict": (a.get("verification") or {}).get("verdict"),
            }
            for a in rep.get("attempts", [])
        ],
        "limitations": rep.get("limitations"),
        "workspace_available": bool(r.get("workspace_path")),
        "stages": rep.get("stages") or [],
        "final": rep.get("final"),
        "patch_review": rep.get("patch_review"),
        "reverification": rep.get("reverification"),
        "comparison": comparison(rep, rep.get("review")) if rep.get("review") else None,
        "verification": {
            "fixed": v["fixed"],
            "regressions_found": v["regressions_found"],
            "notes": v["notes"],
            "created_at": v["created_at"],
            "verdict": v.get("verdict"),
            "details": v.get("details"),
        }
        if v
        else None,
    }


def _repairs(s: ProductService, user: AuthUser, scan_id: str) -> list[dict[str, Any]]:
    rows = s.db.select("repairs", {"scan_id": eq(scan_id)}, order="created_at.desc", token=user.token)
    titles = {
        f["id"]: f["title"]
        for f in s.db.select("findings", {"scan_id": eq(scan_id)}, columns="id,title", token=user.token)
    }
    vr = (
        s.db.select(
            "verification_runs",
            {"repair_id": f"in.({','.join(r['id'] for r in rows)})"},
            order="created_at.desc",
            token=user.token,
        )
        if rows
        else []
    )
    return [_repair_view(r, titles, next((x for x in vr if x["repair_id"] == r["id"]), None)) for r in rows]


def _one_repair(s: ProductService, user: AuthUser, repair_id: str) -> dict[str, Any]:
    r = s.own(user, "repairs", repair_id, what="repair")
    return next(x for x in _repairs(s, user, r["scan_id"]) if x["id"] == repair_id)


@router.get("/scans/{scan_id}/repairs")
def scan_repairs(
    scan_id: str, user: AuthUser = Depends(current_user), s: ProductService = Depends(svc)
) -> list[dict[str, Any]]:
    s.own(user, "scans", scan_id, what="scan")
    return _repairs(s, user, scan_id)


@router.get("/repairs/{repair_id}")
def get_repair(
    repair_id: str, user: AuthUser = Depends(current_user), s: ProductService = Depends(svc)
) -> dict[str, Any]:
    return _one_repair(s, user, repair_id)


@router.post("/findings/{finding_id}/repairs", status_code=201)
def create_repair(
    finding_id: str,
    body: rp.RepairStart | None = None,
    user: AuthUser = Depends(current_user),
    s: ProductService = Depends(svc),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    f = s.own(user, "findings", finding_id, what="finding")
    view = finding_view(f, [])
    measurable = view["classification"] in (
        "measurable_defect",
        "measured_defect",
        "confirmed_issue",
        "optimization_opportunity",
        "potential_weakness",
    )
    if body is not None and body.source is not None:
        row = rp.start_repair(s, settings, user, f, measurable, body)
        return _one_repair(s, user, row["id"])
    # no repository: suggestions only (nothing runs, no code is touched)
    if not (f["repair_eligible"] or measurable):
        raise HTTPException(
            status_code=409,
            detail="this finding is not eligible for repair: it was not confirmed by AIBV and is not a measurable/static finding",
        )
    if s.db.select(
        "repairs",
        {"finding_id": eq(finding_id), "status": "in.(queued,running,awaiting_approval,approved,proposed)"},
        token=user.token,
    ):
        raise HTTPException(status_code=409, detail="a repair proposal already exists for this finding")
    sol = view["solution"]
    row = s.db.insert(
        "repairs",
        {
            "owner_id": user.id,
            "finding_id": finding_id,
            "scan_id": f["scan_id"],
            "root_cause": f["title"],
            "diff": "",
            "status": "proposed",
            "suggestion": (sol or {}).get("text")
            or "No catalogued suggestion: inspect the evidence of this finding.",
        },
    )[0]
    audit(
        s.db,
        user.id,
        "repair.propose",
        "repair",
        row["id"],
        {"finding_id": finding_id, "diff": "none (suggestion only: no repository was given)"},
    )
    return _one_repair(s, user, row["id"])


@router.post("/repairs/{repair_id}/verify", status_code=202)
def verify_repair(
    repair_id: str,
    user: AuthUser = Depends(current_user),
    s: ProductService = Depends(svc),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    r = s.own(user, "repairs", repair_id, what="repair")
    rp.start_reverify(s, settings, user, r)
    return _one_repair(s, user, repair_id)


@router.post("/repairs/{repair_id}/discard")
def discard_repair(
    repair_id: str,
    user: AuthUser = Depends(current_user),
    s: ProductService = Depends(svc),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    r = s.own(user, "repairs", repair_id, what="repair")
    rp.discard_repair(s, settings, user, r)
    return _one_repair(s, user, repair_id)


@router.get("/repairs")
def repair_history(
    user: AuthUser = Depends(current_user), s: ProductService = Depends(svc)
) -> list[dict[str, Any]]:
    """Repair history of the signed-in user (newest first), light rows."""
    rows = s.db.select(
        "repairs",
        {},
        columns="id,finding_id,scan_id,status,reason,created_at,finished_at,changed_files,repair_branch,report",
        order="created_at.desc",
        limit=100,
        token=user.token,
    )
    titles = (
        {
            f["id"]: f["title"]
            for f in s.db.select(
                "findings",
                {"id": f"in.({','.join(r['finding_id'] for r in rows)})"},
                columns="id,title",
                token=user.token,
            )
        }
        if rows
        else {}
    )
    return [
        {
            "id": r["id"],
            "scan_id": r["scan_id"],
            "finding_title": titles.get(r["finding_id"], ""),
            "status": r["status"],
            "reason": r.get("reason"),
            "created_at": r["created_at"],
            "finished_at": r.get("finished_at"),
            "changed_files": r.get("changed_files") or [],
            "repair_branch": r.get("repair_branch"),
            "final_status": ((r.get("report") or {}).get("reverification") or {})
            .get("final", (r.get("report") or {}).get("final") or {})
            .get("status"),
        }
        for r in rows
    ]


@router.get("/repairs/{repair_id}/report")
def repair_final_report(
    repair_id: str, user: AuthUser = Depends(current_user), s: ProductService = Depends(svc)
) -> dict[str, Any]:
    """Final repair + verification report assembled from stored results only."""
    r = _one_repair(s, user, repair_id)
    rv = r.get("reverification") or {}
    return {
        "repair_id": repair_id,
        "finding": r["finding_title"],
        "repair_status": r["status"],
        "root_cause": r["root_cause"],
        "explanation": r["explanation"],
        "changed_files": r["changed_files"],
        "diff": r["diff"],
        "patch_review": r["patch_review"],
        "stages": r["stages"],
        "attempts": r["attempts"],
        "approved_by_developer": r["approved_by_developer"],
        "comparison": r["comparison"],
        "pre_approval_verification": r["final"],
        "post_approval_verification": rv.get("final") if rv.get("state") == "done" else None,
        "publication": r["publication"],
        "limitations": r["limitations"],
    }


@router.get("/scans/{scan_id}/repair-readiness")
def repair_readiness(
    scan_id: str,
    user: AuthUser = Depends(current_user),
    s: ProductService = Depends(svc),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """The real dependency chain of Automatic Repair for this scan: what ran, what is missing, and the action that supplies it."""
    sc = s.own(user, "scans", scan_id, what="scan")
    agents = {a["agent_id"]: a for a in (sc.get("progress") or {}).get("agents", [])}
    fs = s.db.select(
        "findings", {"scan_id": eq(scan_id)}, columns="id,repair_eligible,validation_status", token=user.token
    )
    eligible = sum(1 for f in fs if f["repair_eligible"])
    cap = rp.repair_capability(settings)

    def ran(a: str) -> dict[str, Any]:
        st = (agents.get(a) or {}).get("state")
        return {
            "state": "done" if st == "completed" else (st or "not_run"),
            "detail": (agents.get(a) or {}).get("detail"),
        }

    scan_action = {
        "id": "run_scan",
        "label": "Run Functional Testing and AIBV validation on this target",
        "agents": ["a1_functional", "a5_validation"],
        "project_id": sc["project_id"],
        "target": sc["target"],
    }
    steps = [
        {
            "id": "functional_testing",
            "label": "Functional Testing (A1)",
            **ran("a1_functional"),
            "action": None if ran("a1_functional")["state"] == "done" else scan_action,
        },
        {
            "id": "aibv_validation",
            "label": "AIBV validation (A5)",
            **ran("a5_validation"),
            "action": None if ran("a5_validation")["state"] == "done" else scan_action,
        },
        {
            "id": "validated_findings",
            "label": "Validated, repair-eligible findings",
            "state": "done" if eligible else "missing",
            "detail": f"{eligible} of {len(fs)} findings are repair-eligible",
            "action": None
            if eligible
            else {
                "id": "none",
                "label": "Only findings confirmed as defects by AIBV can be repaired; measurable findings can be repaired with allow_unvalidated (verification stays the gate)",
            },
        },
        {
            "id": "repair_environment",
            "label": "Repair environment (sandbox, LLM, authorised repository)",
            "state": "done" if cap["available"] else "blocked",
            "detail": "; ".join(cap["problems"]) or "ready",
            "action": None,
        },
    ]
    return {
        "scan_id": scan_id,
        "ready": all(x["state"] == "done" for x in steps),
        "steps": steps,
        "chain": "AIBV + Functional Testing -> validated findings -> repair -> developer approval -> build -> verification -> regression -> final report",
    }


@router.post("/repairs/{repair_id}/cancel")
def cancel_repair(
    repair_id: str, user: AuthUser = Depends(current_user), s: ProductService = Depends(svc)
) -> dict[str, Any]:
    r = s.own(user, "repairs", repair_id, what="repair")
    if r["status"] not in rp.ACTIVE:
        raise HTTPException(status_code=409, detail=f"repair is already {r['status']}")
    s.db.update(
        "repairs",
        {"id": eq(repair_id), "status": "in.(queued,running)"},
        {"status": "cancelled", "reason": "cancelled by the user", "finished_at": now_iso()},
    )
    audit(s.db, user.id, "repair.cancel", "repair", repair_id)
    return _one_repair(s, user, repair_id)


class RepairDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    approve: bool
    security_change_approved: bool = False


@router.post("/repairs/{repair_id}/approve")
def decide_repair(
    repair_id: str,
    body: RepairDecision,
    user: AuthUser = Depends(current_user),
    s: ProductService = Depends(svc),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    r = s.own(user, "repairs", repair_id, what="repair")
    if r["status"] not in ("proposed", "awaiting_approval"):
        raise HTTPException(status_code=409, detail=f"repair is already {r['status']}")
    f = s.own(user, "findings", r["finding_id"], what="finding")
    if body.approve and f["category"] == "security" and not body.security_change_approved:
        raise HTTPException(
            status_code=409, detail="security repairs need the extra security_change_approved confirmation"
        )
    sec = body.security_change_approved and body.approve
    if (
        r["status"] == "awaiting_approval"
    ):  # a verified patch: approval unlocks publication of a NEW branch, rejection discards the clone
        s.db.update(
            "repairs",
            {"id": eq(repair_id), "status": eq("awaiting_approval")},
            {
                "approved_by_developer": body.approve,
                "security_change_approved": sec,
                "status": "approved" if body.approve else "rejected",
                "decided_at": now_iso(),
            },
        )
        if not body.approve:
            rp.cleanup_workspace(settings, r)
            s.db.update("repairs", {"id": eq(repair_id)}, {"workspace_path": None})
    else:
        s.db.update(
            "repairs",
            {"id": eq(repair_id)},
            {
                "approved_by_developer": body.approve,
                "security_change_approved": sec,
                "status": "proposed" if body.approve else "rejected",
                "decided_at": now_iso(),
            },
        )
    audit(
        s.db,
        user.id,
        "repair.approve" if body.approve else "repair.reject",
        "repair",
        repair_id,
        {"note": "decision recorded; Auto Detect & Fix never merges or deploys"},
    )
    return _one_repair(s, user, repair_id)


@router.post("/repairs/{repair_id}/publish-branch")
def publish_repair_branch(
    repair_id: str,
    user: AuthUser = Depends(current_user),
    s: ProductService = Depends(svc),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    r = s.own(user, "repairs", repair_id, what="repair")
    rp.publish_branch(s, settings, user, r)
    return _one_repair(s, user, repair_id)


@router.post("/repairs/{repair_id}/pull-request")
def open_repair_pr(
    repair_id: str,
    user: AuthUser = Depends(current_user),
    s: ProductService = Depends(svc),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    r = s.own(user, "repairs", repair_id, what="repair")
    f = s.own(user, "findings", r["finding_id"], what="finding")
    rp.open_pull_request(s, settings, user, r, f["title"])
    return _one_repair(s, user, repair_id)


# ------------------------------------------------------------------------------------------------ Android devices, research
@router.get("/android/workers")
def android_workers(
    user: AuthUser = Depends(current_user), s: ProductService = Depends(svc)
) -> dict[str, Any]:
    snap = s.q.snapshot()
    rows = s.db.select("android_workers", order="last_seen.desc", token=user.token)
    now = datetime_now()
    workers = []
    for w in rows:
        online = (now - datetime_parse(w["last_seen"])) < 90
        workers.append(
            {
                "worker_id": w["worker_id"],
                "last_seen": w["last_seen"],
                "online": online,
                "android_version": w.get("android_version"),
                "device_model": w.get("device_model"),
                "device_kind": w.get("device_kind"),
                "state": w.get("device_state"),
            }
        )
    cur = next(
        (
            {"scan_id": w["current_scan_id"], "phase": w.get("current_phase")}
            for w in rows
            if w.get("current_scan_id") and (now - datetime_parse(w["last_seen"])) < 90
        ),
        None,
    )
    return {
        "worker_online": snap["worker_online"],
        "workers": workers,
        "queue": {"queued": snap["queued"], "running": snap["running"]},
        "current_job": cur,
    }


def datetime_now() -> float:
    import time

    return time.time()


def datetime_parse(ts: str) -> float:
    from datetime import datetime

    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


@router.get("/research/experiments")
def research(
    user: AuthUser = Depends(current_user), s: ProductService = Depends(svc)
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for r in s.db.select("experiments", order="created_at.desc", token=user.token):
        out.append(
            {
                "id": r["id"],
                "name": r["name"],
                "hypothesis": r.get("hypothesis"),
                "status": r["status"],
                "config": r.get("config") or {},
                "results": r.get("results"),
                "completed_at": r.get("completed_at"),
                "source": "database",
            }
        )
    base = REPO / "experiments"
    for f in sorted(base.glob("*/*.json"))[:200]:
        if f.stat().st_size > 400_000:
            continue
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        out.append(
            {
                "id": f"file:{f.relative_to(base).as_posix()}",
                "name": f"{f.parent.name}/{f.stem}",
                "hypothesis": None,
                "status": "completed",
                "config": {},
                "results": data,
                "completed_at": None,
                "source": f"experiments/{f.relative_to(base).as_posix()} (recorded by the project; same-author benchmark, not general accuracy)",
            }
        )
    return out


# ------------------------------------------------------------------------------------------------ Safe Scan (Phase 10): read-only inspection of ANY public URL
class SafeScanCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(min_length=3, max_length=2048)


class UnifiedScanCreate(BaseModel):
    """The ONE scan. `authorized` is the user's statement that they own the site or may test it: without it only the read-only stages run."""

    model_config = ConfigDict(extra="forbid")
    url: str = Field(min_length=3, max_length=2048)
    authorized: bool = True  # kept for old clients; the scan form no longer asks (the Terms put the responsibility on the user)
    objective: str | None = Field(default=None, max_length=500)
    # A6/A7 (optional): the site's source code. Without it the repair stage is skipped with that reason.
    repair_source: RepoSource | None = None
    repair_attestation: bool = False  # "I am allowed to modify this repository"
    security_change_approved: bool = False
    app: AppSpec = Field(default_factory=AppSpec)


def _safe_scan_view(row: dict[str, Any], *, with_report: bool = True) -> dict[str, Any]:
    v = {
        "id": row["id"],
        "url": row["url"],
        "final_url": row.get("final_url"),
        "status": row["status"],
        "level": row.get("level"),
        "created_at": row["created_at"],
    }
    if with_report:
        rep = row["report"]
        # root cause / impact / fix are computed from the stored findings on every read (a written catalogue, nothing extra is stored)
        # the AI crew's analyses (if it ran) are matched to findings by id; they are kept apart from the catalogue advice
        ai = ((rep.get("crew") or {}).get("analyses")) or {}
        v["report"] = {
            **rep,
            "findings": [
                {**f, "advice": advice_for(f), "ai": ai.get(f["id"]), "ai_code": (rep.get("ai_code") or {}).get(f["id"])}
                for f in rep.get("findings", [])
            ],
        }
    return v


@router.post("/safe-scans", status_code=201)
def create_safe_scan(
    body: SafeScanCreate,
    user: AuthUser = Depends(current_user),
    settings: Settings = Depends(get_settings),
    s: ProductService = Depends(svc),
) -> dict[str, Any]:
    """Needs no target authorization: nothing is attacked, submitted or executed (one GET per hop). The URL and every redirect must point to the PUBLIC internet
    (SSRF guard), and each user is rate limited because the server fetches third-party URLs."""
    from datetime import UTC, datetime, timedelta

    since = (datetime.now(UTC) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    recent = s.db.select("safe_scans", {"owner_id": eq(user.id), "created_at": f"gte.{since}"}, columns="id")
    if len(recent) >= settings.safe_scan_rate_per_hour:
        raise HTTPException(
            status_code=429,
            detail=f"limit reached: at most {settings.safe_scan_rate_per_hour} Safe Scans per hour",
        )
    try:
        report = run_safe_scan(body.url, settings)
    except TargetNotAllowed as exc:
        raise HTTPException(
            status_code=400 if exc.kind == "invalid" else 403, detail=f"url not allowed: {exc.reason}"
        ) from exc
    row = s.db.insert(
        "safe_scans",
        {
            "owner_id": user.id,
            "url": report["url"],
            "final_url": report["final_url"],
            "status": report["status"],
            "level": report["summary"]["level"],
            "report": report,
        },
    )[0]
    audit(
        s.db,
        user.id,
        "safe_scan.create",
        "safe_scan",
        row["id"],
        {
            "host": report["url"].split("/")[2][:100],
            "status": report["status"],
            "level": report["summary"]["level"],
        },
    )
    return _safe_scan_view(row)


class ReportPdfBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    html: str = Field(min_length=20, max_length=MAX_HTML_BYTES)


def _safe_scan_rate_check(user: AuthUser, settings: Settings, s: ProductService) -> None:
    from datetime import UTC, datetime, timedelta

    since = (datetime.now(UTC) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    recent = s.db.select("safe_scans", {"owner_id": eq(user.id), "created_at": f"gte.{since}"}, columns="id")
    if len(recent) >= settings.safe_scan_rate_per_hour:
        raise HTTPException(
            status_code=429,
            detail=f"limit reached: at most {settings.safe_scan_rate_per_hour} Safe Scans per hour",
        )


def _save_safe_scan(s: ProductService, user_id: str, report: dict[str, Any]) -> dict[str, Any]:
    row = s.db.insert(
        "safe_scans",
        {
            "owner_id": user_id,
            "url": report["url"],
            "final_url": report["final_url"],
            "status": report["status"],
            "level": report["summary"]["level"],
            "report": report,
        },
    )[0]
    audit(
        s.db,
        user_id,
        "safe_scan.create",
        "safe_scan",
        row["id"],
        {
            "host": report["url"].split("/")[2][:100],
            "status": report["status"],
            "level": report["summary"]["level"],
            "pages": len(report.get("pages") or []),
        },
    )
    return _safe_scan_view(row)


@router.post("/safe-scans/jobs", status_code=202)
def start_safe_scan_job(
    body: SafeScanCreate,
    user: AuthUser = Depends(current_user),
    settings: Settings = Depends(get_settings),
    s: ProductService = Depends(svc),
) -> dict[str, Any]:
    """Starts a whole-site Simple Scan in the background and returns at once. Poll GET /safe-scans/jobs/{id} for progress and the finished scan.
    The address is checked (public internet only) before anything starts, so a refused address is an immediate 4xx."""
    from app.safescan.guard import check_public_url, normalize

    _safe_scan_rate_check(user, settings, s)
    url = normalize(body.url)
    try:
        check_public_url(url)
    except TargetNotAllowed as exc:
        raise HTTPException(
            status_code=400 if exc.kind == "invalid" else 403, detail=f"url not allowed: {exc.reason}"
        ) from exc

    def runner(progress: Any) -> dict[str, Any]:
        report = run_safe_scan(url, settings, progress=progress)
        return _save_safe_scan(s, user.id, report)

    try:
        job = safe_jobs.start(user.id, url, runner)
    except safe_jobs.JobRefused as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    return job.view()


@router.post("/safe-scans/unified", status_code=202)
def start_unified_scan(
    body: UnifiedScanCreate,
    user: AuthUser = Depends(current_user),
    settings: Settings = Depends(get_settings),
    s: ProductService = Depends(svc),
) -> dict[str, Any]:
    """The ONE scan: crawl, rendered-page check, verification, A2 and the AI crew always; the orchestrator with A1, A5, A2, A3 and A4 only when
    `authorized` is true AND the server policy accepts the host. Runs in the background; poll GET /safe-scans/jobs/{id} (it carries `stages`)."""
    from app.product.unified import start_unified
    from app.safescan.guard import check_public_url, normalize

    _safe_scan_rate_check(user, settings, s)
    url = normalize(body.url)
    try:
        check_public_url(url)
    except TargetNotAllowed as exc:
        raise HTTPException(
            status_code=400 if exc.kind == "invalid" else 403, detail=f"url not allowed: {exc.reason}"
        ) from exc
    repair_cfg = None
    if body.repair_source is not None:
        if not body.repair_attestation:
            raise HTTPException(status_code=422, detail="repair_attestation=true is required: you must be allowed to modify this repository")
        from app.tools.repo_workspace import RepoManager, RepoNotAuthorized

        try:
            RepoManager(settings).authorize(body.repair_source)
        except RepoNotAuthorized as exc:
            raise HTTPException(status_code=403, detail=f"repository not authorised: {exc}") from exc
        cap = rp.repair_capability(settings)
        if not cap["available"]:
            raise HTTPException(status_code=409, detail="repair is not available on this deployment: " + "; ".join(cap["problems"]))
        repair_cfg = {"source": body.repair_source, "app": body.app, "security_change_approved": body.security_change_approved}
    try:
        job = start_unified(settings, s, user, url, authorized=body.authorized, objective=body.objective, repair=repair_cfg)
    except safe_jobs.JobRefused as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    return job.view()


@router.post("/safe-scans/crawls/{crawl_id}/resume", status_code=202)
def resume_crawl(
    crawl_id: str,
    user: AuthUser = Depends(current_user),
    settings: Settings = Depends(get_settings),
    s: ProductService = Depends(svc),
) -> dict[str, Any]:
    """Continues a saved crawl that stopped early (partial / stopped / interrupted): pages already read are not requested again."""
    from app.product.unified import start_unified
    from app.safescan.guard import check_public_url

    _safe_scan_rate_check(user, settings, s)
    rows = s.db.select("crawl_jobs", {"id": eq(crawl_id), "owner_id": eq(user.id)}, columns="id,url,status")
    if not rows:
        raise HTTPException(status_code=404, detail="crawl not found")
    if rows[0]["status"] in ("running", "completed"):
        raise HTTPException(status_code=409, detail=f"this crawl is {rows[0]['status']}; there is nothing to continue")
    try:
        check_public_url(rows[0]["url"])
    except TargetNotAllowed as exc:
        raise HTTPException(status_code=403, detail=f"url not allowed: {exc.reason}") from exc
    try:
        job = start_unified(settings, s, user, rows[0]["url"], authorized=True, resume_crawl_id=crawl_id)
    except safe_jobs.JobRefused as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    return job.view()


@router.get("/safe-scans/jobs/{job_id}")
def get_safe_scan_job(job_id: str, user: AuthUser = Depends(current_user)) -> dict[str, Any]:
    job = safe_jobs.get(user.id, job_id)
    if job is None:
        raise HTTPException(
            status_code=404,
            detail="scan job not found (it may have finished long ago or the server restarted)",
        )
    return job.view()


@router.post("/safe-scans/jobs/{job_id}/cancel")
def cancel_safe_scan_job(job_id: str, user: AuthUser = Depends(current_user)) -> dict[str, Any]:
    job = safe_jobs.get(user.id, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="scan job not found")
    job.cancel.set()
    return job.view()


@router.post("/safe-scans/report-pdf")
def safe_scan_report_pdf(body: ReportPdfBody, user: AuthUser = Depends(current_user)) -> Response:  # noqa: ARG001
    """Makes a PDF from the report page the browser built. The page and the PDF exist only in memory for this request; nothing is stored."""
    try:
        pdf = html_to_pdf(body.html)
    except PdfBusy as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail="the PDF could not be prepared") from exc
    return Response(content=pdf, media_type="application/pdf", headers={"Cache-Control": "no-store"})


@router.post("/safe-scans/{scan_id}/design-review")
def design_review_safe_scan(
    scan_id: str,
    user: AuthUser = Depends(current_user),
    settings: Settings = Depends(get_settings),
    s: ProductService = Depends(svc),
) -> dict[str, Any]:
    """Adds the design/usability section (A2 in read-only mode: page loads at 3 screen sizes, no clicks, no typing, no submits) to an existing Simple Scan.
    Runs for the URL stored on that scan (never a URL from this request), so the same public-address guard applies."""
    row = s.own(user, "safe_scans", scan_id, what="safe scan")
    if row["status"] != "completed":
        raise HTTPException(
            status_code=409, detail="the page could not be read, so there is nothing to review"
        )
    pages = pick_pages(row["report"], settings.safe_scan_design_pages)
    design = run_design_review(
        row.get("final_url") or row["url"],
        settings,
        pages=pages,
        max_seconds=60 + 30 * max(1, len(pages)),
        with_shots=True,
    )
    shots = design.pop("_shots", None)  # pictures are shown once and never stored
    agents = [
        (
            {
                **a,
                "status": "completed" if design["status"] == "completed" else "failed",
                "findings": len(design["findings"]),
                "detail": f"{len(design['pages'])} page(s) opened at 3 screen sizes"
                if design["status"] == "completed"
                else design.get("error"),
                "checks": [
                    "contrast",
                    "text size",
                    "tap targets",
                    "overflow",
                    "overlaps",
                    "keyboard focus",
                    "labels",
                    "heading structure",
                ],
            }
            if a["id"] == "hci"
            else a
        )
        for a in row["report"].get("agents", [])
    ]
    report = {**row["report"], "design": design, "agents": agents}
    new_row = s.db.update("safe_scans", {"id": eq(scan_id), "owner_id": eq(user.id)}, {"report": report})[0]
    audit(
        s.db,
        user.id,
        "safe_scan.design_review",
        "safe_scan",
        scan_id,
        {"status": design["status"], "findings": len(design["findings"])},
    )
    view = _safe_scan_view(new_row)
    if shots:
        view["report"]["design"] = {**view["report"]["design"], "shots": shots}  # response only, not saved
    return view


@router.post("/safe-scans/{scan_id}/findings/{finding_id}/code-suggestion")
def code_suggestion_safe_scan(
    scan_id: str,
    finding_id: str,
    user: AuthUser = Depends(current_user),
    settings: Settings = Depends(get_settings),
    s: ProductService = Depends(svc),
) -> dict[str, Any]:
    """One AI code suggestion for a finding the written catalogue has no code for (on demand, one model call). The result is checked in code (quoted
    source, the scanner's own rule) and kept on the scan so it is not asked twice. Nothing is applied to the site."""
    row = s.own(user, "safe_scans", scan_id, what="safe scan")
    if row["status"] != "completed":
        raise HTTPException(status_code=409, detail="the page could not be read, so there is nothing to suggest")
    report = row["report"]
    if finding_id not in {f.get("id") for f in report.get("findings", [])}:
        raise HTTPException(status_code=404, detail="finding not found")
    saved = (report.get("ai_code") or {}).get(finding_id)
    if saved and saved.get("status") in ("ready", "none"):
        return saved
    result = suggest_code(report, finding_id, settings)
    if result.get("status") in ("ready", "none"):  # a refusal because of quota/config is not kept, so a later try can work
        s.db.update(
            "safe_scans",
            {"id": eq(scan_id), "owner_id": eq(user.id)},
            {"report": {**report, "ai_code": {**(report.get("ai_code") or {}), finding_id: result}}},
        )
    audit(s.db, user.id, "safe_scan.code_suggestion", "safe_scan", scan_id, {"finding": finding_id[:60], "status": result.get("status")})
    return result


@router.post("/safe-scans/{scan_id}/browser-check")
def browser_check_safe_scan(
    scan_id: str,
    user: AuthUser = Depends(current_user),
    settings: Settings = Depends(get_settings),
    s: ProductService = Depends(svc),
) -> dict[str, Any]:
    """Opens the pages of a finished Simple Scan in a browser WITH JavaScript (read-only: no clicks, typing or submits) and adds what only a browser can
    see: script errors, failed files, broken images, pages built by JavaScript. Runs for the pages stored in that scan, never an address from this request."""
    from app.safescan.scan import Findings, summarize

    row = s.own(user, "safe_scans", scan_id, what="safe scan")
    if row["status"] != "completed":
        raise HTTPException(status_code=409, detail="the page could not be read, so there is nothing to open")
    res = run_browser_check(row["report"], settings)
    if res["status"] != "completed":
        raise HTTPException(status_code=502, detail=f"the browser check could not run: {res.get('error')}")
    old = row["report"]
    keep = [
        x for x in old.get("findings", []) if x.get("agent") != "browser"
    ]  # a repeat run replaces the earlier browser findings
    f = Findings()
    f.items = keep
    for it in res["findings"]:
        f.add(
            it["id"],
            it["category"],
            it["severity"],
            it["title"],
            it["detail"],
            it["evidence"],
            agent="browser",
            pages=it["pages"],
            locations=it["locations"],
        )
    agents = [
        (
            {
                **a,
                "status": "completed",
                "findings": len([x for x in f.items if x["agent"] == "browser"]),
                "detail": f"{len(res['pages'])} page(s) opened with JavaScript on",
                "checks": [
                    "console errors",
                    "script errors",
                    "failed files",
                    "broken images",
                    "content built by JavaScript",
                ],
            }
            if a["id"] == "browser"
            else a
        )
        for a in old.get("agents", [])
    ]
    browser = {k: res[k] for k in ("pages", "skipped", "js_links", "js_links_total", "seconds")}
    report = {
        **old,
        "findings": f.items,
        "summary": summarize(f.items, forced_strong=bool((old.get("reputation") or {}).get("listed"))),
        "agents": agents,
        "browser": browser,
    }
    new_row = s.db.update("safe_scans", {"id": eq(scan_id), "owner_id": eq(user.id)}, {"report": report})[0]
    audit(
        s.db,
        user.id,
        "safe_scan.browser_check",
        "safe_scan",
        scan_id,
        {"pages": len(res["pages"]), "findings": len(res["findings"])},
    )
    return _safe_scan_view(new_row)


@router.post("/safe-scans/{scan_id}/verify")
def verify_safe_scan(
    scan_id: str,
    user: AuthUser = Depends(current_user),
    settings: Settings = Depends(get_settings),
    s: ProductService = Depends(svc),
) -> dict[str, Any]:
    """Reads the affected places of a finished Simple Scan again and marks every finding confirmed / suspected / needs_review (see app/safescan/verify.py).
    Works only on the pages stored in that scan, never on an address from this request; read-only like the scan itself."""
    import copy

    from app.safescan.verify import verify_report

    row = s.own(user, "safe_scans", scan_id, what="safe scan")
    if row["status"] != "completed":
        raise HTTPException(
            status_code=409, detail="the page could not be read, so there is nothing to verify"
        )
    report = copy.deepcopy(row["report"])
    summary = verify_report(
        report,
        timeout=settings.safe_scan_timeout_seconds,
        max_seconds=settings.safe_scan_verify_seconds,
        browser_recheck=lambda pages: browser_recheck(report, pages),
    )
    report["verification"] = summary
    new_row = s.db.update("safe_scans", {"id": eq(scan_id), "owner_id": eq(user.id)}, {"report": report})[0]
    audit(s.db, user.id, "safe_scan.verify", "safe_scan", scan_id, summary["counts"])
    return _safe_scan_view(new_row)


_CREWS: dict[
    str, tuple[str, CrewRun]
] = {}  # scan id -> (owner id, run); kept in memory only while this server runs
_CREWS_LOCK = threading.Lock()
_CREW_SAVED: set[int] = set()


def _crew_snapshot(run: CrewRun, since: int) -> dict[str, Any]:
    snap = run.snapshot(since)
    return {k: v for k, v in snap.items() if k != "result"} | {"crew": snap["result"]}


@router.post("/safe-scans/{scan_id}/agents", status_code=202)
def start_safe_scan_crew(
    scan_id: str,
    user: AuthUser = Depends(current_user),
    settings: Settings = Depends(get_settings),
    s: ProductService = Depends(svc),
) -> dict[str, Any]:
    """Starts the AI agent crew (Planner, Investigator, Skeptic, Reporter) on a finished scan and returns at once.
    Poll GET /safe-scans/{id}/agents for the live trace. A run that is already going is not started twice."""
    row = s.own(user, "safe_scans", scan_id, what="safe scan")
    if row["status"] != "completed":
        raise HTTPException(
            status_code=409, detail="the page could not be read, so there is nothing to analyse"
        )
    with _CREWS_LOCK:
        cur = _CREWS.get(scan_id)
        if cur and cur[0] == user.id and cur[1].status == "running":
            return _crew_snapshot(cur[1], 0)
        if len(_CREWS) >= 30:  # forget the oldest finished runs
            for k in [k for k, (_o, r) in _CREWS.items() if r.status != "running"][:10]:
                _CREWS.pop(k, None)
        run = CrewRun()
        _CREWS[scan_id] = (user.id, run)
    report = copy.deepcopy(row["report"])

    def work() -> None:
        run_crew(report, settings, run)

    threading.Thread(target=work, name=f"crew-{scan_id[:8]}", daemon=True).start()
    audit(s.db, user.id, "safe_scan.crew_start", "safe_scan", scan_id, {})
    return _crew_snapshot(run, 0)


@router.get("/safe-scans/{scan_id}/agents")
def get_safe_scan_crew(
    scan_id: str,
    since: int = Query(default=0, ge=0),
    user: AuthUser = Depends(current_user),
    s: ProductService = Depends(svc),
) -> dict[str, Any]:
    """Live state of the crew: agent lanes, new trace lines since `since`, and (when finished) the result, which is saved with the scan."""
    row = s.own(user, "safe_scans", scan_id, what="safe scan")
    with _CREWS_LOCK:
        cur = _CREWS.get(scan_id)
    if cur is None or cur[0] != user.id:
        stored = (row["report"] or {}).get("crew")
        if stored:
            return {
                "status": stored["status"],
                "reason": stored.get("reason"),
                "agents": stored["agents"],
                "trace": stored["trace"][since:],
                "trace_total": len(stored["trace"]),
                "seconds": stored["seconds"],
                "crew": stored,
            }
        return {"status": "none", "agents": [], "trace": [], "trace_total": 0, "crew": None}
    run = cur[1]
    out = _crew_snapshot(run, since)
    if run.result is not None and id(run) not in _CREW_SAVED:
        _CREW_SAVED.add(id(run))
        if run.result["status"] in ("completed", "partial"):
            new_row = s.db.update(
                "safe_scans",
                {"id": eq(scan_id), "owner_id": eq(user.id)},
                {"report": {**row["report"], "crew": run.result}},
            )[0]
            audit(s.db, user.id, "safe_scan.crew", "safe_scan", scan_id, run.result["counts"])
            out["scan"] = _safe_scan_view(new_row)
    elif run.result is not None:
        out["scan"] = _safe_scan_view(row)
    return out


@router.post("/safe-scans/{scan_id}/agents/cancel")
def cancel_safe_scan_crew(
    scan_id: str, user: AuthUser = Depends(current_user), s: ProductService = Depends(svc)
) -> dict[str, Any]:
    s.own(user, "safe_scans", scan_id, what="safe scan")
    with _CREWS_LOCK:
        cur = _CREWS.get(scan_id)
    if cur and cur[0] == user.id and cur[1].status == "running":
        cur[1].cancelled = True
    return {"ok": True}


class PageViewBody(BaseModel):
    page: str = Field(min_length=8, max_length=2000)
    viewport: str = Field(default="desktop", pattern="^(desktop|tablet|mobile)$")


@router.post("/safe-scans/{scan_id}/page-view")
def page_view_safe_scan(
    scan_id: str,
    body: PageViewBody,
    user: AuthUser = Depends(current_user),
    settings: Settings = Depends(get_settings),  # noqa: ARG001
    s: ProductService = Depends(svc),
) -> dict[str, Any]:
    """The issue viewer: a full-page picture of ONE page of this scan with the measured box of every issue that points at an element.
    The page must be one the scan itself read (never an arbitrary address). Pictures are returned once, never stored."""
    row = s.own(user, "safe_scans", scan_id, what="safe scan")
    if row["status"] != "completed":
        raise HTTPException(status_code=409, detail="the page could not be read, so there is nothing to show")
    rep = row["report"]
    known = {p["url"] for p in rep.get("pages", [])} | {rep.get("final_url"), rep.get("url")}
    if body.page not in known:
        raise HTTPException(status_code=404, detail="that page is not part of this scan")
    try:
        view = build_view(rep, body.page, body.viewport)
    except Busy as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    # advice for each marker's finding so the side panel can show cause and fix without a second request
    for m in [*view.get("markers", []), *view.get("not_found", []), *view.get("unplaced", [])]:
        if m["source"] == "finding":
            m["advice"] = advice_for(rep["findings"][m["finding"]])
    return view


@router.post("/safe-scans/{scan_id}/evidence")
def security_evidence_for_safe_scan(
    scan_id: str,
    user: AuthUser = Depends(current_user),
    settings: Settings = Depends(get_settings),
    s: ProductService = Depends(svc),
) -> dict[str, Any]:
    """Pictures with the problem boxed, for security findings that point at something visible. Runs against the pages stored in that scan
    (never an address from this request). The pictures are returned once and are not stored."""
    row = s.own(user, "safe_scans", scan_id, what="safe scan")
    if row["status"] != "completed":
        raise HTTPException(
            status_code=409, detail="the page could not be read, so there is nothing to picture"
        )
    return run_security_evidence(row["report"], settings)


@router.get("/safe-scans")
def list_safe_scans(
    limit: int = Query(30, ge=1, le=100),
    user: AuthUser = Depends(current_user),
    s: ProductService = Depends(svc),
) -> list[dict[str, Any]]:
    rows = s.db.select(
        "safe_scans",
        {"owner_id": eq(user.id)},
        columns="id,url,final_url,status,level,created_at",
        order="created_at.desc",
        limit=limit,
        token=user.token,
    )
    return [_safe_scan_view(r, with_report=False) for r in rows]


@router.get("/safe-scans/{scan_id}")
def get_safe_scan(
    scan_id: str, user: AuthUser = Depends(current_user), s: ProductService = Depends(svc)
) -> dict[str, Any]:
    return _safe_scan_view(s.own(user, "safe_scans", scan_id, what="safe scan"))


@router.delete("/safe-scans/{scan_id}", status_code=204)
def delete_safe_scan(
    scan_id: str, user: AuthUser = Depends(current_user), s: ProductService = Depends(svc)
) -> Response:
    s.own(user, "safe_scans", scan_id, what="safe scan")
    s.db.delete("safe_scans", {"id": eq(scan_id), "owner_id": eq(user.id)})
    audit(s.db, user.id, "safe_scan.delete", "safe_scan", scan_id)
    return Response(status_code=204)
