"""Shared helpers for the repair tests: real git repos from the benchmark projects, findings, scripted patches."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from app.config.settings import Settings
from app.repair.models import AppSpec, FileEdit, HttpCheck, PatchProposal

ROOT = Path(__file__).resolve().parents[2]
BENCH = ROOT / "benchmark" / "repair"


def git(cwd: Path, *args: str) -> str:
    r = subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t.invalid", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return r.stdout.strip()


def make_repo(tmp: Path, case: str, name: str | None = None) -> Path:
    dest = tmp / "repos" / (name or case)
    shutil.copytree(BENCH / case, dest, ignore=shutil.ignore_patterns("node_modules"))
    git(dest, "init", "-q", "-b", "main")
    git(dest, "add", "-A")
    git(dest, "commit", "-q", "-m", "initial")
    return dest


def settings_for(tmp: Path, **kw) -> Settings:  # noqa: ANN003
    base = dict(
        repair_authorized_local_roots=str(tmp / "repos"),
        repair_workspace_dir=str(tmp / "ws"),
        reports_dir=str(tmp / "reports"),
        repair_allow_unisolated=True,
        repair_backend="process",
        repair_cmd_timeout_seconds=90,
        llm_provider="none",
        github_token="",
        repair_patch_review=False,
    )
    base.update(kw)
    return Settings(**base)


def finding(
    path: str = "/api/profile",
    *,
    eligible: bool = True,
    kind: str = "api_error",
    title: str | None = None,
    **extra,
) -> dict:  # noqa: ANN003
    return {
        "finding_id": "f-profile-500",
        "scan_id": "s1",
        "title": title or f"API request failed: GET {path} -> HTTP 500",
        "description": f"GET {path} returned 500. This is a SUSPECTED defect detected from browser observations.",
        "category": "functional",
        "source_agent": "a1_functional",
        "severity": "high",
        "confidence": 0.7,
        "affected_resource": f"http://127.0.0.1:4000{path}",
        "evidence_ids": ["ev1"],
        "reproduction": {
            "steps": ["Open the start page", f"Request {path}"],
            "expected": "Request succeeds (2xx/3xx)",
            "actual": "HTTP 500",
            "environment": {
                "kind": kind,
                "signature": {
                    "kind": kind,
                    "status": 500,
                    "method": "GET",
                    "resource_url": f"http://127.0.0.1:4000{path}",
                },
            },
        },
        "validation_status": "confirmed_defect" if eligible else "unvalidated",
        "repair_eligible": eligible,
        **extra,
    }


def express_spec(**kw) -> AppSpec:  # noqa: ANN003
    base = dict(
        start_command=["npm", "start"],
        ready_path="/health",
        build_command=["npm", "run", "build"],
        regression_http=[
            HttpCheck(path="/health"),
            HttpCheck(path="/api/orders"),
            HttpCheck(path="/api/profile?id=2", body_contains="Bob"),
        ],
    )
    base.update(kw)
    return AppSpec(**base)


def edit(
    path: str, search: str, replace: str, root_cause: str = "profile route does not handle a missing id"
) -> PatchProposal:
    return PatchProposal(
        root_cause=root_cause,
        explanation="minimal fix",
        confidence=0.8,
        edits=[FileEdit(path=path, search=search, replace=replace)],
    )


PROFILE = "src/routes/profile.js"
BUGGY = "  const user = findUser(Number(req.query.id));\n  res.json({ id: user.id, name: user.name, email: user.email });"
GOOD_FIX = (
    "  const id = req.query.id === undefined ? 1 : Number(req.query.id);\n"
    "  const user = findUser(id);\n"
    "  if (!user) return res.status(404).json({ error: 'user not found' });\n"
    "  res.json({ id: user.id, name: user.name, email: user.email });"
)
