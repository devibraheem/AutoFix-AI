"""Authorized repository access: disposable clone, recorded revision, separate repair branch, publication.

* Local repos must live under REPAIR_AUTHORIZED_LOCAL_ROOTS; GitHub repos must be in REPAIR_AUTHORIZED_GITHUB_REPOS.
* The original repository/branch is never modified. All edits happen in a temporary clone on branch
  `autofix/<finding>-<id>`. Publication (after developer approval) only creates/pushes that branch; there is no
  merge or deploy code path anywhere.
* The GitHub token (env GITHUB_TOKEN) is passed to git through a one-off `http.extraheader`, never written to
  .git/config, a URL, a log or a report.
"""

from __future__ import annotations

import base64
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from app.config.settings import Settings
from app.evidence.redaction import Redactor
from app.repair.models import RepoSource


class RepoNotAuthorized(PermissionError):
    pass


class GitError(RuntimeError):
    pass


_BRANCH_OK = re.compile(r"^[A-Za-z0-9._/-]{1,100}$")


def _csv(v: str) -> list[str]:
    return [x.strip() for x in v.split(",") if x.strip()]


def _git(cwd: Path, *args: str, token: str = "", timeout: int = 120, check: bool = True) -> str:
    cmd = ["git", "-c", "core.hooksPath=NUL" if os.name == "nt" else "core.hooksPath=/dev/null",
           "-c", "protocol.file.allow=always", "-c", "core.fsmonitor=false", "-c", "credential.helper="]
    if token:
        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        cmd += ["-c", f"http.extraheader=AUTHORIZATION: basic {basic}"]
    cmd += list(args)
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "SystemRoot", "TEMP", "TMP", "HOME", "USERPROFILE", "ComSpec")}
    env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"})
    r = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, timeout=timeout, env=env, errors="replace")
    if check and r.returncode != 0:
        msg = Redactor([token] if token else []).text((r.stderr or r.stdout).strip())[-400:]
        raise GitError(f"git {args[0]} failed: {msg}")
    return r.stdout.strip()


@dataclass
class Workspace:
    root: Path  # the temporary clone (never the original)
    origin_desc: str  # redacted description of the source
    source: RepoSource
    base_branch: str
    base_commit: str
    repair_branch: str
    original_path: Path | None = None  # local source repo (for publication back into it)
    notes: list[str] = field(default_factory=list)

    def info(self) -> dict[str, Any]:
        return {"source": self.origin_desc, "base_branch": self.base_branch, "base_commit": self.base_commit,
                "repair_branch": self.repair_branch, "workspace_is_temporary": True}


class RepoManager:
    def __init__(self, settings: Settings) -> None:
        self.s = settings
        self.base = Path(settings.repair_workspace_dir)
        self.base.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ authorization
    def authorize(self, src: RepoSource) -> Path | str:
        if src.kind == "local":
            if not src.path:
                raise RepoNotAuthorized("local source needs a path")
            roots = [Path(r).resolve() for r in _csv(self.s.repair_authorized_local_roots)]
            if not roots:
                raise RepoNotAuthorized("no authorized local roots configured (REPAIR_AUTHORIZED_LOCAL_ROOTS)")
            p = Path(src.path).resolve()
            if not any(p == r or r in p.parents for r in roots):
                raise RepoNotAuthorized("local repository is outside the authorized roots")
            if not p.is_dir():
                raise RepoNotAuthorized("local repository path does not exist")
            return p
        allowed = {r.lower() for r in _csv(self.s.repair_authorized_github_repos)}
        if not src.repo or src.repo.lower() not in allowed:
            raise RepoNotAuthorized("GitHub repository is not in REPAIR_AUTHORIZED_GITHUB_REPOS")
        return src.repo

    # ------------------------------------------------------------------ clone
    def open(self, src: RepoSource, finding_id: str, run_id: str) -> Workspace:
        auth = self.authorize(src)
        root = Path(tempfile.mkdtemp(prefix=f"repair-{run_id[:8]}-", dir=self.base)).resolve()
        clone_dir = root / "repo"
        token = ""
        notes: list[str] = []
        try:
            if src.kind == "local":
                assert isinstance(auth, Path)
                original = auth
                if not (original / ".git").exists():
                    raise RepoNotAuthorized("local path is not a git repository (revision cannot be recorded)")
                _git(root, "clone", "--no-hardlinks", "--quiet", str(original), "repo")
                origin_desc = f"local:{original.name}"
                if _git(original, "status", "--porcelain"):
                    notes.append("source working tree has uncommitted changes; the clone uses committed state only")
                branch = src.base_branch or _git(original, "rev-parse", "--abbrev-ref", "HEAD")
            else:
                assert isinstance(auth, str)
                original = None
                token = self.s.github_token
                if not token:
                    raise RepoNotAuthorized("GITHUB_TOKEN is not configured (needed to clone/push/open PRs)")
                url = f"{self.s.github_git_base.rstrip('/')}/{auth}.git"
                args = ["clone", "--quiet", "--depth", "50"]
                if src.base_branch:
                    args += ["--branch", src.base_branch]
                _git(root, *args, url, "repo", token=token)
                origin_desc = f"github:{auth}"
                branch = src.base_branch or _git(clone_dir, "rev-parse", "--abbrev-ref", "HEAD")
            if src.kind == "local" and src.base_branch:
                _git(clone_dir, "checkout", "--quiet", src.base_branch)
            commit = _git(clone_dir, "rev-parse", "HEAD")
            safe_id = re.sub(r"[^A-Za-z0-9]", "", finding_id)[:12] or "finding"
            rbranch = f"autofix/{safe_id}-{run_id[:8]}"
            if not _BRANCH_OK.match(rbranch):
                raise GitError("invalid branch name")
            _git(clone_dir, "checkout", "--quiet", "-b", rbranch)
            _git(clone_dir, "config", "user.name", "AutoFix AI")
            _git(clone_dir, "config", "user.email", "autofix-ai@users.noreply.invalid")
            return Workspace(clone_dir, origin_desc, src, branch, commit, rbranch,
                             original if src.kind == "local" else None, notes)
        except Exception:
            shutil.rmtree(root, ignore_errors=True)
            raise

    # ------------------------------------------------------------------ rollback / commit / diff
    @staticmethod
    def rollback(ws: Workspace) -> None:
        """Discard every uncommitted change (tracked and untracked, except installed dependencies)."""
        _git(ws.root, "reset", "--hard", "--quiet", ws.base_commit)
        _git(ws.root, "clean", "-fdq", "-e", "node_modules", "-e", ".autofix-verify")

    @staticmethod
    def worktree_diff(ws: Workspace) -> str:
        return _git(ws.root, "diff", "--no-color", "HEAD")

    @staticmethod
    def commit(ws: Workspace, message: str) -> str:
        _git(ws.root, "add", "-A", "--", ".", ":(exclude)node_modules", ":(exclude).autofix-verify")
        _git(ws.root, "commit", "--quiet", "-m", message)
        return _git(ws.root, "rev-parse", "HEAD")

    @staticmethod
    def head_commit(ws: Workspace) -> str:
        return _git(ws.root, "rev-parse", "HEAD")

    @staticmethod
    def file_at_base(ws: Workspace, rel: str) -> str:
        return _git(ws.root, "show", f"{ws.base_commit}:{rel}")

    def cleanup(self, ws: Workspace) -> None:
        def _force(func, path, _exc):  # noqa: ANN001, ANN202 - git object files are read-only on Windows
            os.chmod(path, 0o700)
            func(path)

        if ws.root.parent.exists():
            shutil.rmtree(ws.root.parent, onerror=_force)

    # ------------------------------------------------------------------ publication (after approval only)
    def publish_branch(self, ws: Workspace) -> dict[str, Any]:
        """Local source: fetch the repair branch into the original repo as a NEW branch (does not touch the
        checked-out branch or working tree). GitHub source: push the branch to origin."""
        if ws.source.kind == "local":
            assert ws.original_path is not None
            existing = _git(ws.original_path, "branch", "--list", ws.repair_branch)
            if existing:
                raise GitError("branch already exists in the source repository")
            _git(ws.original_path, "fetch", "--quiet", str(ws.root), f"refs/heads/{ws.repair_branch}:refs/heads/{ws.repair_branch}")
            return {"published_to": "local repository", "branch": ws.repair_branch}
        _git(ws.root, "push", "--quiet", "origin", f"refs/heads/{ws.repair_branch}:refs/heads/{ws.repair_branch}",
             token=self.s.github_token)
        return {"published_to": ws.origin_desc, "branch": ws.repair_branch}

    def create_pull_request(self, ws: Workspace, title: str, body: str) -> dict[str, Any]:
        if ws.source.kind != "github" or not ws.source.repo:
            raise GitError("pull requests exist only for GitHub sources")
        r = httpx.post(
            f"{self.s.github_api_url.rstrip('/')}/repos/{ws.source.repo}/pulls",
            headers={"Authorization": f"Bearer {self.s.github_token}", "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "autofix-ai"},
            json={"title": title[:200], "head": ws.repair_branch, "base": ws.base_branch, "body": body[:60000],
                  "maintainer_can_modify": True, "draft": True},
            timeout=30,
        )
        if r.status_code >= 300:
            raise GitError(f"GitHub API {r.status_code}: {Redactor([self.s.github_token]).text(r.text)[:300]}")
        d = r.json()
        return {"number": d.get("number"), "url": d.get("html_url"), "draft": True}
