"""Developer-approval, branch publication, GitHub PR (against a local bare remote + fake GitHub REST API) and the
HTTP API. No real GitHub account is used; the PR creation call is exercised against a local fake of the REST endpoint
(so the request shape is verified, the real GitHub service is not)."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parent))
import repair_support as S  # noqa: E402

from app.api import repair as repair_api  # noqa: E402
from app.config.settings import get_settings  # noqa: E402
from app.llm.mock import ScriptedProvider  # noqa: E402
from app.main import create_app  # noqa: E402
from app.repair.models import RepoSource  # noqa: E402
from app.workers.repair_manager import RepairManager  # noqa: E402

pytestmark = pytest.mark.skipif(not __import__("shutil").which("node"), reason="node is required")
FIX = S.edit(S.PROFILE, S.BUGGY, S.GOOD_FIX)


@pytest.fixture(scope="module")
def ws_dir(tmp_path_factory):
    return tmp_path_factory.mktemp("pub-ws")


class FakeGitHub:
    def __init__(self) -> None:
        self.calls: list[dict] = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.calls.append(
                    {"path": self.path, "auth": self.headers.get("Authorization"), "body": body}
                )
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(
                    json.dumps({"number": 7, "html_url": "https://github.example/acme/shop/pull/7"}).encode()
                )

            def log_message(self, *a):  # noqa: ANN002
                pass

        self.srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_port}"

    def stop(self) -> None:
        self.srv.shutdown()


def wait(client, run_id, until=("awaiting_approval", "failed", "uncertain", "ineligible"), timeout=150):  # noqa: ANN001
    t0 = time.time()
    while time.time() - t0 < timeout:
        d = client.get(f"/api/repair/runs/{run_id}").json()
        if d["status"] in until:
            return d
        time.sleep(0.5)
    raise AssertionError("timeout waiting for repair run")


def test_github_branch_push_and_draft_pr_never_merges(tmp_path, ws_dir):
    import asyncio

    from app.repair import RepairEngine, RepairRequest, RepairStatus

    src = S.make_repo(tmp_path, "express-api", "shop-src")
    remote = tmp_path / "remote" / "acme" / "shop.git"
    remote.parent.mkdir(parents=True)
    subprocess.run(["git", "clone", "-q", "--bare", str(src), str(remote)], check=True)
    main_before = S.git(remote, "rev-parse", "main")
    gh = FakeGitHub()
    token = "ghp_TESTTOKEN0123456789abcdefghij"
    try:
        settings = S.settings_for(
            tmp_path,
            repair_workspace_dir=str(ws_dir),
            repair_authorized_github_repos="acme/shop",
            github_token=token,
            github_git_base=(tmp_path / "remote").as_uri(),
            github_api_url=gh.url,
        )
        req = RepairRequest(
            finding=S.finding(),
            source=RepoSource(kind="github", repo="acme/shop"),
            app=S.express_spec(),
            attestation=True,
            evidence_excerpts=["TypeError at src/routes/profile.js:9"],
        )
        out = asyncio.run(RepairEngine(settings, ScriptedProvider([FIX])).run(req))
        assert out.status == RepairStatus.AWAITING_APPROVAL, out.report.get("reason")
        assert (
            out.report["repository"]["source"] == "github:acme/shop"
            and len(out.report["repository"]["base_commit"]) == 40
        )
        cfg = (out.workspace.root / ".git" / "config").read_text()
        assert token not in cfg and "extraheader" not in cfg.lower()  # token never persisted in the clone
        assert token not in json.dumps(out.report, default=str)

        mgr = RepairManager(settings)
        from app.workers.repair_manager import RepairRecord

        rec = mgr.runs.setdefault("r1", RepairRecord("r1", "f-profile-500"))
        rec.status, rec.workspace, rec.report = out.status.value, out.workspace, out.report
        for fn in (mgr.publish_branch, mgr.create_pull_request):
            with pytest.raises(Exception, match="expected one of"):
                fn("r1")  # nothing happens before explicit approval
        assert (
            gh.calls == []
            and S.git(remote, "branch", "--list").strip() == "* main"
            or "autofix" not in S.git(remote, "branch", "--list")
        )
        mgr.approve("r1", "dev")
        with pytest.raises(Exception, match="expected one of"):
            mgr.create_pull_request("r1")  # branch must be published first
        mgr.publish_branch("r1")
        branch = out.report["repository"]["repair_branch"]
        assert branch in S.git(remote, "branch", "--list")
        assert S.git(remote, "rev-parse", "main") == main_before  # production branch untouched
        assert "req.query.id === undefined" in S.git(remote, "show", f"{branch}:{S.PROFILE}")
        mgr.create_pull_request("r1")
        call = gh.calls[0]
        assert call["path"] == "/repos/acme/shop/pulls" and call["auth"] == f"Bearer {token}"
        assert (
            call["body"]["head"] == branch
            and call["body"]["base"] == "main"
            and call["body"]["draft"] is True
        )
        assert "never merges" in call["body"]["body"] and token not in json.dumps(call["body"])
        assert mgr.get("r1").status == "pull_request_created"
        assert S.git(remote, "rev-parse", "main") == main_before  # still not merged
        mgr.repos.cleanup(out.workspace)
    finally:
        gh.stop()


def test_api_has_no_merge_or_deploy_route():
    paths = list(create_app().openapi()["paths"])
    assert any("/repair/runs" in p for p in paths)
    assert not [p for p in paths if "merge" in p.lower() or "deploy" in p.lower()]
    src = (Path(__file__).parents[1] / "app" / "tools" / "repo_workspace.py").read_text().lower()
    assert "/merge" not in src and "pulls/" not in src.replace(
        '/pulls"', ""
    )  # only POST /pulls (create) exists


def test_http_flow_review_approval_publish_and_reject(tmp_path, ws_dir):
    repo = S.make_repo(tmp_path, "express-api")
    settings = S.settings_for(tmp_path, repair_workspace_dir=str(ws_dir))
    mgr = RepairManager(settings, provider=ScriptedProvider([FIX, FIX], model="scripted-mock"))
    app = create_app()
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[repair_api.manager] = lambda: mgr
    c = TestClient(app)
    body = {
        "finding": S.finding(),
        "source": {"kind": "local", "path": str(repo)},
        "attestation": True,
        "evidence_excerpts": ["TypeError at src/routes/profile.js:9"],
        "app": json.loads(S.express_spec().model_dump_json()),
    }
    r = c.post("/api/repair/runs", json=body)
    assert r.status_code == 202
    rid = r.json()["run_id"]
    d = wait(c, rid)
    assert d["status"] == "awaiting_approval", d
    rv = c.get(f"/api/repair/runs/{rid}/review").json()
    assert (
        "--- a/src/routes/profile.js" in rv["review"]["diff"]
        and rv["review"]["verification"]["verdict"] == "verified"
    )
    assert (
        rv["review"]["original_code"] and rv["review"]["modified_code"] and rv["review"]["evidence_excerpts"]
    )
    assert rv["sandbox"]["isolated"] is False and rv["limitations"]
    # approval requires an explicit confirm flag
    assert c.post(f"/api/repair/runs/{rid}/approve", json={"approver": "dev"}).status_code == 400
    assert c.post(f"/api/repair/runs/{rid}/publish-branch").status_code == 409  # not approved yet
    assert (
        c.post(f"/api/repair/runs/{rid}/approve", json={"approver": "dev", "confirm": True}).json()["status"]
        == "approved"
    )
    assert c.post(f"/api/repair/runs/{rid}/pull-request").status_code == 409  # branch not published yet
    pb = c.post(f"/api/repair/runs/{rid}/publish-branch").json()
    assert pb["status"] == "branch_published" and pb["publication"]["published_to"] == "local repository"
    assert c.post(f"/api/repair/runs/{rid}/pull-request").status_code == 409  # local repos have no PR concept
    assert (
        S.git(repo, "rev-parse", "--abbrev-ref", "HEAD") == "main"
        and S.git(repo, "status", "--porcelain") == ""
    )
    # second run: reject discards the workspace
    r2 = c.post("/api/repair/runs", json=body).json()["run_id"]
    d2 = wait(c, r2)
    assert d2["status"] == "awaiting_approval"
    ws_root = mgr.get(r2).workspace.root
    assert (
        c.post(f"/api/repair/runs/{r2}/reject").json()["status"] == "rejected" and not ws_root.parent.exists()
    )
    assert (
        c.post(f"/api/repair/runs/{r2}/approve", json={"approver": "dev", "confirm": True}).status_code == 409
    )
    # unknown / malformed ids
    assert c.get("/api/repair/runs/not-a-uuid").status_code == 404
    assert c.post("/api/repair/runs", json={"finding": {}, "extra": 1}).status_code == 422
    mgr.repos.cleanup(mgr.get(rid).workspace)
