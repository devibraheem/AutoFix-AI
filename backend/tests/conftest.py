"""Shared fixtures: real benchmark HTTP servers + real Chromium. No mocks of the browser or network."""

from __future__ import annotations

import importlib.util
import json
import time
from pathlib import Path

import pytest

from app.config.settings import Settings, get_settings
from app.schemas.web_scan import ExplorationLimits, WebScanCreate
from app.workers import scan_manager

ROOT = Path(__file__).resolve().parents[2]


def _load_bench():
    spec = importlib.util.spec_from_file_location("bench_server", ROOT / "benchmark" / "web" / "server.py")
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


bench = _load_bench()


@pytest.fixture(autouse=True)
def _isolate_from_operator_env(monkeypatch):
    """The developer's real .env says AUTHORIZED_TARGET_HOSTS=* (any public host). Tests of the target guard must not inherit that:
    an explicit `authorized_target_hosts=` in a test still wins over this."""
    monkeypatch.setenv("AUTHORIZED_TARGET_HOSTS", "")


@pytest.fixture(scope="session")
def truth_faulty():
    return json.loads((ROOT / "benchmark" / "ground_truth" / "web_faulty.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def correct_server():
    s = bench.BenchmarkServer("correct").start()
    yield s
    s.stop()


@pytest.fixture(scope="module")
def faulty_server():
    s = bench.BenchmarkServer("faulty").start()
    yield s
    s.stop()


def make_manager(tmp_path: Path, *servers, **overrides) -> scan_manager.ScanManager:
    settings = Settings(
        app_env="development",
        dev_local_targets=",".join(f"127.0.0.1:{s.port}" for s in servers),
        evidence_dir=str(tmp_path / "evidence"),
        reports_dir=str(tmp_path / "reports"),
        **overrides,
    )
    return scan_manager.ScanManager(settings)


def wait_done(rec, timeout: float = 120.0):
    t0 = time.time()
    while rec.status.value in ("queued", "running"):
        if time.time() - t0 > timeout:
            raise AssertionError(f"scan did not finish in {timeout}s (status={rec.status})")
        time.sleep(0.25)
    return rec


def run_scan(mgr, url: str, **kw):
    limits = kw.pop(
        "limits", ExplorationLimits(max_pages=20, max_actions=40, max_seconds=90, nav_timeout_ms=8000)
    )
    rec = mgr.create(WebScanCreate(target_url=url, attestation=True, limits=limits, **kw))
    wait_done(rec)
    report = json.loads(rec.report_path.read_text(encoding="utf-8"))
    return rec, report


@pytest.fixture(scope="module")
def correct_scan(correct_server, tmp_path_factory):
    tmp = tmp_path_factory.mktemp("correct")
    mgr = make_manager(tmp, correct_server)
    rec, report = run_scan(mgr, correct_server.url)
    return {"mgr": mgr, "rec": rec, "report": report, "server": correct_server, "tmp": tmp}


@pytest.fixture(scope="module")
def faulty_scan(faulty_server, tmp_path_factory):
    tmp = tmp_path_factory.mktemp("faulty")
    mgr = make_manager(tmp, faulty_server)
    rec, report = run_scan(mgr, faulty_server.url)
    return {"mgr": mgr, "rec": rec, "report": report, "server": faulty_server, "tmp": tmp}


@pytest.fixture()
def api_client(tmp_path, monkeypatch, correct_server, faulty_server):
    """FastAPI TestClient wired to the dev-local benchmark servers."""
    from fastapi.testclient import TestClient

    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("DEV_LOCAL_TARGETS", f"127.0.0.1:{correct_server.port},127.0.0.1:{faulty_server.port}")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path / "evidence"))
    monkeypatch.setenv("REPORTS_DIR", str(tmp_path / "reports"))
    monkeypatch.delenv("API_ACCESS_KEY", raising=False)
    get_settings.cache_clear()
    scan_manager.reset_manager()
    from app.main import create_app

    with TestClient(create_app()) as c:
        yield c
    get_settings.cache_clear()
    scan_manager.reset_manager()
