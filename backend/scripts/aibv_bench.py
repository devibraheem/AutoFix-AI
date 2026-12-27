"""Shared helpers for the AIBV benchmark and calibration scripts (real scans, real servers).

Ground-truth files are read ONLY by `load_truth()`, which is used by the evaluation step - never by
validation code.
"""

from __future__ import annotations

import importlib.util
import json
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.config.settings import Settings  # noqa: E402
from app.research.aibv.types import Expectations  # noqa: E402
from app.schemas import AgentId, Finding, FindingCategory, ReproductionInfo, Severity  # noqa: E402
from app.schemas.web_scan import ExplorationLimits, WebScanCreate  # noqa: E402
from app.workers.scan_manager import ScanManager  # noqa: E402

_spec = importlib.util.spec_from_file_location("bench_server", ROOT / "benchmark" / "web" / "server.py")
bench = importlib.util.module_from_spec(_spec)  # type: ignore[arg-type]
_spec.loader.exec_module(bench)  # type: ignore[union-attr]


def load_truth() -> tuple[dict, dict]:
    gt = ROOT / "benchmark" / "ground_truth"
    return (
        json.loads((gt / "web_faulty.json").read_text(encoding="utf-8")),
        json.loads((gt / "aibv_cases.json").read_text(encoding="utf-8")),
    )


class Env:
    """Running benchmark servers + a scan manager allowed to reach them (development loopback allowlist)."""

    def __init__(self, work: Path) -> None:
        self.faulty = bench.BenchmarkServer("faulty").start()
        self.validation = bench.BenchmarkServer("validation").start()
        settings = Settings(
            app_env="development",
            dev_local_targets=f"127.0.0.1:{self.faulty.port},127.0.0.1:{self.validation.port}",
            evidence_dir=str(work / "evidence"),
            reports_dir=str(work / "reports"),
        )
        self.mgr = ScanManager(settings)

    def stop(self) -> None:
        self.faulty.stop()
        self.validation.stop()

    def scan(self, url: str) -> dict[str, Any]:
        rec = self.mgr.create(
            WebScanCreate(
                target_url=url, attestation=True,
                limits=ExplorationLimits(max_pages=20, max_actions=40, max_seconds=90, nav_timeout_ms=8000),
            )
        )
        while rec.status.value in ("queued", "running"):
            time.sleep(0.4)
        return json.loads(rec.report_path.read_text(encoding="utf-8"))  # type: ignore[union-attr]


def findings_of(report: dict[str, Any]) -> list[Finding]:
    return [Finding(**f) for f in report["findings"]]


def match_fault(fault: dict, findings: list[Finding]) -> Finding | None:
    res = fault.get("resource") or fault.get("page")
    for f in findings:
        env = f.reproduction.environment
        if env.get("kind") == fault["expected_finding_kind"] and res in (
            f.affected_resource + " " + " ".join(env.get("pages", []))
        ):
            return f
    return None


def mutate(base: Finding, spec: dict, origin: str, case_id: str) -> Finding:
    """Build an injected agent-mistake claim from a real finding (inputs only; label stays in ground truth)."""
    sig = dict(base.reproduction.environment.get("signature") or {})
    m = spec["mutation"]
    for k in ("kind", "status", "method", "resource_type", "message", "trigger"):
        if k in m:
            sig[k] = m[k]
    if "resource_url_path" in m:
        sig["resource_url"] = origin + m["resource_url_path"]
    if "page_path" in m:
        sig["page_url"] = origin + m["page_path"]
    env = {**base.reproduction.environment, "signature": sig, "kind": sig["kind"], "pages": [sig["page_url"]]}
    return base.model_copy(
        update={
            "finding_id": f"injected-{case_id}",
            "title": f"[injected claim] {case_id}",
            "affected_resource": sig["resource_url"],
            "reproduction": ReproductionInfo(steps=["Injected claim"], expected="n/a", actual="n/a", environment=env),
        }
    )


def out_of_scope(scan_id: str, spec: dict, origin: str) -> Finding:
    return Finding(
        scan_id=scan_id, finding_id=f"injected-{spec['id']}", title=f"[injected] {spec['id']}", description="",
        category=FindingCategory(spec["category"]), source_agent=AgentId(spec["source_agent"]),
        severity=Severity.MEDIUM, confidence=0.5, affected_resource=origin + "/",
        reproduction=ReproductionInfo(environment={"kind": spec["category"]}),
    )


def no_expectations() -> Expectations:
    return Expectations()
