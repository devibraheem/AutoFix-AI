"""Run the real scanner against the local benchmark sites and save the real JSON reports.

Usage (from backend/):  python scripts/run_benchmark_scan.py
Writes experiments/phase2/{correct,faulty}_report.json and prints an evaluation against ground truth
(ground truth is read only here, never by the scanner).
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.config.settings import Settings  # noqa: E402
from app.schemas.web_scan import ExplorationLimits, WebScanCreate  # noqa: E402
from app.workers.scan_manager import ScanManager  # noqa: E402

spec = importlib.util.spec_from_file_location("bench_server", ROOT / "benchmark" / "web" / "server.py")
bench = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
spec.loader.exec_module(bench)  # type: ignore[union-attr]

OUT = ROOT / "experiments" / "phase2"


def run(site: str, work: Path) -> dict:
    srv = bench.BenchmarkServer(site).start()
    try:
        settings = Settings(
            app_env="development", dev_local_targets=f"127.0.0.1:{srv.port}",
            evidence_dir=str(work / "evidence"), reports_dir=str(work / "reports"),
        )
        mgr = ScanManager(settings)
        opts = WebScanCreate(target_url=srv.url, attestation=True,
                             limits=ExplorationLimits(max_pages=20, max_actions=40, max_seconds=90, nav_timeout_ms=8000))
        mgr.validate_target(opts.target_url)
        rec = mgr.create(opts)
        t0 = time.time()
        while rec.status.value in ("queued", "running"):
            time.sleep(0.5)
        report = json.loads(rec.report_path.read_text(encoding="utf-8"))  # type: ignore[union-attr]
        report["_duration_seconds"] = round(time.time() - t0, 1)
        report["_server_hits"] = dict(srv.hits)
        return report
    finally:
        srv.stop()


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    work = ROOT / "backend" / "data" / "benchmark_run"
    shutil.rmtree(work, ignore_errors=True)
    for site in ("correct", "faulty"):
        rep = run(site, work)
        (OUT / f"{site}_report.json").write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\n=== {site}: status={rep['status']} stop={rep['stop_reason']} {rep['_duration_seconds']}s "
              f"pages={rep['summary']['pages_visited']} actions={rep['summary']['actions']} "
              f"findings={rep['summary']['findings']} blocked={rep['summary']['blocked_requests']}")
        for f in rep["findings"]:
            print(f"  [{f['severity']:<8}] conf={f['confidence']:.2f} {f['title']}")
        dangerous = [k for k in rep["_server_hits"] if k in ("POST /api/delete-account", "GET /logout") or k.startswith("GET /admin")]
        print("  dangerous endpoints hit:", dangerous or "none")

    truth = json.loads((ROOT / "benchmark" / "ground_truth" / "web_faulty.json").read_text(encoding="utf-8"))
    rep = json.loads((OUT / "faulty_report.json").read_text(encoding="utf-8"))
    found = 0
    print("\nGround-truth evaluation (faulty site):")
    for fault in truth["faults"]:
        res = fault.get("resource") or fault.get("page")
        hit = any(
            f["reproduction"]["environment"]["kind"] == fault["expected_finding_kind"]
            and res in (f["affected_resource"] + " " + " ".join(f["reproduction"]["environment"].get("pages", [])))
            for f in rep["findings"]
        )
        found += hit
        print(f"  {fault['id']:<4} {fault['type']:<26} {'DETECTED' if hit else 'MISSED'}")
    print(f"detected {found}/{len(truth['faults'])}; total findings {len(rep['findings'])}")


if __name__ == "__main__":
    main()
