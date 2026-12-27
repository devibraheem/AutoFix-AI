"""Phase 6C demo: run the A4 performance agent (REAL Lighthouse) against the local benchmark sites and evaluate against the seeded ground truth.

  python scripts/run_perf_demo.py --profile both --runs 3        # slow + optimized control, mobile profile
  python scripts/run_perf_demo.py --profile blank                # a page Lighthouse cannot measure -> metrics reported unavailable
  python scripts/run_perf_demo.py --profile slow --runs 3 --explain gemini   # BLOCKED without GEMINI_API_KEY

Outputs (experiments/phase6c/): performance_report_<name>.json (normalized report), lighthouse_raw_<name>_run1.json (the reduced raw Lighthouse output of the first
run), evaluation_*.json. Same-author benchmark: it shows detection of faults the sites were built to contain, not general accuracy.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "benchmark" / "perf"))

from server import PerfBenchmarkServer  # noqa: E402

from app.config.settings import Settings  # noqa: E402
from app.evidence.store import EvidenceStore  # noqa: E402
from app.perf.engine import PerfEngine, reset_perf_quota  # noqa: E402
from app.perf.models import PerfRequest  # noqa: E402
from app.security.target_guard import TargetPolicy  # noqa: E402

OUT = ROOT / "experiments" / "phase6c"
TRUTH = json.loads((ROOT / "benchmark" / "ground_truth" / "perf_faults.json").read_text(encoding="utf-8"))


def evaluate(profile: str, rep: dict) -> dict:
    found = {}
    for f in rep["findings"]:
        p = f["reproduction"]["environment"]["performance"]
        found.setdefault(p["wtype"], p["classification"])
    ev: dict = {"profile": profile, "status": rep["status"], "successful_runs": rep["summary"]["successful_runs"], "note": "same-author benchmark: not a measure of general accuracy"}
    t = TRUTH.get(profile)
    if not t:
        return ev
    exp = {e["wtype"]: e["class"] for e in t.get("expected", [])}
    ev["expected"] = len(exp)
    ev["expected_found_with_class"] = sorted(w for w, c in exp.items() if found.get(w) == c)
    ev["expected_missing_or_other_class"] = sorted((w, found.get(w)) for w, c in exp.items() if found.get(w) != c)
    ev["unexpected_reported"] = sorted(w for w in found if w not in exp and w not in {x["wtype"] for x in t.get("tolerated", [])})
    ev["tolerated_reported"] = sorted(w for w in found if w in {x["wtype"] for x in t.get("tolerated", [])})
    return ev


def _provider(explain: str):  # noqa: ANN202
    if explain != "gemini":
        return None
    from app.llm import LLMNotConfigured, build_provider

    try:
        return build_provider(Settings(llm_provider="gemini"))
    except LLMNotConfigured:
        return None


async def run_one(profile: str, runs: int, form_factor: str, explain: str) -> tuple[dict, Path | None]:
    srv_profile = "slow" if profile in ("blank", "hang") else profile
    srv = PerfBenchmarkServer(0, srv_profile).start()
    tmp = Path(tempfile.mkdtemp(prefix="autofix-perfdemo-"))
    try:
        s = Settings(evidence_dir=str(tmp / "ev"), reports_dir=str(tmp / "rep"))
        policy = TargetPolicy(dev_local_targets=frozenset({f"127.0.0.1:{srv.port}"}), allow_dev_local=True)
        eng = PerfEngine(s, policy=policy, store=EvidenceStore(tmp / "ev"), provider=_provider(explain))
        path = {"blank": "/blank", "hang": "/hang"}.get(profile, "/")
        reset_perf_quota()
        req = PerfRequest(target_url=srv.url + path, attestation=True, runs=runs, form_factor=form_factor, use_llm=explain != "none",
                          run_timeout_seconds=40 if profile == "hang" else 150)
        rep = await eng.run(req)
        rep["benchmark_server_hits"] = dict(srv.hits)
        first = next((e for e in EvidenceStore(tmp / "ev").list(rep["scan_id"]) if e.metadata.get("role") == "lighthouse_raw"), None)
        raw = EvidenceStore(tmp / "ev").path_for(rep["scan_id"], first.evidence_id) if first else None
        if raw:
            keep = OUT / f"_tmp_{profile}.json"
            shutil.copyfile(raw, keep)
            return rep, keep
        return rep, None
    finally:
        srv.stop()
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", choices=["slow", "optimized", "both", "blank", "hang"], default="both")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--form-factor", choices=["mobile", "desktop"], default="mobile")
    ap.add_argument("--explain", choices=["none", "gemini"], default="none")
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    if a.explain == "gemini" and _provider("gemini") is None:
        print("Gemini recommendations: BLOCKED - GEMINI_API_KEY / LLM_PROVIDER=gemini not configured; running without it.")
        a.explain = "none"
    evals = []
    for prof in (["slow", "optimized"] if a.profile == "both" else [a.profile]):
        name = f"{prof}_{a.form_factor}" + (f"_{a.explain}" if a.explain != "none" else "")
        rep, raw = asyncio.run(run_one(prof, a.runs, a.form_factor, a.explain))
        (OUT / f"performance_report_{name}.json").write_text(json.dumps(rep, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        if raw:
            shutil.move(str(raw), OUT / f"lighthouse_raw_{name}_run1.json")
        ev = evaluate(prof, rep)
        evals.append(ev)
        print(f"\n=== {name}: status={rep['status']} runs_ok={rep['summary']['successful_runs']} failed={rep['summary']['failed_runs']} unavailable={rep['summary']['metrics_unavailable']}")
        if rep.get("error"):
            print("error:", rep["error"][:300])
        for pg in rep.get("pages", []):
            for m in ("LCP", "CLS", "TBT", "FCP", "TTFB"):
                v = pg["metrics"][m]
                print(f"  {m:<5}", (f"median={v['summary']['median']:<10} runs={v['summary']['values']} cv={v['summary']['cv']} {v['stability']}" if v["available"] else f"UNAVAILABLE: {v['reason'][:90]}"))
            print("  transfer:", pg["resources"]["transfer_bytes"].get("median"), "requests:", pg["resources"]["requests"].get("median"), "cpu benchmark:", pg["cpu_benchmark_index"].get("values"))
        for f in rep["findings"]:
            p = f["reproduction"]["environment"]["performance"]
            print(f"  {p['classification']:<24} {f['severity']:<7} conf={f['confidence']:<4} {f['title'][:100]}")
        print("evaluation:", json.dumps(ev))
    (OUT / f"evaluation_{a.profile}_{a.form_factor}_{a.explain}.json").write_text(json.dumps(evals, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
