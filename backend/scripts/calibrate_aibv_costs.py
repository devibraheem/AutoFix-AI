"""Measure real wall-clock cost of every AIBV diagnostic test and write cost_calibration.json.

Each test is executed >= 3 times on real findings produced by a real A1 scan of the faulty benchmark site.
Usage (from backend/):  python scripts/calibrate_aibv_costs.py
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import platform
import shutil
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aibv_bench as B  # noqa: E402

from app.research.aibv.cost import DEFAULT_FILE, CostModel  # noqa: E402
from app.research.aibv.matrix import TEST_IDS  # noqa: E402
from app.research.aibv.tools import default_tools  # noqa: E402
from app.research.aibv.types import Expectations, ValidationContext  # noqa: E402

REPS = 3


async def measure() -> dict[str, list[float]]:
    work = B.ROOT / "backend" / "data" / "calibration_run"
    shutil.rmtree(work, ignore_errors=True)
    env = B.Env(work)
    try:
        report = env.scan(env.faulty.url)
        findings = B.findings_of(report)
        truth, _ = B.load_truth()
        by_id = {f["id"]: B.match_fault(f, findings) for f in truth["faults"]}
        sample_ids = ["F1", "F3", "F8", "F6", "F5"]
        chosen = [by_id[i] for i in sample_ids if by_id.get(i)]
        assert len(chosen) >= 4, "calibration needs real findings"
        origin = f"http://127.0.0.1:{env.faulty.port}"
        tools = default_tools()
        samples: dict[str, list[float]] = {t: [] for t in TEST_IDS}
        for f in chosen:
            path = (f.reproduction.environment["signature"]["resource_url"] or "").split(origin)[-1]
            exp = Expectations(expected_statuses={path: [404]}, allowed_console_substrings=["allowed-sample"])
            ctx = ValidationContext(f, report, env.mgr.store, env.mgr.policy(), origin, exp)
            for tid, tool in tools.items():
                if tool.feasible(ctx) is None:
                    continue
                for _ in range(REPS):
                    t0 = time.monotonic()
                    await tool.run(ctx)
                    samples[tid].append(time.monotonic() - t0)
        return samples
    finally:
        env.stop()


def chromium_version() -> str:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        b = p.chromium.launch()
        v = b.version
        b.close()
    return v


def main() -> None:
    samples = asyncio.run(measure())
    missing = [t for t, v in samples.items() if len(v) < 3]
    if missing:
        raise SystemExit(f"not enough real samples for: {missing}")
    model = CostModel.from_samples(samples, "calibrating")
    out = {
        "measured_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "normalisation": "C(t) = (median_t + 0.05 s) / (min_u median_u + 0.05 s); see app/research/aibv/cost.py",
        "provenance": {
            "python": sys.version.split()[0], "platform": platform.platform(), "chromium": chromium_version(),
            "workload": f"{REPS} repetitions per applicable real finding of an A1 scan of the faulty benchmark site",
        },
        "tests": {
            t: {"samples_seconds": [round(x, 4) for x in v], "normalised_cost": round(model.cost(t), 4)}
            for t, v in sorted(samples.items())
        },
    }
    DEFAULT_FILE.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"wrote {DEFAULT_FILE}")
    for t, v in out["tests"].items():
        print(f"  {t:<28} n={len(v['samples_seconds']):<3} median={sorted(v['samples_seconds'])[len(v['samples_seconds'])//2]:.3f}s  C={v['normalised_cost']}")


if __name__ == "__main__":
    main()
