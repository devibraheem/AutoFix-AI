"""Dataset construction check for held-out-4: do the real A1 scans report exactly the findings the ground truth lists?
No validator is run here. Usage (from backend/): python scripts/check_aibv_phase9d_dataset.py"""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aibv_bench as B  # noqa: E402
import run_aibv_phase9 as P  # noqa: E402

work = B.ROOT / "backend" / "data" / "phase9d_check"
shutil.rmtree(work, ignore_errors=True)
truth = json.loads((B.ROOT / "benchmark" / "ground_truth" / "aibv_phase9d_cases.json").read_text(encoding="utf-8"))
env = P.HeldoutEnv(work, ("web5", "api5", "comp5"))
try:
    cases = P.build_heldout(env, truth, "heldout4")
    print("OK", len(cases), "cases built")
except AssertionError as exc:
    print("MISMATCH:", exc)
finally:
    env.stop()
