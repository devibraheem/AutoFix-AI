"""Phase 9b: approved AIBV vs three EXPERIMENTAL variants on held-out-2 (37 new cases), plus dev and held-out-1 (descriptive).

Usage (from backend/):  python scripts/run_aibv_phase9b.py [--llm gemini|none]
Pre-registration: docs/phase9b-preregistration.md (written before this was run). Output: experiments/phase9b/rep1/results.json
The approved AIBV (`aibv`) is unchanged; variants are `aibv_eg`, `aibv_lt`, `aibv_eg_lt`.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import json
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aibv_bench as B  # noqa: E402
import run_aibv_phase9 as P  # noqa: E402
from app.config.settings import Settings  # noqa: E402
from app.llm import build_provider  # noqa: E402
from app.research.aibv.baselines import DirectLLMValidator, ReplayOnlyValidator  # noqa: E402
from app.research.aibv.cost import DEFAULT_FILE, CostModel  # noqa: E402
from app.research.aibv.engine import (  # noqa: E402
    AIBVEngine,
    AIBVExpectedGainStrategy,
    AIBVStrategy,
    EngineConfig,
    ExhaustiveStrategy,
    FixedOrderStrategy,
    RandomStrategy,
)
from app.research.aibv.infogain import InfoGainEngine, Likelihood  # noqa: E402
from app.research.aibv.llm_direct import make_client  # noqa: E402
from app.research.aibv.matrix import TEST_IDS  # noqa: E402
from app.research.aibv.tools import default_tools  # noqa: E402

OUT = B.ROOT / "experiments" / "phase9b"


def methods(cost: CostModel, cache: dict, llm_client, likelihood_cal: Likelihood | None):
    cfg = EngineConfig()
    tools = default_tools()

    def eng(strategy, **kw):
        return AIBVEngine(tools, cost, EngineConfig(**{**cfg.__dict__, **kw}), strategy, outcome_cache=cache)

    runs = [
        ("exhaustive", lambda: eng(ExhaustiveStrategy(), max_tests=20, require_confirmation=False)),
        ("aibv", lambda: eng(AIBVStrategy("guaranteed"))),
        ("aibv_eg", lambda: eng(AIBVExpectedGainStrategy("aibv_eg"), gain_mode="expected")),
        ("aibv_lt", lambda: eng(AIBVStrategy("guaranteed"), final_cheap_test=True)),
        ("aibv_eg_lt", lambda: eng(AIBVExpectedGainStrategy("aibv_eg_lt"), gain_mode="expected", final_cheap_test=True)),
        ("fixed_order", lambda: eng(FixedOrderStrategy(), require_confirmation=False)),
        ("infogain_uniform", lambda: InfoGainEngine(tools, cost, cfg, Likelihood(), "infogain_uniform", cache)),
    ]
    if likelihood_cal is not None:
        runs.append(("infogain_calibrated", lambda: InfoGainEngine(tools, cost, cfg, likelihood_cal, "infogain_calibrated", cache)))
    for s in P.RANDOM_SEEDS:
        runs.append((f"random(seed={s})", lambda s=s: eng(RandomStrategy(s), require_confirmation=False)))
    runs.append(("replay_only", lambda: ReplayOnlyValidator(cost=cost.cost("independent_replay"), cache=cache)))
    if llm_client is not None:
        runs.append(("direct_llm", lambda: DirectLLMValidator(llm_client, render=P.neutral_render)))
    return runs


async def main_async(llm: str) -> None:
    if not DEFAULT_FILE.exists():
        raise SystemExit("run scripts/calibrate_aibv_costs.py first")
    shutil.rmtree(OUT, ignore_errors=True)
    outdir = OUT / "rep1"
    outdir.mkdir(parents=True, exist_ok=True)
    client, model_name = None, ""
    if llm == "gemini":
        settings = Settings(llm_provider="gemini")
        model_name = settings.gemini_model
        client = make_client(build_provider(settings), model_name, P.OUT / "direct_llm_answers.json")  # shares the Phase 9 answer cache
    work = B.ROOT / "backend" / "data" / "phase9b"
    shutil.rmtree(work, ignore_errors=True)
    cost = CostModel.load(TEST_IDS)
    truth_faulty, truth_aibv = B.load_truth()
    truth9 = json.loads((B.ROOT / "benchmark" / "ground_truth" / "aibv_phase9_cases.json").read_text(encoding="utf-8"))
    truth9b = json.loads((B.ROOT / "benchmark" / "ground_truth" / "aibv_phase9b_cases.json").read_text(encoding="utf-8"))
    rows: list[dict] = []
    traces: dict = {}
    cache: dict = {}
    dev_env = P.B.Env(work / "dev")
    try:
        print("DEV (22)")
        dev_cases = P.R.build_cases(dev_env, truth_faulty, truth_aibv)
        labels = P.R.evaluate(dev_cases, truth_faulty, truth_aibv)
        for c in dev_cases:
            c["split"], c["label"], c["surface"] = "dev", labels[c["id"]], "website"
            if c["group"] == "real_faulty_site":
                kind, path = P._key(c["finding"])
                c["id"] = f"dev-faulty-{kind}-{path.strip('/').replace('/', '_')}"
        obs = await P.run_cases(dev_cases, dev_env.mgr, cost, cache, client, None, rows, traces, True, methods)
    finally:
        dev_env.stop()
    likelihood = P.fit_likelihood(obs)
    env1 = P.HeldoutEnv(work / "ho1")
    try:
        print("HELD-OUT-1 (38, descriptive: variants were motivated by it)")
        await P.run_cases(P.build_heldout(env1, truth9, "heldout"), env1.mgr, cost, cache, client, likelihood, rows, traces, True, methods)
    finally:
        env1.stop()
    env2 = P.HeldoutEnv(work / "ho2", ("web3", "api3", "comp3"))
    try:
        print("HELD-OUT-2 (37, primary)")
        await P.run_cases(P.build_heldout(env2, truth9b, "heldout2"), env2.mgr, cost, cache, client, likelihood, rows, traces, True, methods)
    finally:
        env2.stop()
    res = {"rep": 1, "generated_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"), "cost_source": cost.source,
           "costs": cost.as_dict(), "direct_llm_model": model_name or None, "n_cases": len({r["case"] for r in rows}), "rows": rows}
    (outdir / "results.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    (outdir / "traces.json").write_text(json.dumps(traces, indent=1, default=str), encoding="utf-8")
    errs = [r for r in rows if r["decision"] == "ERROR"]
    print(f"done: {res['n_cases']} cases, {len(rows)} rows, {len(errs)} errors")
    for e in errs[:5]:
        print("  ERROR", e["case"], e["variant"], e.get("error"))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--llm", default="gemini", choices=["gemini", "none"])
    asyncio.run(main_async(ap.parse_args().llm))
