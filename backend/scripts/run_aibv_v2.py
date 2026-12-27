"""AIBV v2 on held-out-3 (37 new cases). Pre-registration: docs/aibv-v2-preregistration.md (written before this was run).

Usage (from backend/):  python scripts/run_aibv_v2.py [--llm gemini|none]
Learning data: the exhaustive traces of dev + held-out-1 + held-out-2 (experiments/phase9b/rep1/traces.json). Held-out-3 is never
used for learning. Output: experiments/phase9c/rep1/results.json (+ learned_cells.json).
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
from app.research.aibv.learn import fit_cells  # noqa: E402
from app.research.aibv.llm_direct import make_client  # noqa: E402
from app.research.aibv.matrix import TEST_IDS  # noqa: E402
from app.research.aibv.tools import default_tools  # noqa: E402

OUT = B.ROOT / "experiments" / "phase9c"
TRAIN = B.ROOT / "experiments" / "phase9b" / "rep1" / "traces.json"


def training_observations() -> list[tuple[str, str, str]]:
    traces = json.loads(TRAIN.read_text(encoding="utf-8"))
    assert not any(k.startswith("P9C-") or k.startswith("p9-web4") for k in traces), "held-out-3 must not be in the training data"
    return [(v["truth"], s["selected"], s["outcome"]) for v in traces.values() for s in v["results"]["exhaustive"]["trace"]]


def make_methods(cells, lik97):
    def methods(cost: CostModel, cache: dict, llm_client, _unused):
        cfg = EngineConfig()
        tools = default_tools()

        def eng(strategy, cells_=None, **kw):
            return AIBVEngine(tools, cost, EngineConfig(**{**cfg.__dict__, **kw}), strategy, outcome_cache=cache, cells=cells_)

        eg = lambda name: AIBVExpectedGainStrategy(name)  # noqa: E731
        runs = [
            ("exhaustive", lambda: eng(ExhaustiveStrategy(), max_tests=20, require_confirmation=False)),
            ("aibv", lambda: eng(AIBVStrategy("guaranteed"))),
            ("aibv_v2", lambda: eng(eg("aibv_v2"), cells, gain_mode="expected", deterministic_once=True)),
            ("v2_no_learn", lambda: eng(eg("v2_no_learn"), None, gain_mode="expected", deterministic_once=True)),
            ("v2_learn_only", lambda: eng(AIBVStrategy("guaranteed"), cells, deterministic_once=True)),
            ("fixed_order", lambda: eng(FixedOrderStrategy(), require_confirmation=False)),
            ("infogain_uniform", lambda: InfoGainEngine(tools, cost, cfg, Likelihood(), "infogain_uniform", cache)),
            ("infogain_calibrated", lambda: InfoGainEngine(tools, cost, cfg, lik97, "infogain_calibrated", cache)),
        ]
        for s in P.RANDOM_SEEDS:
            runs.append((f"random(seed={s})", lambda s=s: eng(RandomStrategy(s), require_confirmation=False)))
        runs.append(("replay_only", lambda: ReplayOnlyValidator(cost=cost.cost("independent_replay"), cache=cache)))
        if llm_client is not None:
            runs.append(("direct_llm", lambda: DirectLLMValidator(llm_client, render=P.neutral_render)))
        return runs

    return methods


async def main_async(llm: str) -> None:
    if not DEFAULT_FILE.exists():
        raise SystemExit("run scripts/calibrate_aibv_costs.py first")
    shutil.rmtree(OUT, ignore_errors=True)
    outdir = OUT / "rep1"
    outdir.mkdir(parents=True, exist_ok=True)
    obs = training_observations()
    cells, report = fit_cells(obs)
    (outdir / "learned_cells.json").write_text(json.dumps({"n_training_observations": len(obs), **report}, indent=1), encoding="utf-8")
    lik97 = P.fit_likelihood(obs)
    client, model_name = None, ""
    if llm == "gemini":
        settings = Settings(llm_provider="gemini")
        model_name = settings.gemini_model
        client = make_client(build_provider(settings), model_name, P.OUT / "direct_llm_answers.json")
    work = B.ROOT / "backend" / "data" / "phase9c"
    shutil.rmtree(work, ignore_errors=True)
    cost = CostModel.load(TEST_IDS)
    truth = json.loads((B.ROOT / "benchmark" / "ground_truth" / "aibv_phase9c_cases.json").read_text(encoding="utf-8"))
    rows: list[dict] = []
    traces: dict = {}
    env = P.HeldoutEnv(work, ("web4", "api4", "comp4"))
    try:
        cases = P.build_heldout(env, truth, "heldout3")
        await P.run_cases(cases, env.mgr, cost, {}, client, None, rows, traces, True, make_methods(cells, lik97))
    finally:
        env.stop()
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
