"""AIBV v3 on held-out-4 (37 new cases). Pre-registration: docs/aibv-v3-preregistration.md (written before this was run).

Usage (from backend/):  python scripts/run_aibv_v3.py
Learning data for v3_full: exhaustive traces of dev + held-out-1 + held-out-2 (phase9b) and held-out-3 (phase9c). Held-out-4 is never used
for learning. Output: experiments/phase9d/rep1/{results,traces,learned_cells}.json
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aibv_bench as B  # noqa: E402
import run_aibv_phase9 as P  # noqa: E402

from app.research.aibv.baselines import ReplayOnlyValidator  # noqa: E402
from app.research.aibv.engine import (  # noqa: E402
    AIBVEngine,
    AIBVExpectedGainStrategy,
    AIBVStrategy,
    EngineConfig,
    FixedOrderStrategy,
    RandomStrategy,
)
from app.research.aibv.learn import fit_cells  # noqa: E402
from app.research.aibv.repeated import (  # noqa: E402
    exhaustive_ext,
    extended_cells,
    extended_cost_model,
    extended_tools,
    fixed_order_ext,
)
from app.research.aibv.tools import default_tools  # noqa: E402
from app.research.aibv.types import ValidationContext  # noqa: E402

OUT = B.ROOT / "experiments" / "phase9d"
TRAIN = [B.ROOT / "experiments" / "phase9b" / "rep1" / "traces.json", B.ROOT / "experiments" / "phase9c" / "rep1" / "traces.json"]
KEEP_TRACES = {"aibv", "exhaustive_ext", "fixed_order_ext", "v3_min", "v3_nolearn", "v3_full"}


def training_observations() -> list[tuple[str, str, str]]:
    obs: list[tuple[str, str, str]] = []
    for path in TRAIN:
        traces = json.loads(path.read_text(encoding="utf-8"))
        assert not any("P9D-" in k or "web5" in k or "api5" in k or "comp5" in k for k in traces), "held-out-4 must not be training data"
        obs += [(v["truth"], s["selected"], s["outcome"]) for v in traces.values() for s in v["results"]["exhaustive"]["trace"]]
    return obs


def make_methods(learned):
    def methods(cost, cache, _llm, _lik):
        base_tools, ext_tools = default_tools(), extended_tools()
        hand_ext, learned_ext = extended_cells(), extended_cells(learned)

        def eng(tools, strategy, cells=None, **kw):
            return AIBVEngine(tools, cost, EngineConfig(**kw), strategy, outcome_cache=cache, cells=cells)

        eg = AIBVExpectedGainStrategy
        runs = [
            ("exhaustive_ext", lambda: eng(ext_tools, exhaustive_ext(), hand_ext, max_tests=20, require_confirmation=False)),
            ("aibv", lambda: eng(base_tools, AIBVStrategy("guaranteed"))),
            ("fixed_order", lambda: eng(base_tools, FixedOrderStrategy(), require_confirmation=False)),
            ("fixed_order_ext", lambda: eng(ext_tools, fixed_order_ext(), hand_ext, max_tests=8, require_confirmation=False)),
            ("v3_min", lambda: eng(ext_tools, AIBVStrategy("guaranteed"), hand_ext, max_tests=8)),
            ("v3_nolearn", lambda: eng(ext_tools, eg("v3_nolearn"), hand_ext, max_tests=8, gain_mode="expected", deterministic_once=True)),
            ("v3_full", lambda: eng(ext_tools, eg("v3_full"), learned_ext, max_tests=8, gain_mode="expected", deterministic_once=True)),
        ]
        for s in P.RANDOM_SEEDS:
            runs.append((f"random_ext(seed={s})", lambda s=s: eng(ext_tools, RandomStrategy(s), hand_ext, max_tests=8, require_confirmation=False)))
        runs.append(("replay_only", lambda: ReplayOnlyValidator(cost=cost.cost("independent_replay"), cache=cache)))
        return runs

    return methods


async def run_cases(cases, mgr, cost, cache, methods_fn, rows, traces):
    store, policy = mgr.store, mgr.policy()
    for c in cases:
        if c["outage"] is not None:
            c["outage"].set_outage(True)
        try:
            ctx = ValidationContext(c["finding"], c["report"], store, policy, c["origin"], c["expectations"])
            kept: dict[str, dict] = {}
            for name, make in methods_fn(cost, cache, None, None):
                base = dict(case=c["id"], group=c["group"], split=c["split"], surface=c["surface"], truth=c["label"], strategy=name.split("(")[0], variant=name)
                try:
                    res = await make().validate(ctx)
                except Exception as exc:  # noqa: BLE001 - a failing method is recorded, never hidden
                    rows.append({**base, "decision": "ERROR", "error": f"{type(exc).__name__}: {str(exc)[:160]}", "repair_eligible": False, "tests": 0, "cost": 0.0, "seconds": 0.0, "stop": "error"})
                    continue
                rows.append({**base, "decision": res.decision.value, "repair_eligible": res.repair_eligible, "tests": res.tests_executed,
                             "cost": res.total_cost, "seconds": res.total_seconds, "stop": res.stop_reason.split(" (")[0]})
                if name in KEEP_TRACES:
                    kept[name] = res.to_dict()
            traces[c["id"]] = {"split": c["split"], "group": c["group"], "truth": c["label"], "finding": json.loads(c["finding"].model_dump_json()), "results": kept}
            print(f"  {c['id']:<44} truth={c['label']:<20} fixed_ext={kept.get('fixed_order_ext', {}).get('decision', '?'):<20} v3_full={kept.get('v3_full', {}).get('decision', '?')}")
        finally:
            if c["outage"] is not None:
                c["outage"].set_outage(False)


async def main_async() -> None:
    shutil.rmtree(OUT, ignore_errors=True)
    outdir = OUT / "rep1"
    outdir.mkdir(parents=True, exist_ok=True)
    obs = training_observations()
    learned, report = fit_cells(obs)
    (outdir / "learned_cells.json").write_text(json.dumps({"n_training_observations": len(obs), **report}, indent=1), encoding="utf-8")
    work = B.ROOT / "backend" / "data" / "phase9d"
    shutil.rmtree(work, ignore_errors=True)
    cost = extended_cost_model()
    truth = json.loads((B.ROOT / "benchmark" / "ground_truth" / "aibv_phase9d_cases.json").read_text(encoding="utf-8"))
    rows: list[dict] = []
    traces: dict = {}
    env = P.HeldoutEnv(work, ("web5", "api5", "comp5"))
    try:
        cases = P.build_heldout(env, truth, "heldout4")
        await run_cases(cases, env.mgr, cost, {}, make_methods(learned), rows, traces)
    finally:
        env.stop()
    res = {"rep": 1, "generated_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"), "cost_source": cost.source,
           "costs": cost.as_dict(), "n_cases": len({r["case"] for r in rows}), "rows": rows}
    (outdir / "results.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    (outdir / "traces.json").write_text(json.dumps(traces, indent=1, default=str), encoding="utf-8")
    errs = [r for r in rows if r["decision"] == "ERROR"]
    print(f"done: {res['n_cases']} cases, {len(rows)} rows, {len(errs)} errors")
    for e in errs[:8]:
        print("  ERROR", e["case"], e["variant"], e.get("error"))


if __name__ == "__main__":
    asyncio.run(main_async())
