"""Run AIBV (A5) and the baselines on real findings from real A1 scans + injected agent-mistake claims.

Usage (from backend/):  python scripts/run_aibv_benchmark.py
Output: experiments/phase3/results.json, experiments/phase3/traces/<case>.json, printed summary.

Procedure honesty notes
* Real findings come from real scans of the local benchmark sites. Agent-mistake and out-of-scope cases are
  INJECTED claims (documented in benchmark/ground_truth/aibv_cases.json); outage is induced on a real server.
* Tool outcomes are cached per (finding, test, attempt) so all strategies see the same evidence; durations are
  those of the real first execution.
* Ground truth is read only in `evaluate()`.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import platform
import shutil
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aibv_bench as B  # noqa: E402

from app.research.aibv.baselines import ReplayOnlyValidator  # noqa: E402
from app.research.aibv.cost import DEFAULT_FILE, CostModel  # noqa: E402
from app.research.aibv.engine import (  # noqa: E402
    AIBVEngine,
    AIBVStrategy,
    EngineConfig,
    ExhaustiveStrategy,
    FixedOrderStrategy,
    RandomStrategy,
)
from app.research.aibv.matrix import TEST_IDS  # noqa: E402
from app.research.aibv.tools import default_tools  # noqa: E402
from app.research.aibv.types import Expectations, ValidationContext  # noqa: E402
from app.schemas import Finding  # noqa: E402

OUT = B.ROOT / "experiments" / "phase3"
RANDOM_SEEDS = (0, 1, 2)


def build_cases(env: B.Env, truth_faulty: dict, truth_aibv: dict) -> list[dict]:
    """Return cases: {id, group, finding, report, origin, expectations, outage_server}. No labels here."""
    cases: list[dict] = []
    fo = f"http://127.0.0.1:{env.faulty.port}"
    vo = f"http://127.0.0.1:{env.validation.port}"
    frep = env.scan(env.faulty.url)
    ffind = B.findings_of(frep)
    for f in ffind:
        cases.append(dict(id=f"real-faulty-{f.finding_id[:8]}", group="real_faulty_site", finding=f, report=frep,
                          origin=fo, expectations=Expectations(), outage=None))
    vrep = env.scan(env.validation.url)
    for f in B.findings_of(vrep):
        path = f.reproduction.environment["signature"]["resource_url"].split(vo)[-1]
        exp = Expectations(expected_statuses={"/legacy": [404]}) if path == "/legacy" else Expectations()
        cases.append(dict(id=f"real-validation-{path.strip('/').replace('/', '_')}", group="real_validation_site", finding=f,
                          report=vrep, origin=vo, expectations=exp, outage=None))
    faults = {x["id"]: B.match_fault(x, ffind) for x in truth_faulty["faults"]}
    for spec in truth_aibv["injected_agent_mistakes"]:
        base = faults[spec["base"]]
        assert base is not None, f"base fault {spec['base']} not detected by A1"
        cases.append(dict(id=spec["id"], group="injected_agent_mistake", finding=B.mutate(base, spec, fo, spec["id"]),
                          report=frep, origin=fo, expectations=Expectations(), outage=None))
    ob = truth_aibv["outage_during_validation"]
    outage_finding = faults[ob["base"]].model_copy(update={"finding_id": "outage-" + faults[ob["base"]].finding_id})
    cases.append(dict(id="outage-during-validation", group="outage", finding=outage_finding, report=frep, origin=fo,
                      expectations=Expectations(), outage=env.faulty))
    for spec in truth_aibv["out_of_scope"]:
        cases.append(dict(id=spec["id"], group="out_of_scope", finding=B.out_of_scope(frep["scan_id"], spec, fo),
                          report=frep, origin=fo, expectations=Expectations(), outage=None))
    return cases


def evaluate(cases: list[dict], truth_faulty: dict, truth_aibv: dict) -> dict[str, str]:
    """case id -> ground-truth label (reads ground truth; used only after all validation has finished)."""
    labels: dict[str, str] = {}
    ffind = [c["finding"] for c in cases if c["group"] == "real_faulty_site"]
    matched = {m.finding_id for x in truth_faulty["faults"] if (m := B.match_fault(x, ffind))}
    for c in cases:
        f: Finding = c["finding"]
        g = c["group"]
        if g == "real_faulty_site":
            labels[c["id"]] = "confirmed_defect" if f.finding_id in matched else "unlabeled_false_positive"
        elif g == "real_validation_site":
            path = f.reproduction.environment["signature"]["resource_url"]
            for item in truth_aibv["real_findings"]["validation_site"]:
                if path.endswith(item["match_resource"]) and f.reproduction.environment["kind"] == item["kind"]:
                    labels[c["id"]] = item["label"]
            labels.setdefault(c["id"], "unlabeled")
        elif g == "injected_agent_mistake":
            labels[c["id"]] = next(s["label"] for s in truth_aibv["injected_agent_mistakes"] if s["id"] == c["id"])
        elif g == "outage":
            labels[c["id"]] = truth_aibv["outage_during_validation"]["label"]
        else:
            labels[c["id"]] = next(s["label"] for s in truth_aibv["out_of_scope"] if s["id"] == c["id"])
    return labels


def make_runs(cost: CostModel, cache: dict):
    cfg = EngineConfig()
    tools = default_tools()

    def eng(strategy, **cfg_kw):
        return AIBVEngine(tools, cost, EngineConfig(**{**cfg.__dict__, **cfg_kw}), strategy, outcome_cache=cache)

    runs = [("exhaustive", lambda: eng(ExhaustiveStrategy(), max_tests=20, require_confirmation=False)),
            ("aibv", lambda: eng(AIBVStrategy("guaranteed"))),
            ("aibv_no_confirmation", lambda: eng(AIBVStrategy("guaranteed"), require_confirmation=False)),
            ("aibv_possible_gain", lambda: eng(AIBVStrategy("possible"), gain_mode="possible", require_confirmation=True)),
            ("fixed_order", lambda: eng(FixedOrderStrategy(), require_confirmation=False))]
    for s in RANDOM_SEEDS:
        runs.append((f"random(seed={s})", lambda s=s: eng(RandomStrategy(s), require_confirmation=False)))
    return runs


async def main_async() -> None:
    if not DEFAULT_FILE.exists():
        raise SystemExit("run scripts/calibrate_aibv_costs.py first (costs must come from real measurements)")
    work = B.ROOT / "backend" / "data" / "aibv_run"
    shutil.rmtree(work, ignore_errors=True)
    shutil.rmtree(OUT, ignore_errors=True)
    (OUT / "traces").mkdir(parents=True, exist_ok=True)
    truth_faulty, truth_aibv = B.load_truth()  # ground truth is loaded, but only handed to evaluate()/build helpers
    env = B.Env(work)
    cost = CostModel.load(TEST_IDS)
    rows: list[dict] = []
    try:
        cases = build_cases(env, truth_faulty, truth_aibv)
        cache: dict = {}
        for c in cases:
            if c["outage"] is not None:
                c["outage"].set_outage(True)
            try:
                ctx = ValidationContext(c["finding"], c["report"], env.mgr.store, env.mgr.policy(), c["origin"], c["expectations"])
                per_case: dict[str, dict] = {}
                for name, make in make_runs(cost, cache):
                    res = await make().validate(ctx)
                    d = res.to_dict()
                    per_case[name] = d
                    rows.append(dict(case=c["id"], group=c["group"], strategy=name.split("(")[0], variant=name,
                                     decision=res.decision.value, repair_eligible=res.repair_eligible,
                                     tests=res.tests_executed, cost=res.total_cost, seconds=res.total_seconds,
                                     stop=res.stop_reason.split(" (")[0]))
                ro = await ReplayOnlyValidator(cost=cost.cost("independent_replay"), cache=cache).validate(ctx)
                rows.append(dict(case=c["id"], group=c["group"], strategy="replay_only", variant="replay_only",
                                 decision=ro.decision.value, repair_eligible=ro.repair_eligible, tests=ro.tests_executed,
                                 cost=ro.total_cost, seconds=ro.total_seconds, stop=ro.stop_reason))
                per_case["replay_only"] = ro.to_dict()
                (OUT / "traces" / f"{c['id']}.json").write_text(
                    json.dumps({"case": c["id"], "group": c["group"], "finding": json.loads(c["finding"].model_dump_json()),
                                "results": per_case}, indent=2, default=str), encoding="utf-8")
                print(f"{c['id']:<42} aibv={per_case['aibv']['decision']:<20} tests={per_case['aibv']['tests_executed']} "
                      f"eligible={per_case['aibv']['repair_eligible']}")
            finally:
                if c["outage"] is not None:
                    c["outage"].set_outage(False)
        labels = evaluate(cases, truth_faulty, truth_aibv)
    finally:
        env.stop()

    for r in rows:
        r["truth"] = labels[r["case"]]
    summary = summarize(rows)
    results = {
        "generated_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "environment": {"python": sys.version.split()[0], "platform": platform.platform()},
        "cost_source": cost.source, "costs": cost.as_dict(), "n_cases": len(cases),
        "truth_distribution": dict(Counter(labels.values())), "summary": summary, "rows": rows,
        "direct_llm": "not run: interface only, no model configured",
        "caveats": [
            "n is small (hand-built benchmark); numbers are descriptive, not evidence of general performance",
            "agent-mistake / out-of-scope cases are injected claims; outage is induced on a real server",
            "single run; the random baseline uses seeds 0-2; no statistical testing",
        ],
    }
    (OUT / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    print_summary(results)


def summarize(rows: list[dict]) -> dict[str, dict]:
    by = defaultdict(list)
    for r in rows:
        by[r["strategy"]].append(r)
    out = {}
    for s, rs in by.items():
        n = len(rs)
        definite = [r for r in rs if r["truth"] in ("confirmed_defect", "agent_mistake", "environment_failure", "expected_behavior")]
        correct = sum(r["decision"] == r["truth"] for r in definite)
        out[s] = {
            "runs": n,
            "exact_label_accuracy": f"{correct}/{len(definite)}",
            "uncertain": sum(r["decision"] == "uncertain" for r in rs),
            "wrong_definite_label": sum(r["decision"] not in ("uncertain", r["truth"]) for r in definite),
            "false_confirmations": sum(r["decision"] == "confirmed_defect" and r["truth"] != "confirmed_defect" for r in rs),
            "unsafe_repair_approvals": sum(r["repair_eligible"] and r["truth"] != "confirmed_defect" for r in rs),
            "defects_approved_for_repair": f"{sum(r['repair_eligible'] and r['truth'] == 'confirmed_defect' for r in rs)}/"
                                           f"{sum(r['truth'] == 'confirmed_defect' for r in rs)}",
            "mean_tests": round(sum(r["tests"] for r in rs) / n, 2),
            "mean_cost_normalised": round(sum(r["cost"] for r in rs) / n, 2),
            "mean_seconds": round(sum(r["seconds"] for r in rs) / n, 2),
        }
    return out


def print_summary(res: dict) -> None:
    print("\n=== summary (descriptive; small hand-built benchmark) ===")
    print(f"cases={res['n_cases']} truth={res['truth_distribution']} cost_source={res['cost_source']}")
    hdr = ["strategy", "acc", "uncert", "wrong", "falseConf", "unsafeRepair", "defect->repair", "tests", "cost", "sec"]
    print(" | ".join(f"{h:<14}" for h in hdr))
    for s, m in res["summary"].items():
        print(" | ".join(f"{str(v):<14}" for v in (s, m["exact_label_accuracy"], m["uncertain"], m["wrong_definite_label"],
                                                  m["false_confirmations"], m["unsafe_repair_approvals"],
                                                  m["defects_approved_for_repair"], m["mean_tests"],
                                                  m["mean_cost_normalised"], m["mean_seconds"])))


if __name__ == "__main__":
    asyncio.run(main_async())
