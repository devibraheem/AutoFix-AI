"""Phase 9: AIBV vs baselines on the 60-case dataset (22 DEV + 38 HELD-OUT), repeated runs.

Usage (from backend/):
  python scripts/run_aibv_phase9.py --reps 3 [--llm gemini|none]

Design (all of it is documented in docs/phase9-research.md)
* DEV   = the 22 cases of Phase 3 (aibv_cases.json). They were seen while AIBV was developed.
* HELD-OUT = 38 new cases from benchmark/research/server.py (three small sites: website, API, component).
  Real findings come from real A1 scans; agent mistakes are injected claims; outages are induced on a real server.
  Ground truth (aibv_phase9_cases.json) is read ONLY while building/labelling cases and in the later analysis.
* Evidence is shared: every tool result is cached per (finding, test, attempt), so all methods see the same evidence
  (paired comparison). The first method to need a result executes the real tool; `exhaustive` runs first.
* Baselines: fixed_order, random (10 seeds), exhaustive, replay_only, direct_llm (Gemini, B1), infogain_uniform and
  infogain_calibrated (B6; calibrated on DEV traces only, evaluated on HELD-OUT only). AIBV variants: aibv (the
  approved formula), aibv_no_confirmation and aibv_possible_gain (ablations).
* One repetition = fresh servers, fresh real scans, fresh cache. Output: experiments/phase9/rep<k>/results.json
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import importlib.util
import json
import platform
import shutil
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aibv_bench as B  # noqa: E402
import run_aibv_benchmark as R  # noqa: E402

from app.config.settings import Settings  # noqa: E402
from app.llm import build_provider  # noqa: E402
from app.research.aibv.baselines import DirectLLMValidator, ReplayOnlyValidator  # noqa: E402
from app.research.aibv.cost import DEFAULT_FILE, CostModel  # noqa: E402
from app.research.aibv.engine import (  # noqa: E402
    AIBVEngine,
    AIBVStrategy,
    EngineConfig,
    ExhaustiveStrategy,
    FixedOrderStrategy,
    RandomStrategy,
)
from app.research.aibv.infogain import InfoGainEngine, Likelihood  # noqa: E402
from app.research.aibv.llm_direct import make_client  # noqa: E402
from app.research.aibv.matrix import BASE_MATRIX, TEST_IDS  # noqa: E402
from app.research.aibv.model import Cause  # noqa: E402
from app.research.aibv.tools import default_tools  # noqa: E402
from app.research.aibv.types import Expectations, ValidationContext, path_of  # noqa: E402
from app.schemas import Finding  # noqa: E402
from app.schemas.web_scan import ExplorationLimits, WebScanCreate  # noqa: E402
from app.workers.scan_manager import ScanManager  # noqa: E402

ROOT = B.ROOT
OUT = ROOT / "experiments" / "phase9"
RANDOM_SEEDS = tuple(range(10))
TRUTH_TO_CAUSE = {
    "confirmed_defect": Cause.DEFECT,
    "agent_mistake": Cause.AGENT_MISTAKE,
    "environment_failure": Cause.ENV_FAILURE,
    "expected_behavior": Cause.EXPECTED,
}

_spec = importlib.util.spec_from_file_location("research_server", ROOT / "benchmark" / "research" / "server.py")
RS = importlib.util.module_from_spec(_spec)  # type: ignore[arg-type]
_spec.loader.exec_module(RS)  # type: ignore[union-attr]


# ----------------------------------------------------------------------------------------- held-out cases
class HeldoutEnv:
    def __init__(self, work: Path, sites: tuple[str, ...] = ("web", "api", "comp")) -> None:
        self.servers = {k: RS.ResearchServer(k).start() for k in sites}
        settings = Settings(
            app_env="development",
            dev_local_targets=",".join(f"127.0.0.1:{s.port}" for s in self.servers.values()),
            evidence_dir=str(work / "evidence"),
            reports_dir=str(work / "reports"),
        )
        self.mgr = ScanManager(settings)

    def stop(self) -> None:
        for s in self.servers.values():
            s.stop()

    def scan(self, site: str, attempts: int = 2) -> dict:
        for k in range(attempts):
            try:
                return self._scan_once(site)
            except RuntimeError:
                if k == attempts - 1:
                    raise
        raise RuntimeError("unreachable")

    def _scan_once(self, site: str) -> dict:
        import time

        rec = self.mgr.create(
            WebScanCreate(
                target_url=self.servers[site].url,
                attestation=True,
                limits=ExplorationLimits(max_pages=20, max_actions=40, max_seconds=90, nav_timeout_ms=8000),
            )
        )
        while rec.status.value in ("queued", "running"):
            time.sleep(0.4)
        if rec.report_path is None:
            raise RuntimeError(f"scan of site '{site}' ended with status {rec.status.value} and produced no report")
        return json.loads(rec.report_path.read_text(encoding="utf-8"))


def _key(f: Finding) -> tuple[str, str]:
    sig = f.reproduction.environment.get("signature") or {}
    return str(f.reproduction.environment.get("kind")), path_of(sig.get("resource_url") or f.affected_resource)


def build_heldout(env: HeldoutEnv, truth: dict, split: str = "heldout") -> list[dict]:
    """Cases: {id, group, split, surface, finding, report, origin, expectations, outage, label}. The label is attached
    here only so rows can be scored later; it is never passed to a validator."""
    reports = {s: env.scan(s) for s in env.servers}
    found = {s: {_key(f): f for f in B.findings_of(r)} for s, r in reports.items()}
    cases: list[dict] = []
    for item in truth["real_findings"]:
        f = found[item["site"]].get((item["kind"], item["path"]))
        assert f is not None, f"A1 did not report {item['site']} {item['kind']} {item['path']}"
        exp = Expectations()
        if item.get("declared"):
            exp = Expectations(expected_statuses=item["declared"])
        if item.get("allowed_console"):
            exp = Expectations(allowed_console_substrings=item["allowed_console"])
        cases.append(dict(id=f"p9-{item['site']}-{item['kind']}-{item['path'].strip('/').replace('/', '_')}",
                          group="real", split=split, surface=item["surface"], finding=f, report=reports[item["site"]],
                          origin=env.servers[item["site"]].url, expectations=exp, outage=None, label=item["label"]))
    extra_keys = set()
    for s in found:
        extra_keys |= {(s, *k) for k in found[s]}
    labelled = {(i["site"], i["kind"], i["path"]) for i in truth["real_findings"]}
    unlabelled = extra_keys - labelled
    assert not unlabelled, f"A1 reported findings that have no ground truth entry: {sorted(unlabelled)}"
    for spec in truth["injected_agent_mistakes"]:
        base = found[spec["site"]][(spec["base"]["kind"], spec["base"]["path"])]
        origin = env.servers[spec["site"]].url
        cases.append(dict(id=spec["id"], group="injected_agent_mistake", split=split, surface=spec["surface"],
                          finding=B.mutate(base, spec, origin, spec["id"]), report=reports[spec["site"]], origin=origin,
                          expectations=Expectations(), outage=None, label=spec["label"]))
    for spec in truth["outage_during_validation"]:
        base = found[spec["site"]][(spec["base"]["kind"], spec["base"]["path"])]
        f = base.model_copy(update={"finding_id": "outage-" + base.finding_id})
        cases.append(dict(id=spec["id"], group="outage", split=split, surface=spec["surface"], finding=f,
                          report=reports[spec["site"]], origin=env.servers[spec["site"]].url, expectations=Expectations(),
                          outage=env.servers[spec["site"]], label=spec["label"]))
    for spec in truth["out_of_scope"]:
        origin = env.servers[spec["site"]].url
        cases.append(dict(id=spec["id"], group="out_of_scope", split=split, surface=spec["surface"],
                          finding=B.out_of_scope(reports[spec["site"]]["scan_id"], spec, origin),
                          report=reports[spec["site"]], origin=origin, expectations=Expectations(), outage=None,
                          label=spec["label"]))
    return cases


# ----------------------------------------------------------------------------------------- what the LLM baseline sees
def neutral_render(ctx: ValidationContext) -> str:
    """Same fields for every case, real or injected: no ids, no titles, no hint of how the claim came to be."""
    f, sig = ctx.finding, ctx.signature
    rec = {
        "category": f.category.value, "reported_by": f.source_agent.value, "severity": f.severity.value,
        "agent_confidence": f.confidence, "kind": ctx.kind or f.category.value,
        "status": sig.get("status"), "method": sig.get("method"), "resource_type": sig.get("resource_type"),
        "resource_url": sig.get("resource_url") or f.affected_resource, "page_url": sig.get("page_url"),
        "message": sig.get("message"), "agent_clicked": sig.get("trigger"),
    }
    text = json.dumps(rec, indent=1, default=str)
    return text.replace(ctx.scope_origin, "https://site.example")


# ----------------------------------------------------------------------------------------- methods
def methods(cost: CostModel, cache: dict, llm_client, likelihood_cal: Likelihood | None):
    cfg = EngineConfig()
    tools = default_tools()

    def eng(strategy, **kw):
        return AIBVEngine(tools, cost, EngineConfig(**{**cfg.__dict__, **kw}), strategy, outcome_cache=cache)

    runs = [
        ("exhaustive", lambda: eng(ExhaustiveStrategy(), max_tests=20, require_confirmation=False)),
        ("aibv", lambda: eng(AIBVStrategy("guaranteed"))),
        ("aibv_no_confirmation", lambda: eng(AIBVStrategy("guaranteed"), require_confirmation=False)),
        ("aibv_possible_gain", lambda: eng(AIBVStrategy("possible"), gain_mode="possible", require_confirmation=True)),
        ("fixed_order", lambda: eng(FixedOrderStrategy(), require_confirmation=False)),
        ("infogain_uniform", lambda: InfoGainEngine(tools, cost, cfg, Likelihood(), "infogain_uniform", cache)),
    ]
    if likelihood_cal is not None:
        runs.append(("infogain_calibrated", lambda: InfoGainEngine(tools, cost, cfg, likelihood_cal, "infogain_calibrated", cache)))
    for s in RANDOM_SEEDS:
        runs.append((f"random(seed={s})", lambda s=s: eng(RandomStrategy(s), require_confirmation=False)))
    runs.append(("replay_only", lambda: ReplayOnlyValidator(cost=cost.cost("independent_replay"), cache=cache)))
    if llm_client is not None:
        runs.append(("direct_llm", lambda: DirectLLMValidator(llm_client, render=neutral_render)))
    return runs


async def run_cases(cases: list[dict], env_mgr, cost, cache, llm_client, likelihood_cal, rows, traces, keep_traces, method_fn=None):
    store, policy = env_mgr.store, env_mgr.policy()
    exhaustive_outcomes: list[tuple[str, str, str]] = []  # (truth, test, outcome) for calibration
    for c in cases:
        if c["outage"] is not None:
            c["outage"].set_outage(True)
        try:
            ctx = ValidationContext(c["finding"], c["report"], store, policy, c["origin"], c["expectations"])
            per_case: dict[str, dict] = {}
            for name, make in (method_fn or methods)(cost, cache, llm_client, likelihood_cal):
                try:
                    res = await make().validate(ctx)
                except Exception as exc:  # noqa: BLE001 - a failing baseline is recorded, never hidden
                    rows.append(dict(case=c["id"], group=c["group"], split=c["split"], surface=c["surface"], truth=c["label"],
                                     strategy=name.split("(")[0], variant=name, decision="ERROR", error=f"{type(exc).__name__}: {str(exc)[:160]}",
                                     repair_eligible=False, tests=0, cost=0.0, seconds=0.0, stop="error"))
                    continue
                per_case[name] = res.to_dict()
                rows.append(dict(case=c["id"], group=c["group"], split=c["split"], surface=c["surface"], truth=c["label"],
                                 strategy=name.split("(")[0], variant=name, decision=res.decision.value,
                                 repair_eligible=res.repair_eligible, tests=res.tests_executed, cost=res.total_cost,
                                 seconds=res.total_seconds, stop=res.stop_reason.split(" (")[0]))
                if name == "exhaustive":
                    for st in res.trace:
                        exhaustive_outcomes.append((c["label"], st.selected, st.outcome))
            if keep_traces:
                traces[c["id"]] = {"split": c["split"], "group": c["group"], "truth": c["label"],
                                   "finding": json.loads(c["finding"].model_dump_json()),
                                   "results": {k: v for k, v in per_case.items() if k in ("aibv", "infogain_uniform", "infogain_calibrated", "exhaustive", "direct_llm")}}
            print(f"  {c['split']:<8}{c['id']:<46} truth={c['label']:<20} aibv={per_case.get('aibv', {}).get('decision', '?')}")
        finally:
            if c["outage"] is not None:
                c["outage"].set_outage(False)
    return exhaustive_outcomes


def fit_likelihood(observations: list[tuple[str, str, str]]) -> Likelihood:
    counts: dict[tuple[str, Cause, str], int] = {}
    for truth, test, outcome in observations:
        cause = TRUTH_TO_CAUSE.get(truth)
        if cause is None or test not in BASE_MATRIX:
            continue
        counts[(test, cause, outcome)] = counts.get((test, cause, outcome), 0) + 1
    return Likelihood(counts)


async def one_rep(k: int, llm_client, model_name: str) -> dict:
    work = ROOT / "backend" / "data" / f"phase9_rep{k}"
    shutil.rmtree(work, ignore_errors=True)
    outdir = OUT / f"rep{k}"
    shutil.rmtree(outdir, ignore_errors=True)
    outdir.mkdir(parents=True, exist_ok=True)
    cost = CostModel.load(TEST_IDS)
    truth_faulty, truth_aibv = B.load_truth()
    truth9 = json.loads((ROOT / "benchmark" / "ground_truth" / "aibv_phase9_cases.json").read_text(encoding="utf-8"))
    rows: list[dict] = []
    traces: dict = {}
    cache: dict = {}
    dev_env = B.Env(work / "dev")
    try:
        print(f"[rep {k}] DEV cases (22)")
        dev_cases = R.build_cases(dev_env, truth_faulty, truth_aibv)
        labels = R.evaluate(dev_cases, truth_faulty, truth_aibv)
        for c in dev_cases:
            c["split"], c["label"], c["surface"] = "dev", labels[c["id"]], "website"
            if c["group"] == "real_faulty_site":  # the Phase 3 id embeds a random finding id: make it stable across repetitions
                kind, path = _key(c["finding"])
                c["id"] = f"dev-faulty-{kind}-{path.strip('/').replace('/', '_')}"
        ids = [c["id"] for c in dev_cases]
        assert len(ids) == len(set(ids)), f"duplicate dev case ids: {[i for i in ids if ids.count(i) > 1]}"
        obs = await run_cases(dev_cases, dev_env.mgr, cost, cache, llm_client, None, rows, traces, k == 1)
    finally:
        dev_env.stop()
    likelihood = fit_likelihood(obs)
    (outdir / "calibration_counts.json").write_text(
        json.dumps([{"test": t, "cause": c.value, "outcome": o, "n": n} for (t, c, o), n in sorted(likelihood.counts.items(), key=str)], indent=1),
        encoding="utf-8")
    ho_env = HeldoutEnv(work / "heldout")
    try:
        print(f"[rep {k}] HELD-OUT cases (38)")
        ho_cases = build_heldout(ho_env, truth9)
        await run_cases(ho_cases, ho_env.mgr, cost, cache, llm_client, likelihood, rows, traces, k == 1)
    finally:
        ho_env.stop()
    res = {
        "rep": k, "generated_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "environment": {"python": sys.version.split()[0], "platform": platform.platform()},
        "cost_source": cost.source, "costs": cost.as_dict(), "direct_llm_model": model_name if llm_client else None,
        "n_cases": len({r["case"] for r in rows}), "truth_distribution": dict(Counter(r["truth"] for r in rows if r["variant"] == "aibv")),
        "rows": rows,
    }
    (outdir / "results.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    if traces:
        (outdir / "traces.json").write_text(json.dumps(traces, indent=1, default=str), encoding="utf-8")
    return res


async def main_async(reps: int, llm: str) -> None:
    if not DEFAULT_FILE.exists():
        raise SystemExit("run scripts/calibrate_aibv_costs.py first (costs must come from real measurements)")
    OUT.mkdir(parents=True, exist_ok=True)
    client, model_name = None, ""
    if llm == "gemini":
        settings = Settings(llm_provider="gemini")
        provider = build_provider(settings)
        model_name = settings.gemini_model
        client = make_client(provider, model_name, OUT / "direct_llm_answers.json")
        print(f"direct_llm baseline: {model_name}")
    for k in range(1, reps + 1):
        r = await one_rep(k, client, model_name)
        errs = [x for x in r["rows"] if x["decision"] == "ERROR"]
        print(f"[rep {k}] done: {r['n_cases']} cases, {len(r['rows'])} rows, {len(errs)} errors")
        for e in errs[:5]:
            print("   ERROR", e["case"], e["variant"], e.get("error"))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--llm", default="gemini", choices=["gemini", "none"])
    a = ap.parse_args()
    asyncio.run(main_async(a.reps, a.llm))
