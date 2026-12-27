"""Statistics for the Phase 9 AIBV experiment (standard library only).

Usage (from backend/):  python scripts/analyze_aibv_phase9.py
Reads experiments/phase9/rep*/results.json, writes experiments/phase9/analysis.json and SUMMARY.md.

Unit of analysis = the CASE (repetitions of a deterministic method repeat the same decision; they are reported for
stability, never used to inflate n). Random selection is averaged over its 10 seeds per case.

* Wilson 95% interval for proportions (E. B. Wilson 1927).
* Exact two-sided McNemar test on the discordant pairs of two deterministic methods (McNemar 1947), Holm-adjusted
  over the comparisons made in the same table.
* Percentile bootstrap (10,000 resamples of CASES, seed 0) for paired differences (Efron 1979).
With n = 38 held-out cases only large differences can be detected; "no significant difference" is NOT evidence of equality.
"""

from __future__ import annotations

import json
import math
import random
from collections import defaultdict
from pathlib import Path

import sys

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "experiments" / "phase9"
DEFINITE = ("confirmed_defect", "agent_mistake", "environment_failure", "expected_behavior")
PRIMARY = "aibv"
NAMES = {
    "aibv": "AIBV (approved formula)", "aibv_no_confirmation": "AIBV, no confirmation phase", "aibv_possible_gain": "AIBV, 'possible' gain (ablation)",
    "fixed_order": "Fixed order", "exhaustive": "Exhaustive", "random": "Random (10 seeds, mean)", "replay_only": "Replay only",
    "direct_llm": "B1 direct LLM (Gemini)", "aibv_v2": "AIBV v2 (once + expected gain + learned matrix)", "v2_no_learn": "v2 without learned matrix", "v2_learn_only": "v2 learned matrix + guaranteed gain", "aibv_eg": "VARIANT aibv_eg (expected gain)", "aibv_lt": "VARIANT aibv_lt (last cheap test)", "aibv_eg_lt": "VARIANT aibv_eg_lt (both)", "infogain_uniform": "B6 info-gain, uniform likelihood", "infogain_calibrated": "B6 info-gain, calibrated on dev",
}


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - h) / d, (c + h) / d)


def mcnemar_exact(b: int, c: int) -> float:
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / 2**n
    return min(1.0, 2 * tail)


def holm(ps: list[float]) -> list[float]:
    order = sorted(range(len(ps)), key=lambda i: ps[i])
    adj = [0.0] * len(ps)
    run = 0.0
    for rank, i in enumerate(order):
        run = max(run, min(1.0, (len(ps) - rank) * ps[i]))
        adj[i] = run
    return adj


def boot_ci(diffs: list[float], n_boot: int = 10000, seed: int = 0) -> tuple[float, float, float]:
    rng = random.Random(seed)
    n = len(diffs)
    means = sorted(sum(diffs[rng.randrange(n)] for _ in range(n)) / n for _ in range(n_boot))
    return sum(diffs) / n, means[int(0.025 * n_boot)], means[int(0.975 * n_boot) - 1]


def load() -> list[dict]:
    reps = []
    for p in sorted(OUT.glob("rep*/results.json")):
        reps.append(json.loads(p.read_text(encoding="utf-8")))
    return reps


def per_case(reps: list[dict]) -> dict[str, dict[str, dict]]:
    """method -> case -> {truth, split, surface, correct (0..1), decided, wrong, ..., tests, cost}. Averaged over reps and (for random) seeds."""
    acc: dict[str, dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))
    for rep in reps:
        for r in rep["rows"]:
            if r["decision"] == "ERROR":
                continue
            acc[r["strategy"]][r["case"]].append(r)
    out: dict[str, dict[str, dict]] = {}
    for m, cases in acc.items():
        out[m] = {}
        for cid, rs in cases.items():
            t = rs[0]["truth"]
            n = len(rs)
            out[m][cid] = {
                "truth": t, "split": rs[0]["split"], "surface": rs[0]["surface"], "n": n,
                "correct": sum(r["decision"] == t for r in rs) / n if t in DEFINITE else None,
                "wrong": sum(r["decision"] not in ("uncertain", t) for r in rs) / n if t in DEFINITE else None,
                "uncertain": sum(r["decision"] == "uncertain" for r in rs) / n,
                "false_conf": sum(r["decision"] == "confirmed_defect" and t != "confirmed_defect" for r in rs) / n,
                "unsafe": sum(bool(r["repair_eligible"]) and t != "confirmed_defect" for r in rs) / n,
                "defect_approved": sum(bool(r["repair_eligible"]) for r in rs) / n if t == "confirmed_defect" else None,
                "tests": sum(r["tests"] for r in rs) / n, "cost": sum(r["cost"] for r in rs) / n,
                "seconds": sum(r["seconds"] for r in rs) / n,
            }
    return out


def table(pc: dict, split: str | None, methods: list[str]) -> list[dict]:
    rows = []
    for m in methods:
        cs = [c for c in pc.get(m, {}).values() if split is None or c["split"] == split]
        if not cs:
            continue
        definite = [c for c in cs if c["correct"] is not None]
        nd = len(definite)
        corr = sum(c["correct"] for c in definite)
        wrong = sum(c["wrong"] for c in definite)
        lo, hi = wilson(round(corr), nd) if nd else (float("nan"),) * 2
        defects = [c for c in cs if c["defect_approved"] is not None]
        rows.append({
            "method": m, "n_cases": len(cs), "n_definite": nd, "correct": round(corr, 2), "accuracy": round(corr / nd, 3) if nd else None,
            "accuracy_ci95": [round(lo, 3), round(hi, 3)], "wrong_definite": round(wrong, 2),
            "uncertain": round(sum(c["uncertain"] for c in cs), 2),
            "precision_when_decided": round(corr / (corr + wrong), 3) if corr + wrong else None,
            "false_confirmations": round(sum(c["false_conf"] for c in cs), 2),
            "unsafe_repair_approvals": round(sum(c["unsafe"] for c in cs), 2),
            "defects_approved_for_repair": f"{round(sum(c['defect_approved'] for c in defects), 1)}/{len(defects)}",
            "mean_tests": round(sum(c["tests"] for c in cs) / len(cs), 2),
            "mean_cost": round(sum(c["cost"] for c in cs) / len(cs), 1),
            "mean_seconds": round(sum(c["seconds"] for c in cs) / len(cs), 2),
        })
    return rows


def pair_entry(pc: dict, ids: list[str], a: str, o: str) -> dict | None:
    common = [cid for cid in ids if cid in pc[a] and cid in pc.get(o, {})]
    if not common:
        return None
    d_acc = [pc[a][cid]["correct"] - pc[o][cid]["correct"] for cid in common]
    d_tests = [pc[a][cid]["tests"] - pc[o][cid]["tests"] for cid in common]
    d_cost = [pc[a][cid]["cost"] - pc[o][cid]["cost"] for cid in common]
    m, lo, hi = boot_ci(d_acc)
    mt, lot, hit = boot_ci(d_tests)
    mc, loc, hic = boot_ci(d_cost)
    entry = {"a": a, "vs": o, "n": len(common), "acc_diff_aibv_minus_other": round(m, 3), "acc_diff_ci95": [round(lo, 3), round(hi, 3)],
             "tests_diff": round(mt, 2), "tests_diff_ci95": [round(lot, 2), round(hit, 2)],
             "cost_diff": round(mc, 1), "cost_diff_ci95": [round(loc, 1), round(hic, 1)]}
    fractional = o == "random" or any(0 < pc[o][cid]["correct"] < 1 or 0 < pc[a][cid]["correct"] < 1 for cid in common)
    if not fractional:
        b = sum(1 for cid in common if pc[a][cid]["correct"] == 1 and pc[o][cid]["correct"] == 0)
        c = sum(1 for cid in common if pc[a][cid]["correct"] == 0 and pc[o][cid]["correct"] == 1)
        entry.update({"aibv_only_correct": b, "other_only_correct": c, "mcnemar_exact_p": round(mcnemar_exact(b, c), 4)})
    else:
        entry["mcnemar_exact_p"] = None
    return entry


def add_holm(res: list[dict]) -> list[dict]:
    ps = [e["mcnemar_exact_p"] for e in res if e["mcnemar_exact_p"] is not None]
    adj = iter(holm(ps))
    for e in res:
        e["holm_adjusted_p"] = round(next(adj), 4) if e["mcnemar_exact_p"] is not None else None
    return res


def paired(pc: dict, split: str | None, a: str, others: list[str]) -> list[dict]:
    ids = sorted(cid for cid, c in pc[a].items() if (split is None or c["split"] == split) and c["correct"] is not None)
    return add_holm([e for o in others if o in pc and (e := pair_entry(pc, ids, a, o)) is not None])


def paired_pairs(pc: dict, split: str, pairs: list[tuple[str, str]]) -> list[dict]:
    """Pre-registered list of (a, b) comparisons, Holm-adjusted together. Differences are a minus b."""
    res = []
    for a, b in pairs:
        if a not in pc or b not in pc:
            continue
        ids = sorted(cid for cid, c in pc[a].items() if c["split"] == split and c["correct"] is not None)
        e = pair_entry(pc, ids, a, b)
        if e:
            res.append(e)
    return add_holm(res)


def breakdown(pc: dict, split: str | None, methods: list[str], key: str) -> dict:
    out: dict = {}
    for m in methods:
        if m not in pc:
            continue
        groups: dict[str, list[float]] = defaultdict(list)
        for c in pc[m].values():
            if c["correct"] is None or (split is not None and c["split"] != split):
                continue
            groups[c[key]].append(c["correct"])
        out[m] = {g: f"{round(sum(v), 1)}/{len(v)}" for g, v in sorted(groups.items())}
    return out


def stability(reps: list[dict]) -> dict:
    """How many (case, method) decisions differ between repetitions."""
    if len(reps) < 2:
        return {"reps": len(reps), "note": "single repetition: nothing to compare"}
    seen: dict[tuple, set] = defaultdict(set)
    for rep in reps:
        for r in rep["rows"]:
            seen[(r["case"], r["variant"])].add((r["decision"], bool(r["repair_eligible"])))
    diff = [k for k, v in seen.items() if len(v) > 1]
    by_method: dict[str, int] = defaultdict(int)
    for case, variant in diff:
        by_method[variant.split("(")[0]] += 1
    return {"reps": len(reps), "decisions_compared": len(seen), "decisions_that_differ": len(diff), "by_method": dict(by_method), "examples": [list(k) for k in diff[:8]]}


def md_table(rows: list[dict]) -> str:
    head = "| Method | n (definite) | Accuracy [95% CI] | Wrong | Uncertain | Precision when decided | False conf. | Unsafe repair | Defects->repair | Tests | Cost |\n|---|---|---|---|---|---|---|---|---|---|---|\n"
    body = ""
    for r in rows:
        body += (f"| {NAMES.get(r['method'], r['method'])} | {r['n_definite']} | {r['correct']}/{r['n_definite']} = {r['accuracy']} {r['accuracy_ci95']} | "
                 f"{r['wrong_definite']} | {r['uncertain']} | {r['precision_when_decided']} | {r['false_confirmations']} | {r['unsafe_repair_approvals']} | "
                 f"{r['defects_approved_for_repair']} | {r['mean_tests']} | {r['mean_cost']} |\n")
    return head + body


def main() -> None:
    reps = load()
    if not reps:
        raise SystemExit("no results: run scripts/run_aibv_phase9.py first")
    pc = per_case(reps)
    methods = [m for m in NAMES if m in pc]
    others = [m for m in methods if m != PRIMARY]
    result: dict = {"n_reps": len(reps), "n_cases": len({c for m in pc.values() for c in m}),
                    "direct_llm_model": next((r.get("direct_llm_model") for r in reps if r.get("direct_llm_model")), None),
                    "stability": stability(reps)}
    md = ["# Phase 9 results (generated by scripts/analyze_aibv_phase9.py)\n",
          f"Repetitions: {len(reps)}. Cases: {result['n_cases']}. Same-author benchmark; see docs/phase9-research.md for every limitation.\n"]
    for split, title in (("heldout", "HELD-OUT split (primary result)"), (None, "ALL 60 cases (dev + held-out; B6 calibrated is in-sample on dev and excluded here)"), ("dev", "DEV split (seen during development; descriptive only)")):
        ms = [m for m in methods if not (split in (None, "dev") and m == "infogain_calibrated")]
        t = table(pc, split, ms)
        key = split or "all"
        result[f"table_{key}"] = t
        result[f"paired_{key}"] = paired(pc, split, PRIMARY, [m for m in ms if m != PRIMARY])
        md.append(f"\n## {title}\n\n" + md_table(t))
        md.append("\nPaired comparison, AIBV minus other (case-level, bootstrap 95% CI; McNemar exact where both methods are deterministic, Holm-adjusted):\n\n"
                  "| vs | n | accuracy diff [CI] | AIBV-only right | other-only right | McNemar p | Holm p | tests diff [CI] | cost diff [CI] |\n|---|---|---|---|---|---|---|---|---|\n")
        for e in result[f"paired_{key}"]:
            md.append(f"| {NAMES.get(e['vs'], e['vs'])} | {e['n']} | {e['acc_diff_aibv_minus_other']} {e['acc_diff_ci95']} | {e.get('aibv_only_correct', '-')} | "
                      f"{e.get('other_only_correct', '-')} | {e['mcnemar_exact_p']} | {e['holm_adjusted_p']} | {e['tests_diff']} {e['tests_diff_ci95']} | {e['cost_diff']} {e['cost_diff_ci95']} |\n")
    core = [m for m in ("aibv", "fixed_order", "exhaustive", "infogain_uniform", "infogain_calibrated", "direct_llm", "replay_only") if m in pc]
    for key in ("truth", "surface"):
        result[f"breakdown_by_{key}_heldout"] = breakdown(pc, "heldout", core, key)
        md.append(f"\n## Held-out correct decisions by {key}\n\n```\n" + json.dumps(result[f"breakdown_by_{key}_heldout"], indent=1) + "\n```\n")
    md.append("\n## Stability across repetitions\n\n```\n" + json.dumps(result["stability"], indent=1) + "\n```\n")
    (OUT / "analysis.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    (OUT / "SUMMARY.md").write_text("".join(md), encoding="utf-8")
    print("".join(md))


VARIANTS = ("aibv_eg", "aibv_lt", "aibv_eg_lt")


def main_9b() -> None:
    """Phase 9b: pre-registered comparison (docs/phase9b-preregistration.md). Differences are variant minus reference."""
    global OUT
    OUT = ROOT / "experiments" / "phase9b"
    reps = load()
    if not reps:
        raise SystemExit("no results: run scripts/run_aibv_phase9b.py first")
    pc = per_case(reps)
    methods = [m for m in NAMES if m in pc]
    result: dict = {
        "n_reps": len(reps),
        "n_cases": len({c for m in pc.values() for c in m}),
        "direct_llm_model": next((r.get("direct_llm_model") for r in reps if r.get("direct_llm_model")), None),
    }
    md = [
        "# Phase 9b results (generated by scripts/analyze_aibv_phase9.py --phase9b)\n",
        "Pre-registered in docs/phase9b-preregistration.md. Same-author benchmark. "
        "Held-out-2 is the primary table; the others are descriptive.\n",
    ]
    pairs = [(v, "aibv") for v in VARIANTS] + [(v, "fixed_order") for v in VARIANTS]
    splits = (
        ("heldout2", "HELD-OUT-2 (primary)"),
        ("heldout", "HELD-OUT-1 (descriptive: the variants were motivated by it)"),
        ("dev", "DEV (descriptive)"),
    )
    for split, title in splits:
        ms = [m for m in methods if not (split == "dev" and m == "infogain_calibrated")]
        t = table(pc, split, ms)
        result[f"table_{split}"] = t
        result[f"paired_{split}"] = paired_pairs(pc, split, pairs)
        md.append(f"\n## {title}\n\n" + md_table(t))
        md.append(
            "\nPre-registered comparisons (variant minus reference; Holm over these 6):\n\n"
            "| variant | vs | n | accuracy diff [CI] | variant-only right | reference-only right | McNemar p | Holm p "
            "| tests diff [CI] | cost diff [CI] |\n|---|---|---|---|---|---|---|---|---|---|\n"
        )
        for e in result[f"paired_{split}"]:
            md.append(
                f"| {e['a']} | {e['vs']} | {e['n']} | {e['acc_diff_aibv_minus_other']} {e['acc_diff_ci95']} "
                f"| {e.get('aibv_only_correct', '-')} | {e.get('other_only_correct', '-')} | {e['mcnemar_exact_p']} "
                f"| {e['holm_adjusted_p']} | {e['tests_diff']} {e['tests_diff_ci95']} | {e['cost_diff']} {e['cost_diff_ci95']} |\n"
            )
    by = {r["method"]: r for r in result["table_heldout2"]}
    verdicts = {}
    for v in VARIANTS:
        if v in by and "fixed_order" in by and "aibv" in by:
            close = by["fixed_order"]["correct"] - by[v]["correct"] <= 2
            cheaper = by[v]["mean_tests"] < by["fixed_order"]["mean_tests"]
            safe = by[v]["unsafe_repair_approvals"] <= by["aibv"]["unsafe_repair_approvals"]
            verdicts[v] = {
                "within_2_cases_of_fixed_order": close,
                "fewer_tests_than_fixed_order": cheaper,
                "unsafe_not_above_approved_aibv": safe,
                "SUCCESS_by_preregistered_rule": bool(close and cheaper and safe),
            }
    result["preregistered_verdicts_heldout2"] = verdicts
    md.append("\n## Pre-registered success rule on held-out-2\n\n```\n" + json.dumps(verdicts, indent=1) + "\n```\n")
    core = [
        m
        for m in ("aibv", *VARIANTS, "fixed_order", "exhaustive", "infogain_uniform", "direct_llm", "replay_only")
        if m in pc
    ]
    for key in ("truth", "surface"):
        result[f"breakdown_by_{key}_heldout2"] = breakdown(pc, "heldout2", core, key)
        md.append(
            f"\n## Held-out-2 correct decisions by {key}\n\n```\n"
            + json.dumps(result[f"breakdown_by_{key}_heldout2"], indent=1)
            + "\n```\n"
        )
    (OUT / "analysis.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    (OUT / "SUMMARY.md").write_text("".join(md), encoding="utf-8")
    print("".join(md))


def main_v2() -> None:
    """AIBV v2 on held-out-3 (docs/aibv-v2-preregistration.md). Differences are v2 minus reference."""
    global OUT
    OUT = ROOT / "experiments" / "phase9c"
    reps = load()
    if not reps:
        raise SystemExit("no results: run scripts/run_aibv_v2.py first")
    pc = per_case(reps)
    methods = [m for m in NAMES if m in pc]
    split = "heldout3"
    result: dict = {
        "n_cases": len({c for m in pc.values() for c in m}),
        "direct_llm_model": next((r.get("direct_llm_model") for r in reps if r.get("direct_llm_model")), None),
    }
    t = table(pc, split, methods)
    result["table"] = t
    pairs = [("aibv_v2", "aibv"), ("aibv_v2", "fixed_order"), ("aibv_v2", "exhaustive")]
    result["paired"] = paired_pairs(pc, split, pairs)
    md = [
        "# AIBV v2 results on held-out-3 (generated by scripts/analyze_aibv_phase9.py --v2)\n",
        "Pre-registered in docs/aibv-v2-preregistration.md. Same-author benchmark; one run; 35 definite cases.\n",
        "\n## Held-out-3\n\n" + md_table(t),
        "\nPre-registered comparisons (v2 minus reference; Holm over these 3):\n\n"
        "| v2 | vs | n | accuracy diff [CI] | v2-only right | reference-only right | McNemar p | Holm p "
        "| tests diff [CI] | cost diff [CI] |\n|---|---|---|---|---|---|---|---|---|---|\n",
    ]
    for e in result["paired"]:
        md.append(
            f"| {e['a']} | {e['vs']} | {e['n']} | {e['acc_diff_aibv_minus_other']} {e['acc_diff_ci95']} "
            f"| {e.get('aibv_only_correct', '-')} | {e.get('other_only_correct', '-')} | {e['mcnemar_exact_p']} "
            f"| {e['holm_adjusted_p']} | {e['tests_diff']} {e['tests_diff_ci95']} | {e['cost_diff']} {e['cost_diff_ci95']} |\n"
        )
    by = {r["method"]: r for r in t}
    verdict: dict = {}
    need = ("aibv_v2", "exhaustive", "fixed_order")
    if all(m in by for m in need):
        v, ex, fx = by["aibv_v2"], by["exhaustive"], by["fixed_order"]
        defects = lambda r: float(r["defects_approved_for_repair"].split("/")[0])  # noqa: E731
        verdict = {
            "a_accuracy_within_1_of_exhaustive_and_not_below_fixed_minus_1": bool(
                ex["correct"] - v["correct"] <= 1 and v["correct"] >= fx["correct"] - 1
            ),
            "b_tests_below_exhaustive_and_at_most_fixed_plus_0.5": bool(
                v["mean_tests"] < ex["mean_tests"] and v["mean_tests"] <= fx["mean_tests"] + 0.5
            ),
            "c_unsafe_not_above_fixed": bool(v["unsafe_repair_approvals"] <= fx["unsafe_repair_approvals"]),
            "d_defects_repair_eligible_not_below_fixed_minus_1": bool(defects(v) >= defects(fx) - 1),
            "e_wrong_not_above_fixed_plus_1": bool(v["wrong_definite"] <= fx["wrong_definite"] + 1),
        }
        verdict["SUCCESS_by_preregistered_rule"] = all(verdict.values())
    result["preregistered_verdict"] = verdict
    md.append("\n## Pre-registered success rule\n\n```\n" + json.dumps(verdict, indent=1) + "\n```\n")
    core = [
        m
        for m in ("aibv", "aibv_v2", "v2_no_learn", "v2_learn_only", "fixed_order", "exhaustive", "infogain_uniform", "infogain_calibrated", "direct_llm", "replay_only")
        if m in pc
    ]
    for key in ("truth", "surface"):
        result[f"breakdown_by_{key}"] = breakdown(pc, split, core, key)
        md.append(f"\n## Correct decisions by {key}\n\n```\n" + json.dumps(result[f"breakdown_by_{key}"], indent=1) + "\n```\n")
    (OUT / "analysis.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    (OUT / "SUMMARY.md").write_text("".join(md), encoding="utf-8")
    print("".join(md))


if __name__ == "__main__":
    if "--phase9b" in sys.argv:
        main_9b()
    elif "--v2" in sys.argv:
        main_v2()
    else:
        main()
