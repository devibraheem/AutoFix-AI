"""Run the HCI agent (A2) on the benchmark pages, evaluate against the seeded ground truth and save real reports.

Usage (from backend/):
  python scripts/run_hci_demo.py [--vision none|scripted|gemini] [--target URL]

* none     : measurable checks + rule-based heuristic metrics only (no model).
* scripted : deterministic MOCK vision model (clearly labelled) to exercise the vision path and its validation.
* gemini   : real Gemini Vision; BLOCKED without GEMINI_API_KEY (and LLM_PROVIDER=gemini).
Screenshots are written to the evidence store; paths are listed in the report. Ground truth is read only by the
evaluation step, never by the agent.
"""

from __future__ import annotations

import argparse
import asyncio
import importlib.util
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.config.settings import Settings  # noqa: E402
from app.hci.engine import HciEngine, write_report  # noqa: E402
from app.hci.human_review import export_worksheet  # noqa: E402
from app.hci.models import HciRequest  # noqa: E402
from app.hci.vision import VisionAssessment, VisionItem  # noqa: E402
from app.llm import LLMNotConfigured, build_provider  # noqa: E402
from app.llm.mock import ScriptedProvider  # noqa: E402

OUT = ROOT / "experiments" / "phase6a"
spec = importlib.util.spec_from_file_location("hci_bench", ROOT / "benchmark" / "hci" / "server.py")
bench = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
spec.loader.exec_module(bench)  # type: ignore[union-attr]


def scripted_vision() -> ScriptedProvider:
    """MOCK model: one plausible, valid item per request (first desktop screenshot / page ref)."""

    def fn(req):  # noqa: ANN001, ANN202
        has_img = "Screenshots offered\nS1" in req.user
        return VisionAssessment(items=[VisionItem(
            heuristic_id="N8", viewport="desktop", screenshot_ref="S1" if has_img else "none", element_ref="page",
            observation="[MOCK] The page has several equally weighted blocks and no clearly dominant primary action above the fold.",
            justification="[MOCK] Heuristic N8 asks that important information is prominent; no single element stands out in the visible area.",
            recommendation="[MOCK] Make the primary action visually dominant and group secondary actions.", severity="minor", confidence=0.4)],
            not_assessable=["N9"], overall_note="[MOCK] scripted model output, not Gemini")

    return ScriptedProvider([fn], repeat_last=True, model="scripted-mock")


def evaluate(page_reports: dict, truth: dict) -> dict:
    res = {"pages": {}, "tp": 0, "fn": 0, "fp": 0}
    for path, rep in page_reports.items():
        gt = truth["pages"].get(path, {"expected_measurable_defects": []})
        found = [f["reproduction"]["environment"]["hci"] for f in rep["findings"] if f["reproduction"]["environment"]["hci"]["classification"] == "measurable_defect"]
        used: set[int] = set()
        tp, missed = [], []
        for e in gt.get("expected_measurable_defects", []):
            hit = None
            for i, h in enumerate(found):
                if h["check_id"] != e["check_id"] or i in used:
                    continue
                blob = json.dumps(h)
                if "selector_contains" in e and e["selector_contains"] not in blob:
                    continue
                if "selector_any" in e and not any(s in blob for s in e["selector_any"]):
                    continue
                if "viewports" in e and not set(e["viewports"]) <= set(h["viewports"]):
                    continue
                if any(v in h["viewports"] for v in e.get("not_in", [])):
                    continue
                hit = i
                break
            if hit is None:
                missed.append(e["id"])
            else:
                used.add(hit)
                tp.append(e["id"])
        extra = [f"{h['check_id']}:{h['selector']}" for i, h in enumerate(found) if i not in used]
        res["pages"][path] = {"detected": tp, "missed": missed, "unexpected_measurable_defects": extra}
        res["tp"] += len(tp)
        res["fn"] += len(missed)
        res["fp"] += len(extra)
    tp, fn, fp = res["tp"], res["fn"], res["fp"]
    res["precision"] = round(tp / (tp + fp), 3) if tp + fp else None
    res["recall"] = round(tp / (tp + fn), 3) if tp + fn else None
    res["caveat"] = "Seeded faults in a small purpose-built benchmark; NOT a general accuracy figure."
    return res


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--vision", default="none", choices=["none", "scripted", "gemini"])
    ap.add_argument("--target", default=None)
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    srv = None
    tmp = Path(tempfile.mkdtemp(prefix="hci-demo-"))
    ev_dir = ROOT / "backend" / "data" / "hci_evidence"
    env: dict = {"app_env": "development", "evidence_dir": str(ev_dir), "reports_dir": str(tmp / "reports")}
    base = args.target
    if base is None:
        srv = bench.HciBenchmarkServer().start()
        base = srv.url
        env["dev_local_targets"] = f"127.0.0.1:{srv.port}"
    settings = Settings(llm_provider="gemini" if args.vision == "gemini" else "none", llm_send_screenshots=args.vision != "none", **env)
    provider = None
    if args.vision == "scripted":
        provider = scripted_vision()
    elif args.vision == "gemini":
        try:
            provider = build_provider(settings)
        except LLMNotConfigured as exc:
            print(f"BLOCKED: real Gemini Vision not exercised: {exc}. Set GEMINI_API_KEY and LLM_PROVIDER=gemini.")
            if srv:
                srv.stop()
            return
    truth = json.loads((ROOT / "benchmark" / "ground_truth" / "hci_faults.json").read_text(encoding="utf-8"))
    reports: dict = {}
    try:
        for path in ["/good", "/good?modal=1", "/faulty", "/responsive", "/inconsistent", "/forms"]:
            rep = await HciEngine(settings, provider=provider).run(HciRequest(
                target_url=base + path, attestation=True, pages=[base + path], use_vision=args.vision != "none",
                send_screenshots=args.vision != "none", max_vision_pages=1))
            reports[path] = rep
            name = "page_" + path.strip("/").replace("?", "_").replace("=", "") + f"_{args.vision}"
            write_report(settings, {**rep, "scan_id": name})
            (OUT / f"{name}.json").write_text(json.dumps({k: v for k, v in rep.items() if not k.startswith("_")}, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
            s = rep["summary"]
            print(f"{path:<16} measurable={s['measurable_defects']:>2} heuristic={s['heuristic_recommendations']:>2} uncertain={s['uncertain']} "
                  f"screenshots={s['screenshots']} ({rep['seconds']}s)")
        ev = evaluate(reports, truth)
        (OUT / f"evaluation_{args.vision}.json").write_text(json.dumps(ev, indent=2), encoding="utf-8")
        print("evaluation:", {k: ev[k] for k in ("tp", "fn", "fp", "precision", "recall")})
        for p, r in ev["pages"].items():
            print(f"  {p}: detected={r['detected']} missed={r['missed']} unexpected={r['unexpected_measurable_defects']}")
        if args.vision != "none":
            rows = export_worksheet(reports["/faulty"], OUT / "human_review_worksheet.json", OUT / "human_review_worksheet.csv")
            print(f"human review worksheet: {len(rows)} row(s) with empty reviewer fields")
        if srv:
            print("requests received by the benchmark server:", dict(srv.hits))
    finally:
        if srv:
            srv.stop()


if __name__ == "__main__":
    asyncio.run(main())
