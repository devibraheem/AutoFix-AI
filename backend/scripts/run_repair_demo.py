"""Run the repair (A6) + independent verification (A7) pipeline on the faulty benchmark repositories and save the
REAL reports (diffs, verification results, rollbacks) to experiments/phase5/.

Usage (from backend/):
  python scripts/run_repair_demo.py [--planner scripted|gemini]

* scripted: the repair "model" is a deterministic MOCK returning hand-written patch proposals (clearly labelled).
  Everything after the proposal - validation, apply, build, tests, reproduction, rollback - is real.
* gemini : needs GEMINI_API_KEY (+ LLM_PROVIDER=gemini); without it the script reports BLOCKED.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
import repair_support as S  # noqa: E402

from app.config.settings import Settings  # noqa: E402
from app.llm import LLMNotConfigured, build_provider  # noqa: E402
from app.llm.mock import ScriptedProvider  # noqa: E402
from app.repair import RepairEngine, RepairRequest  # noqa: E402
from app.repair.models import AppSpec, RepoSource  # noqa: E402
from app.tools.repo_workspace import RepoManager  # noqa: E402

OUT = S.ROOT / "experiments" / "phase5"
ONLY_REAL = {"01_successful_repair"}
EVIDENCE = ["TypeError: Cannot read properties of undefined (reading 'id')\n    at src/routes/profile.js:9:22"]


def express_cases():
    bad_syntax = S.edit(S.PROFILE, S.BUGGY, S.GOOD_FIX.replace("res.json({ id: user.id", "res.json({ id: user.id,,"))
    no_op = S.edit(S.PROFILE, S.BUGGY, S.BUGGY.replace("Number(req.query.id)", "Number(req.query.id || NaN)"))
    hardcode = S.edit(S.PROFILE, S.BUGGY, "  res.json({ id: 1, name: 'Alice Example' });")
    good = S.edit(S.PROFILE, S.BUGGY, S.GOOD_FIX)
    swallow = S.edit(S.PROFILE, S.BUGGY, "  try {\n    const user = findUser(Number(req.query.id));\n    res.json({ id: user.id });\n  } catch (e) {}\n  res.json({});")
    return [
        ("01_successful_repair", S.finding(), [good]),
        ("02_build_failure_then_recovery", S.finding(), [bad_syntax, good]),
        ("03_failed_repair_three_attempts_rolled_back", S.finding(), [no_op, hardcode, bad_syntax]),
        ("04_invalid_patches_rejected", S.finding(), [S.edit("../../outside.js", "a", "b"), S.edit("package.json", '"test"', '"tset"'), swallow]),
        ("05_regression_failure", S.finding(), [hardcode, hardcode, hardcode]),
        ("06_original_failure_not_reproducible_uncertain", S.finding("/health"), [good]),
    ]


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--planner", default="scripted", choices=["scripted", "gemini"])
    args = ap.parse_args()
    global OUT
    if args.planner == "gemini":
        OUT = OUT / "gemini"  # real-model runs never overwrite the scripted reports
    OUT.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="repair-demo-"))
    settings = S.settings_for(tmp, repair_workspace_dir=str(tmp / "ws"), reports_dir=str(tmp / "reports"))
    if args.planner == "gemini":
        gs = Settings(llm_provider="gemini", **{k: v for k, v in settings.model_dump().items() if k != "llm_provider"})
        try:
            build_provider(gs)
        except LLMNotConfigured as exc:
            print(f"BLOCKED: real Gemini repair not exercised: {exc}. Set GEMINI_API_KEY and LLM_PROVIDER=gemini.")
            return
        settings = gs
    summary = []
    repo = S.make_repo(tmp, "express-api")
    for name, finding, script in express_cases():
        if args.planner == "gemini" and name not in ONLY_REAL:
            continue  # the other cases test the pipeline's rejection paths with deliberately bad scripted patches
        provider = ScriptedProvider(script, model="scripted-mock") if args.planner == "scripted" else build_provider(settings)
        req = RepairRequest(finding=finding, source=RepoSource(kind="local", path=str(repo)), app=S.express_spec(),
                            attestation=True, evidence_excerpts=EVIDENCE)
        out = await RepairEngine(settings, provider).run(req)
        (OUT / f"{name}.json").write_text(json.dumps(out.report, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        summary.append({"case": name, "status": out.status.value, "attempts": [a["outcome"] for a in out.report["attempts"]],
                        "reason": out.report["reason"][:160], "seconds": out.report["seconds"]})
        print(f"{name}: {out.status.value} attempts={summary[-1]['attempts']} ({out.report['seconds']}s)")
        if out.workspace:
            RepoManager(settings).cleanup(out.workspace)
    # React component repository, verified by an independent overlay test owned by the verifier
    rrepo = S.make_repo(tmp, "react-card")
    overlay = ("const test = require('node:test');\nconst assert = require('node:assert');\nconst React = require('react');\n"
               "const { renderToString } = require('react-dom/server');\nconst { ProfileCard } = require('../src/ProfileCard');\n"
               "test('card renders for a user without an address', () => {\n"
               "  const html = renderToString(React.createElement(ProfileCard, { user: { id: 3, name: 'Carol' } }));\n"
               "  assert.match(html, /Carol/);\n});\n")
    spec = AppSpec(build_command=None, start_command=None, repro_overlay={".autofix-verify/repro.test.js": overlay},
                   repro_test_command=["node", "--test", ".autofix-verify/repro.test.js"])
    f = S.finding("/", kind="js_exception", title="Uncaught exception: Cannot read properties of undefined (reading 'city')")
    fix = S.edit("src/ProfileCard.js", "user.address.city", "user.address ? user.address.city : ''", "address may be missing")
    provider = ScriptedProvider([fix], model="scripted-mock") if args.planner == "scripted" else build_provider(settings)
    out = await RepairEngine(settings, provider).run(RepairRequest(
        finding=f, source=RepoSource(kind="local", path=str(rrepo)), app=spec, attestation=True,
        evidence_excerpts=["TypeError: Cannot read properties of undefined (reading 'city')\n at ProfileCard (src/ProfileCard.js:8:40)"]))
    (OUT / "07_react_component_repair.json").write_text(json.dumps(out.report, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    summary.append({"case": "07_react_component_repair", "status": out.status.value, "attempts": [a["outcome"] for a in out.report["attempts"]],
                    "reason": out.report["reason"][:160], "seconds": out.report["seconds"]})
    print(f"07_react_component_repair: {out.status.value} ({out.report['seconds']}s)")
    if out.workspace:
        RepoManager(settings).cleanup(out.workspace)
    (OUT / "summary.json").write_text(json.dumps({"planner": args.planner, "sandbox": out.report.get("sandbox"), "cases": summary}, indent=2), encoding="utf-8")


if __name__ == "__main__":
    asyncio.run(main())
