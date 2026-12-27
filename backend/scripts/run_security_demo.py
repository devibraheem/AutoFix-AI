"""Phase 6B demo: run the A3 security agent (REAL OWASP ZAP passive scan) against the local benchmark applications and evaluate the
result against the seeded ground truth.

  python scripts/run_security_demo.py --profile both                 # insecure + secure (control), plain HTTP loopback
  python scripts/run_security_demo.py --profile insecure --tls selfsigned
  python scripts/run_security_demo.py --profile insecure --tls expired --no-zap     # transport checks, native only
  python scripts/run_security_demo.py --explain scripted             # MOCK LLM explanation path (clearly labelled)
  python scripts/run_security_demo.py --explain gemini               # real Gemini; BLOCKED without GEMINI_API_KEY

Outputs (experiments/phase6b/): security_report_<name>.json (normalized report), zap_raw_alerts_<name>.json (the scanner's own alerts,
evidence sanitized), evaluation.json. The benchmark is same-author: the evaluation shows detection of seeded faults, not general accuracy.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "benchmark" / "security"))

from server import SecurityBenchmarkServer  # noqa: E402

from app.appsec.engine import SecurityEngine  # noqa: E402
from app.appsec.models import AuthorizationEvidence, SecurityRequest  # noqa: E402
from app.appsec.quota import reset_quota  # noqa: E402
from app.config.settings import Settings  # noqa: E402
from app.evidence.store import EvidenceStore  # noqa: E402
from app.security.target_guard import TargetPolicy  # noqa: E402

OUT = ROOT / "experiments" / "phase6b"
TRUTH = json.loads((ROOT / "benchmark" / "ground_truth" / "security_faults.json").read_text(encoding="utf-8"))


def _key(f: dict) -> tuple[str, str]:
    e = f["reproduction"]["environment"]["security"]
    name = ""
    if e["wtype"].startswith("cookie."):
        name = next((s.get("param") or "" for s in e["sources"] if s.get("param")), "").lower()
    return e["wtype"], name


def evaluate(profile: str, tls: str | None, report: dict) -> dict:
    found = {}
    for f in report["findings"]:
        found.setdefault(_key(f), []).append(f["reproduction"]["environment"]["security"]["classification"])
    confirmed = {k for k, v in found.items() if "confirmed_issue" in v}
    potential = {k for k, v in found.items() if "confirmed_issue" not in v}
    ev: dict = {"profile": profile, "tls": tls, "status": report["status"], "scanner": report["scanners"]["zap"].get("status"),
                "note": "same-author benchmark: not a measure of general accuracy"}
    if tls:
        t = TRUTH["tls"][tls]
        types = {k[0] for k in confirmed}
        ev["expected_confirmed_found"] = sorted(set(t["expected_confirmed"]) & types)
        ev["expected_confirmed_missing"] = sorted(set(t["expected_confirmed"]) - types)
        ev["expected_absent_but_reported"] = sorted(set(t["expected_absent"]) & types)
        return ev
    if profile == "insecure":
        exp_c = {(e["wtype"], e.get("name", "")) for e in TRUTH["insecure"]["expected_confirmed"]}
        exp_p = {(e["wtype"], "") for e in TRUTH["insecure"]["expected_potential"]}
        ev.update(
            expected_confirmed=len(exp_c), expected_confirmed_found=len(exp_c & confirmed),
            expected_confirmed_missing=sorted(map(list, exp_c - confirmed)),
            unexpected_confirmed=sorted(map(list, confirmed - exp_c)),
            expected_potential=len(exp_p), expected_potential_found=len({(k[0], "") for k in potential | confirmed} & exp_p),
            expected_potential_missing=sorted(map(list, exp_p - {(k[0], "") for k in potential | confirmed})),
            extra_potential_leads=sorted(map(list, {(k[0], "") for k in potential} - exp_p)),
        )
    else:
        tolerated = {e["wtype"] for e in TRUTH["secure"]["tolerated_potential_leads"]}
        ev.update(
            confirmed_issues_reported=sorted(map(list, confirmed)),  # must be empty: any entry is a false positive
            potential_leads=sorted(map(list, potential)),
            potential_leads_not_tolerated=sorted(k[0] for k in potential if k[0] not in tolerated),
        )
    return ev


def _scripted_provider():  # noqa: ANN202 - MOCK LLM: exercises the explanation path, says nothing about Gemini quality
    from app.appsec.explain import ExplainedItem, ExplanationSet
    from app.llm.mock import ScriptedProvider

    def respond(req):  # noqa: ANN001, ANN202
        import re

        refs = re.findall(r"\[(F\d+)\] weakness=(\S+) title='([^']*)'", req.user)
        items = [ExplainedItem(ref=r, explanation=f"MOCK explanation: the scanner reported '{t}' ({w}).", why_it_matters="MOCK: see the cited rule in the finding.",
                               remediation=["MOCK remediation: apply the catalog guidance."], caveats="") for r, w, t in refs]
        return ExplanationSet(items=items)

    return ScriptedProvider([respond], repeat_last=True)


async def run_one(profile: str, tls: str | None, use_zap: bool, explain: str) -> tuple[dict, list[dict]]:
    srv = SecurityBenchmarkServer(0, profile, tls).start()
    try:
        tmp = tempfile.mkdtemp(prefix="autofix-secdemo-")
        s = Settings(evidence_dir=tmp + "/ev", reports_dir=tmp + "/rep", **({} if use_zap else {"zap_home": tmp + "/no-zap"}))
        policy = TargetPolicy(dev_local_targets=frozenset({f"127.0.0.1:{srv.port}"}), allow_dev_local=True)
        provider = None
        if explain == "scripted":
            provider = _scripted_provider()
        elif explain == "gemini":
            from app.llm import LLMNotConfigured, build_provider

            try:
                provider = build_provider(Settings(llm_provider="gemini"))
            except LLMNotConfigured:
                provider = None
        eng = SecurityEngine(s, policy=policy, store=EvidenceStore(tmp + "/ev"), provider=provider)
        req = SecurityRequest(
            target_url=srv.url + "/", attestation=True, use_llm=explain != "none",
            authorization=AuthorizationEvidence(basis="documented_authorization", reference=f"BENCHMARK-{profile}", authorized_by="benchmark owner (local test app)",
                                                scope_domains=["127.0.0.1"]))
        reset_quota()
        rep = await eng.run(req)
        methods = sorted({m for m, _ in srv.requests})
        rep["benchmark_server_saw_methods"] = methods
        return rep, eng.raw_alerts_sanitized
    finally:
        srv.stop()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", choices=["insecure", "secure", "both"], default="both")
    ap.add_argument("--tls", choices=["selfsigned", "expired", "legacy"], default=None)
    ap.add_argument("--no-zap", action="store_true", help="skip ZAP (native checks only)")
    ap.add_argument("--explain", choices=["none", "scripted", "gemini"], default="none")
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    if a.explain == "gemini":
        from app.llm import LLMNotConfigured, build_provider

        try:
            if build_provider(Settings(llm_provider="gemini")) is None:
                raise LLMNotConfigured("no provider")
        except Exception:  # noqa: BLE001
            print("Gemini explanation: BLOCKED - GEMINI_API_KEY / LLM_PROVIDER=gemini not configured; running without it.")
            a.explain = "none"
    profiles = ["insecure", "secure"] if a.profile == "both" else [a.profile]
    evals = []
    for prof in profiles:
        name = f"{prof}{'_' + a.tls if a.tls else ''}{'_nozap' if a.no_zap else ''}"
        rep, raw = asyncio.run(run_one(prof, a.tls, not a.no_zap, a.explain))
        (OUT / f"security_report_{name}.json").write_text(json.dumps(rep, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        if raw:
            (OUT / f"zap_raw_alerts_{name}.json").write_text(json.dumps({"zap_version": rep["scanners"]["zap"].get("version"), "alerts": raw}, indent=2, ensure_ascii=False), encoding="utf-8")
        ev = evaluate(prof, a.tls, rep)
        evals.append(ev)
        print(f"\n=== {name}: status={rep['status']} zap={rep['scanners']['zap'].get('status')} {rep['scanners']['zap'].get('version', '')}")
        print("summary:", json.dumps(rep["summary"]))
        for f in rep["findings"]:
            e = f["reproduction"]["environment"]["security"]
            print(f"  {e['classification']:<19} {f['severity']:<7} conf={f['confidence']:<4} {f['title'][:70]:<70} occ={e['occurrences']}")
        print("evaluation:", json.dumps(ev))
    if a.explain != "none":
        print("(explanations came from a MOCK provider)" if a.explain == "scripted" else "(explanations from Gemini)")
    (OUT / f"evaluation_{a.profile}{'_' + a.tls if a.tls else ''}{'_nozap' if a.no_zap else ''}_{a.explain}.json").write_text(json.dumps(evals, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
