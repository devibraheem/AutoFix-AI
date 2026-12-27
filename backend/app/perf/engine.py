"""A4 engine: real Lighthouse lab measurements (repeated, sequential, in a restricted worker), variability, evidence-linked findings.

Result classes (kept apart in every finding and report):
  measured_defect           a metric is beyond its published threshold in a STABLE series of runs (lab indicator, not a field verdict)
  optimization_opportunity  a Lighthouse audit reports estimated savings in most runs (estimate from Lighthouse's simulation, not a guarantee)
  uncertain                 unstable series, too little data, or a metric that could not be measured (never replaced by a made-up value)
Lab measurements and real-user field data are separate; field data is `unavailable` unless a source really returned it.
"""

from __future__ import annotations

import json
import time
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from app.appsec.egress import ScopedEgressProxy
from app.appsec.quota import Lease, QuotaExceeded, ScanQuota
from app.config.settings import Settings
from app.evidence.redaction import Redactor
from app.evidence.store import EvidenceStore
from app.llm import LLMConfig, LLMError, LLMProvider, ManagedLLM
from app.perf.catalog import (
    DISCLAIMER,
    METRICS,
    OPPORTUNITIES,
    PRIMARY,
    SEVERITY_ORDER,
    TOTAL_BYTES_CONVENTION,
)
from app.perf.explain import explain_findings, fallback_recommendations
from app.perf.extract import extract_run
from app.perf.lighthouse import (
    LighthouseRunError,
    LighthouseTool,
    LighthouseUnavailable,
    locate,
    reduce_report,
    run_lighthouse,
)
from app.perf.models import PerfRequest
from app.perf.stats import stability, summarize
from app.schemas import AgentId, Finding, FindingCategory, ReproductionInfo, Severity, ValidationStatus
from app.security.target_guard import CheckedTarget, TargetNotAllowed, TargetPolicy, acheck_url

LIMITATIONS = [
    "Lab measurements from Lighthouse in THIS environment: simulated throttling (Lantern) on a possibly loaded or faster/slower machine, not real devices or networks. Compare runs on the same machine only.",
    "Core Web Vitals thresholds are defined for real-user (field) data; A4 applies them to lab data as indicators. INP is a field metric and is not measured (TBT is the lab proxy).",
    "Real-user field data is not collected: it is reported as unavailable unless a source returned it (the Lighthouse CLI has none for local or unpublished origins).",
    "Estimated savings are Lighthouse's simulated estimates, not guaranteed gains; several audits overlap (savings are not additive).",
    "Only the page load of the given URLs (cold cache, no login, no interaction) is measured; behaviour after interaction, in other viewports or on other pages is not covered.",
    "The browser runs behind A4's scope-restricted egress proxy (the SSRF guarantees of the earlier phases); the proxy adds a small, constant latency to every run. Lighthouse's CPU benchmark index and run warnings are recorded so a machine under load is visible.",
    "Isolation from other AutoFix workloads is enforced in this process only (workload gate); other programs on the machine can still disturb a run.",
    "Android performance (startup, responsiveness, resource usage) is an adapter interface only until Phase 7.",
]
_CONSISTENT = 2 / 3  # a defect/opportunity must show in at least this share of the successful runs


def _iso() -> str:
    return datetime.now(UTC).isoformat()


_perf_quota: ScanQuota | None = None


def get_perf_quota(settings: Settings) -> ScanQuota:
    global _perf_quota
    if _perf_quota is None:
        _perf_quota = ScanQuota(
            max_concurrent=1,
            per_host_per_hour=settings.perf_audits_per_host_per_hour,
            per_day=settings.perf_audits_per_day,
        )
    return _perf_quota


def reset_perf_quota() -> None:
    global _perf_quota
    _perf_quota = None


def _fmt(metric: str, v: float) -> str:
    if metric == "CLS":
        return f"{v:.3f}"
    return f"{v / 1000:.2f} s" if v >= 1000 else f"{v:.0f} ms"


def _kb(b: float) -> str:
    return f"{b / 1024:.0f} KiB"


class PerfEngine:
    def __init__(
        self,
        settings: Settings,
        *,
        provider: LLMProvider | None = None,
        store: EvidenceStore | None = None,
        policy: TargetPolicy | None = None,
        is_cancelled: Callable[[], bool] = lambda: False,
        tool: LighthouseTool | None = None,
    ) -> None:
        self.s = settings
        self.provider = provider
        self.store = store or EvidenceStore(settings.evidence_dir)
        self.policy = policy or TargetPolicy.from_settings(settings)
        self.is_cancelled = is_cancelled
        self._tool = tool

    # ------------------------------------------------------------------ run
    async def run(
        self,
        req: PerfRequest,
        scan_id: str | None = None,
        *,
        preauth: tuple[CheckedTarget, Lease | None] | None = None,
        conditions: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        scan_id = scan_id or str(uuid4())
        t0 = time.monotonic()
        redactor = Redactor()
        rep: dict[str, Any] = {
            "scan_id": scan_id,
            "agent": AgentId.A4_PERFORMANCE.value,
            "started_at": _iso(),
            "target_url": redactor.url(req.target_url),
            "status": "running",
            "disclaimer": DISCLAIMER,
            "limitations": LIMITATIONS,
            "findings": [],
            "summary": _empty_summary(),
        }
        lease: Lease | None = None
        try:
            if preauth is not None:
                target, lease = preauth
            else:
                if not req.attestation:
                    return {
                        **rep,
                        "status": "rejected",
                        "error": "attestation must be true: you must be authorized to test this target",
                        "finished_at": _iso(),
                    }
                target = await acheck_url(req.target_url, self.policy)
                lease = get_perf_quota(self.s).acquire(target.host)
        except TargetNotAllowed as exc:
            return {
                **rep,
                "status": "rejected",
                "error": f"target not allowed: {exc.reason}",
                "finished_at": _iso(),
            }
        except QuotaExceeded as exc:
            return {**rep, "status": "rejected", "error": exc.reason, "finished_at": _iso()}
        try:
            return await self._measure(req, scan_id, target, rep, t0, redactor, conditions or {})
        finally:
            if lease is not None:
                lease.release()

    async def _measure(
        self,
        req: PerfRequest,
        scan_id: str,
        target: CheckedTarget,
        rep: dict[str, Any],
        t0: float,
        redactor: Redactor,
        conditions: dict[str, Any],
    ) -> dict[str, Any]:
        try:
            tool = self._tool or locate(self.s)
        except LighthouseUnavailable as exc:
            return {
                **rep,
                "status": "unavailable",
                "error": f"Lighthouse unavailable: {exc.reason}",
                "finished_at": _iso(),
                "measurement": {"tool": {"status": "unavailable", "reason": exc.reason}},
            }
        urls, skipped = [target.url], []
        for u in req.pages:
            try:
                other = await acheck_url(u, self.policy)
            except TargetNotAllowed as exc:
                skipped.append({"url": redactor.url(u), "reason": exc.reason})
                continue
            if other.origin != target.origin:
                skipped.append({"url": redactor.url(u), "reason": "not the same origin as the target"})
            elif other.url not in urls:
                urls.append(other.url)
        blocked: list[dict] = []
        proxy = ScopedEgressProxy(self.policy, {f"{target.host}:{target.port}"}, on_block=blocked.append)
        port = await proxy.start()
        pages: list[dict[str, Any]] = []
        status = "running"
        error: str | None = None
        deadline = t0 + req.max_seconds
        try:
            for url in urls:
                runs: list[dict[str, Any]] = []
                failures: list[dict[str, Any]] = []
                evidence_ids: list[str] = []
                for i in range(req.runs):
                    if self.is_cancelled():
                        status = "cancelled"
                        break
                    left = deadline - time.monotonic()
                    if left < 20:
                        status, error = (
                            "timed_out",
                            f"the {req.max_seconds}s measurement budget ran out after {len(runs)} successful run(s) of {url}",
                        )
                        break
                    try:
                        raw = await run_lighthouse(
                            tool,
                            url,
                            form_factor=req.form_factor,
                            proxy_port=port,
                            timeout=min(req.run_timeout_seconds, left),
                            is_cancelled=self.is_cancelled,
                        )
                    except LighthouseRunError as exc:
                        if exc.code == "CANCELLED":
                            status = "cancelled"
                            break
                        failures.append({"run": i + 1, "code": exc.code, "reason": exc.reason})
                        continue
                    reduced = reduce_report(raw)
                    run = extract_run(reduced, redactor)
                    run["run"] = i + 1
                    ev = self.store.add(
                        scan_id,
                        "report",
                        reduced,
                        {
                            "role": "lighthouse_raw",
                            "agent": "a4_performance",
                            "run": i + 1,
                            "url": redactor.url(url),
                        },
                    )
                    evidence_ids.append(ev.evidence_id)
                    runs.append(run)
                pages.append({"url": url, "runs": runs, "failures": failures, "evidence_ids": evidence_ids})
                if status in ("cancelled", "timed_out"):
                    break
        finally:
            await proxy.stop()
        ok_runs = sum(len(p["runs"]) for p in pages)
        if status == "running":
            status = "completed" if ok_runs else "failed"
            if not ok_runs:
                error = "no Lighthouse run produced usable metrics: " + "; ".join(
                    f"{f['code']}: {f['reason']}"[:200] for p in pages for f in p["failures"][:2]
                )
        agg = [self._aggregate(p, req) for p in pages]
        findings = self._findings(scan_id, agg, req)
        explain = await self._explain(req, findings, agg, redactor)
        findings = self._apply_explanations(findings, explain)
        by_class = Counter(f.reproduction.environment["performance"]["classification"] for f in findings)
        unavailable = sorted({m for a in agg for m, v in a["metrics"].items() if not v["available"]})
        rep.update(
            status=status,
            finished_at=_iso(),
            error=error,
            findings=[json.loads(f.model_dump_json()) for f in findings],
            summary={
                "findings": len(findings),
                "measured_defect": by_class.get("measured_defect", 0),
                "optimization_opportunity": by_class.get("optimization_opportunity", 0),
                "uncertain": by_class.get("uncertain", 0),
                "pages": len(agg),
                "successful_runs": ok_runs,
                "failed_runs": sum(len(p["failures"]) for p in pages),
                "metrics_unavailable": unavailable,
            },
            measurement={
                "tool": {
                    "status": "ok",
                    "lighthouse": tool.version,
                    "node": Path(tool.node).name,
                    "chrome": Path(tool.chrome).parts[-3]
                    if len(Path(tool.chrome).parts) > 3
                    else tool.chrome,
                },
                "form_factor": req.form_factor,
                "runs_requested": req.runs,
                "sequential": True,
                "network_path": "scope-restricted egress proxy (constant added latency)",
                "controlled_conditions": {
                    "exclusive_workload_gate": bool(conditions),
                    **conditions,
                    "cpu_benchmark_indices": [
                        r["environment"]["cpu_benchmark_index"] for p in pages for r in p["runs"]
                    ],
                },
                "seconds": round(time.monotonic() - t0, 1),
            },
            pages=agg,
            skipped_pages=skipped,
            blocked_requests=blocked[:30],
            field_data={
                "status": "unavailable",
                "reason": "no real-user (field) data source: lab and field data are never mixed; the Lighthouse CLI returns none for local/unpublished origins",
            }
            if all(a["field_data"]["status"] == "unavailable" for a in agg)
            else {"status": "available_for_some_pages", "see": "pages[].field_data"},
            explanation={k: v for k, v in explain.items() if k != "by_index"}
            | {"items_explained_by_llm": len(explain["by_index"])},
        )
        return rep

    # ------------------------------------------------------------------ aggregation
    @staticmethod
    def _aggregate(page: dict[str, Any], req: PerfRequest) -> dict[str, Any]:
        runs = page["runs"]
        metrics: dict[str, Any] = {}
        for m in METRICS:
            vals = [r["metrics"][m]["value"] for r in runs if r["metrics"][m]["available"]]
            reasons = sorted(
                {r["metrics"][m].get("reason", "") for r in runs if not r["metrics"][m]["available"]}
            )
            if not vals:
                metrics[m] = {
                    "available": False,
                    "reason": reasons[0] if reasons else "no successful run",
                    "runs_available": 0,
                }
                continue
            s = summarize(vals)
            metrics[m] = {
                "available": True,
                "summary": s,
                "stability": stability(m, s, METRICS[m][2]),
                "runs_available": len(vals),
                "unit": METRICS[m][1],
                "good": METRICS[m][2],
                "poor": METRICS[m][3],
                "source": METRICS[m][4],
            }
        opps: dict[str, Any] = {}
        for aid in OPPORTUNITIES:
            present = [r["opportunities"][aid] for r in runs if aid in r["opportunities"]]
            if present:
                opps[aid] = {
                    "runs_present": len(present),
                    "savings_ms": summarize([p["savings_ms"] for p in present]),
                    "savings_bytes": summarize([float(p["savings_bytes"]) for p in present]),
                    "scores": [p["score"] for p in present],
                    "top_items": present[0]["top_items"],
                    "display": present[0]["display"],
                    "lighthouse_description": present[0]["lighthouse_description"],
                }
        transfer = [
            float(r["resources"]["total_transfer_bytes"])
            for r in runs
            if r["resources"].get("total_transfer_bytes")
        ]
        reqs = [
            float(r["resources"]["total_requests"])
            for r in runs
            if r["resources"].get("total_requests") is not None
        ]
        env = runs[0]["environment"] if runs else {}
        warns = sorted({w for r in runs for w in r["environment"]["lighthouse_run_warnings"]})
        return {
            "url": page["url"],
            "runs_ok": len(runs),
            "runs_failed": len(page["failures"]),
            "failures": page["failures"],
            "metrics": metrics,
            "opportunities": opps,
            "resources": {
                "transfer_bytes": summarize(transfer) if transfer else {"n": 0},
                "requests": summarize(reqs) if reqs else {"n": 0},
                "by_type": runs[0]["resources"]["by_type"] if runs else {},
                "largest": runs[0]["resources"]["largest"] if runs else [],
            },
            "environment": env,
            "performance_scores": [r["performance_score"] for r in runs],
            "run_warnings": warns,
            "cpu_benchmark_index": summarize(
                [
                    float(r["environment"]["cpu_benchmark_index"])
                    for r in runs
                    if r["environment"].get("cpu_benchmark_index")
                ]
            )
            if runs
            else {"n": 0},
            "field_data": runs[0]["field_data"]
            if runs
            else {"status": "unavailable", "reason": "no successful run"},
            "evidence_ids": page["evidence_ids"],
            "per_run": [
                {
                    "run": r["run"],
                    **{m: (v["value"] if v["available"] else None) for m, v in r["metrics"].items()},
                }
                for r in runs
            ],
        }

    # ------------------------------------------------------------------ findings
    def _findings(self, scan_id: str, agg: list[dict[str, Any]], req: PerfRequest) -> list[Finding]:
        out: list[Finding] = []
        for a in agg:
            if not a["runs_ok"]:
                continue
            n = a["runs_ok"]
            env = a["environment"]
            profile = (
                f"Lighthouse {env.get('lighthouse_version')}, {env.get('form_factor')}, {env.get('throttling_method')} throttling "
                f"(rtt {env['throttling']['rttMs']} ms, {env['throttling']['throughputKbps'] / 1000:.1f} Mbps, CPU x{env['throttling']['cpuSlowdownMultiplier']}), {n} run(s)"
            )
            unavailable = {
                m: v["reason"] for m, v in a["metrics"].items() if not v["available"] and m in PRIMARY
            }
            if unavailable:
                out.append(
                    self._finding(
                        scan_id,
                        a,
                        profile,
                        "uncertain",
                        "perf.measurement_unavailable",
                        "Metrics could not be measured",
                        Severity.INFO,
                        0.3,
                        {"unavailable": unavailable},
                        [],
                        "Lighthouse did not produce: "
                        + ", ".join(sorted(unavailable))
                        + ". They are reported as unavailable, not as zero.",
                        None,
                    )
                )
            for m, info in a["metrics"].items():
                if not info["available"]:
                    continue
                s, good, poor = info["summary"], info["good"], info["poor"]
                med = s["median"]
                limit = good if m in PRIMARY else poor
                if med <= limit:
                    continue
                share = sum(1 for v in s["values"] if v > limit) / s["n"]
                stab = info["stability"]
                level = "poor" if med > poor else "needs improvement"
                sev = (
                    (Severity.HIGH if med > 2 * poor else Severity.MEDIUM)
                    if level == "poor"
                    else Severity.LOW
                )
                if share < _CONSISTENT:
                    cls, conf = "uncertain", 0.3
                elif stab == "unstable":
                    cls, conf = "uncertain", 0.3
                elif s["n"] >= 3:
                    cls, conf = "measured_defect", 0.8
                elif s["n"] == 2:
                    cls, conf = "measured_defect", 0.7
                else:
                    cls, conf = "measured_defect", 0.5
                causes = [
                    aid for aid, o in OPPORTUNITIES.items() if m in o.metrics and aid in a["opportunities"]
                ]
                facts = {
                    "metric": m,
                    "median": med,
                    "values": s["values"],
                    "good_threshold": good,
                    "poor_threshold": poor,
                    "level": level,
                    "stability": stab,
                    "cv": s["cv"],
                    "runs_over_threshold": f"{round(share * s['n'])}/{s['n']}",
                    "threshold_source": info["source"],
                }
                title = f"{m} {_fmt(m, med)} is in the '{level}' band (good <= {_fmt(m, good)}, poor > {_fmt(m, poor)})"
                note = f"Lab median of {s['n']} run(s): {_fmt(m, med)} (range {_fmt(m, s['min'])} to {_fmt(m, s['max'])}, variability {s['cv'] * 100:.1f}% = {stab})."
                out.append(
                    self._finding(
                        scan_id,
                        a,
                        profile,
                        cls,
                        f"perf.metric.{m.lower()}",
                        title,
                        sev,
                        conf,
                        facts,
                        causes,
                        note,
                        None,
                    )
                )
            # opportunities
            for aid, o in a["opportunities"].items():
                spec = OPPORTUNITIES[aid]
                tbt = a["metrics"]["TBT"]
                if aid == "long-tasks" and tbt["available"] and tbt["summary"]["median"] <= tbt["good"]:
                    continue  # a diagnostic of TBT: only meaningful when TBT itself is beyond "good" (a stray unattributable task is noise)
                ms, by = o["savings_ms"]["median"], o["savings_bytes"]["median"]
                scores = [x for x in o["scores"] if x is not None]
                flagged = (ms >= max(spec.min_ms, 1) or by >= max(spec.min_bytes, 1)) or (
                    spec.min_ms == 0 and spec.min_bytes == 0 and bool(scores) and max(scores) < 1
                )
                if not flagged or o["runs_present"] / n < _CONSISTENT:
                    continue
                sev = (
                    Severity.MEDIUM
                    if (ms >= 1000 or by >= 500_000)
                    else Severity.LOW
                    if (ms >= 300 or by >= 100_000)
                    else Severity.INFO
                )
                conf = 0.7 if o["runs_present"] == n and n >= 2 else 0.5
                facts = {
                    "audit": aid,
                    "estimated_savings_ms": ms,
                    "estimated_savings_bytes": by,
                    "runs_present": f"{o['runs_present']}/{n}",
                    "top_items": o["top_items"],
                    "lighthouse_display": o["display"],
                    "lighthouse_note": o["lighthouse_description"],
                    "estimate": "Lighthouse simulation, not a guarantee",
                    "metric_medians": {
                        m: v["summary"]["median"]
                        for m, v in a["metrics"].items()
                        if v["available"] and m in ("FCP", "LCP", "TBT", "CLS")
                    },
                }
                title = spec.title + (
                    f" (est. {_fmt('LCP', ms)} / {_kb(by)})"
                    if ms and by
                    else f" (est. {_fmt('LCP', ms)})"
                    if ms
                    else f" (est. {_kb(by)})"
                    if by
                    else ""
                )
                out.append(
                    self._finding(
                        scan_id,
                        a,
                        profile,
                        "optimization_opportunity",
                        spec.wtype,
                        title,
                        sev,
                        conf,
                        facts,
                        [],
                        spec.remediation,
                        aid,
                    )
                )
            # payload weight (A4 convention)
            tb = a["resources"]["transfer_bytes"]
            if tb.get("n") and tb["median"] > TOTAL_BYTES_CONVENTION:
                facts = {
                    "total_transfer_bytes_median": tb["median"],
                    "values": tb["values"],
                    "convention_threshold_bytes": TOTAL_BYTES_CONVENTION,
                    "by_type": a["resources"]["by_type"],
                    "largest": a["resources"]["largest"],
                    "requests_median": a["resources"]["requests"].get("median"),
                }
                out.append(
                    self._finding(
                        scan_id,
                        a,
                        profile,
                        "measured_defect",
                        "perf.resource.heavy_payload",
                        f"Page transfers {tb['median'] / 1_000_000:.1f} MB over {a['resources']['requests'].get('median', '?'):.0f} requests (A4 convention: > 1.6 MB is heavy)",
                        Severity.MEDIUM if tb["median"] > 3_000_000 else Severity.LOW,
                        0.8 if n >= 3 else 0.6,
                        facts,
                        [],
                        "Reduce transferred bytes: compress and resize images, remove unused code, enable text compression.",
                        None,
                    )
                )
        out.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.title))
        return out

    def _finding(
        self,
        scan_id: str,
        a: dict[str, Any],
        profile: str,
        cls: str,
        wtype: str,
        title: str,
        sev: Severity,
        conf: float,
        facts: dict[str, Any],
        causes: list[str],
        note: str,
        audit: str | None,
    ) -> Finding:
        spec = OPPORTUNITIES.get(audit) if audit else None
        return Finding(
            scan_id=scan_id,
            title=title[:200],
            description=note,
            category=FindingCategory.PERFORMANCE,
            source_agent=AgentId.A4_PERFORMANCE,
            severity=sev,
            confidence=round(conf, 2),
            affected_resource=a["url"],
            evidence_ids=list(a["evidence_ids"]),
            reproduction=ReproductionInfo(
                steps=[
                    f"Measure {a['url']} with {profile} (sequential runs, cold cache, scope-restricted network)"
                ],
                expected="metric within its 'good' threshold / no avoidable load cost",
                actual=note[:300],
                environment={
                    "performance": {
                        "classification": cls,
                        "wtype": wtype,
                        "audit": audit,
                        "facts": facts,
                        "causes": causes,
                        "lab_data": True,
                        "field_data": a["field_data"],
                        "measurement_profile": profile,
                        "runs_ok": a["runs_ok"],
                        "runs_failed": a["runs_failed"],
                        "run_warnings": a["run_warnings"],
                        "remediation": [spec.remediation] if spec else [note],
                        "repair_candidate": bool(
                            spec and spec.repairable and cls == "optimization_opportunity"
                        ),
                        "evidence_refs": {},
                        "explanation": {
                            "source": "catalog_and_lighthouse",
                            "summary": note,
                            "recommendations": [],
                        },
                        "disclaimer": DISCLAIMER,
                    }
                },
            ),
            validation_status=ValidationStatus.INCONCLUSIVE
            if cls == "uncertain"
            else ValidationStatus.UNVALIDATED,
            repair_eligible=False,
        )

    # ------------------------------------------------------------------ explanation (evidence-linked)
    async def _explain(
        self, req: PerfRequest, findings: list[Finding], agg: list[dict[str, Any]], redactor: Redactor
    ) -> dict[str, Any]:
        info: dict[str, Any] = {
            "requested": req.use_llm,
            "status": "not_requested",
            "by_index": {},
            "rejected": [],
        }
        if not req.use_llm or not findings:
            return info
        if self.provider is None:
            info["status"] = (
                "blocked: no LLM provider configured (set LLM_PROVIDER=gemini and GEMINI_API_KEY); catalog/Lighthouse text is used instead"
            )
            return info
        llm = ManagedLLM(self.provider, LLMConfig.from_settings(self.s), is_cancelled=self.is_cancelled)
        try:
            res = await explain_findings(
                llm,
                [
                    f.reproduction.environment["performance"]
                    | {"title": f.title, "severity": f.severity.value}
                    for f in findings
                ],
                redactor,
            )
            info.update(
                status="ok",
                provider=getattr(self.provider, "name", "llm"),
                by_index=res["by_index"],
                rejected=res["rejected"],
                offered=res["offered"],
                injection_phrases_removed=res["injection_phrases_removed"],
            )
        except LLMError as exc:
            info["status"] = f"degraded: {type(exc).__name__}; catalog/Lighthouse text is used instead"
        info["usage"] = llm.usage_summary(self.s.llm_price_input_per_mtok, self.s.llm_price_output_per_mtok)
        return info

    @staticmethod
    def _apply_explanations(findings: list[Finding], ex: dict[str, Any]) -> list[Finding]:
        for i, f in enumerate(findings):
            p = f.reproduction.environment["performance"]
            refs, recs = fallback_recommendations(p)
            p["evidence_refs"] = refs
            item = ex["by_index"].get(i)
            if item:
                p["explanation"] = {
                    "source": f"llm:{ex.get('provider', 'llm')}",
                    "summary": item["summary"],
                    "recommendations": item["recommendations"],
                    "caveats": item.get("caveats", ""),
                }
                f.description = item["summary"]
            else:
                p["explanation"] = {
                    "source": "catalog_and_lighthouse",
                    "summary": f.description,
                    "recommendations": recs,
                    "caveats": "",
                }
        return findings


def _empty_summary() -> dict[str, Any]:
    return {
        "findings": 0,
        "measured_defect": 0,
        "optimization_opportunity": 0,
        "uncertain": 0,
        "pages": 0,
        "successful_runs": 0,
        "failed_runs": 0,
        "metrics_unavailable": [],
    }


def write_report(settings: Settings, report: dict[str, Any]) -> Path:
    d = Path(settings.reports_dir)
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"performance-{report['scan_id']}.json"
    p.write_text(json.dumps(report, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    return p
