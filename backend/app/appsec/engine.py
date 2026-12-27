"""A3 engine: authorized PASSIVE web security assessment.

Pipeline: authorization gate -> quota -> scope proxy -> (ZAP daemon | degraded mode) -> GET-only crawl through ZAP -> passive alerts +
A3 native checks + transport probe -> normalization/dedupe -> independent confirmation -> (optional) LLM explanation -> findings.

Two result classes, always kept apart (`classification`):
  confirmed_issue      the weakness was reproduced twice by A3's own independent request (configuration observation, NO exploit)
  potential_weakness   reported by a passive scanner/heuristic and not independently confirmed (or not reproducible by A3)
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

import httpx

from app.appsec.authorization import ScanNotAuthorized, authorize_scan
from app.appsec.catalog import CATALOG, OWNER_ONLY, REPAIRABLE
from app.appsec.confirm import Confirmation, confirm_candidates
from app.appsec.crawler import CrawlResult, PassiveCrawler
from app.appsec.egress import USER_AGENT, scoped_client
from app.appsec.explain import explain_findings, fallback_text
from app.appsec.mobsf import get_mobile_scanner
from app.appsec.models import SecurityRequest
from app.appsec.native import Observation, run_native_checks
from app.appsec.normalize import (
    Candidate,
    Normalized,
    group_sources,
    normalize_zap,
    sanitize_evidence,
    sources_from_observations,
)
from app.appsec.quota import Lease, QuotaExceeded, get_quota
from app.appsec.transport import observations_from_probe, probe_tls
from app.appsec.zap import ZapInstance, ZapUnavailable
from app.config.settings import Settings
from app.evidence.redaction import Redactor
from app.evidence.store import EvidenceStore
from app.llm import LLMConfig, LLMError, LLMProvider, ManagedLLM
from app.schemas import AgentId, Finding, FindingCategory, ReproductionInfo, ValidationStatus
from app.security.target_guard import CheckedTarget, TargetPolicy

DISCLAIMER = (
    "Passive security assessment of an explicitly authorized target. Findings are configuration/exposure observations, not proof of "
    "exploitability, and this is not a penetration test. 'confirmed_issue' means an independent request reproduced the observation twice; "
    "everything else is a potential weakness for a human to triage."
)
LIMITATIONS = [
    "Passive only: no active scanning, fuzzing, exploit automation, brute force or form submission is performed or reachable (ZAP's active scan/spider/fuzzer APIs are blocked).",
    "Unauthenticated, anonymous view only: pages behind login, role-specific behaviour and API endpoints that are not linked from crawled pages are not assessed.",
    "Coverage depends on the pages fetched (page/request/time caps apply); a weakness on an unfetched page is not reported.",
    "Passive rules can miss issues that need attack traffic (injection, XSS, access-control flaws, ...). An empty result is NOT a statement that the site is secure.",
    "Version-banner and library alerts (ZAP 20020, 10003) compare banners with a database; back-ported fixes and unused code make them potentially wrong. They are never classified as confirmed.",
    "Confirmation re-observes configuration with A3's own GETs; it does not demonstrate exploitation. Severity is the scanner's rating (or A3's catalog default), not a risk assessment of this business.",
    "TLS legacy-protocol acceptance is probed with a handshake from this machine's TLS stack; if the stack cannot offer TLS 1.0/1.1 the result is inconclusive and nothing is reported.",
    "ZAP is configured with its bundled passive rules (version recorded in the report); rules shipped in later ZAP versions are not covered. Android/APK analysis (MobSF) is not integrated until Phase 7.",
]


def _iso() -> str:
    return datetime.now(UTC).isoformat()


class _State:
    def __init__(self) -> None:
        self.zap: dict[str, Any] = {"status": "not_started"}
        self.crawl: CrawlResult | None = None
        self.normalized = Normalized()
        self.raw_alerts: list[dict[str, Any]] = []
        self.observations: list[Observation] = []
        self.skipped_checks: list[str] = []
        self.transport: dict[str, Any] = {}
        self.transport_keys_seen: list[set[str]] = []
        self.confirmations: dict[str, Confirmation] = {}
        self.confirm_requests = 0
        self.blocked: list[dict] = []
        self.scope: list[str] = []
        self.raw_evidence_id: str | None = None
        self.confirm_evidence_id: str | None = None
        self.stage = "init"


class SecurityEngine:
    def __init__(
        self,
        settings: Settings,
        *,
        provider: LLMProvider | None = None,
        store: EvidenceStore | None = None,
        policy: TargetPolicy | None = None,
        is_cancelled: Callable[[], bool] = lambda: False,
        ownership_secret: str | None = None,
    ) -> None:
        self.s = settings
        self.provider = provider
        self.store = store or EvidenceStore(settings.evidence_dir)
        self.policy = policy or TargetPolicy.from_settings(settings)
        self.is_cancelled = is_cancelled
        self.secret = ownership_secret if ownership_secret is not None else _process_secret(settings)
        self.raw_alerts_sanitized: list[dict[str, Any]] = []
        self._hard_timeout: float | None = None  # tests only: shorten the overall wall-clock limit

    # ------------------------------------------------------------------ run
    async def run(
        self,
        req: SecurityRequest,
        scan_id: str | None = None,
        *,
        preauth: tuple[CheckedTarget, dict[str, Any], Lease | None] | None = None,
    ) -> dict[str, Any]:
        scan_id = scan_id or str(uuid4())
        t0 = time.monotonic()
        redactor = Redactor()
        rep: dict[str, Any] = {
            "scan_id": scan_id,
            "agent": AgentId.A3_SECURITY.value,
            "mode": "passive",
            "started_at": _iso(),
            "target_url": redactor.url(req.target_url),
            "status": "running",
            "disclaimer": DISCLAIMER,
            "limitations": LIMITATIONS,
        }
        lease: Lease | None = None
        try:
            if preauth is not None:
                target, decision, lease = preauth
            else:
                target, decision = await authorize_scan(req, self.policy, self.secret)
                lease = get_quota(self.s).acquire(target.host)
        except ScanNotAuthorized as exc:
            return {
                **rep,
                "status": "rejected",
                "error": f"not authorized: {exc.reason}",
                "finished_at": _iso(),
                "findings": [],
                "summary": _empty_summary(),
            }
        except QuotaExceeded as exc:
            return {
                **rep,
                "status": "rejected",
                "error": exc.reason,
                "finished_at": _iso(),
                "findings": [],
                "summary": _empty_summary(),
            }
        rep["authorization"] = decision
        st = _State()
        hard_timeout = self._hard_timeout or (req.max_seconds + self.s.zap_startup_timeout_seconds + 30)
        try:
            await asyncio.wait_for(
                self._collect(req, scan_id, target, decision, redactor, st, t0), timeout=hard_timeout
            )
        except TimeoutError:
            rep.update(
                status="timed_out",
                error=f"scan exceeded its time limit during stage '{st.stage}'; partial results are reported",
            )
        except ZapUnavailable as exc:
            rep.update(status="failed", error=f"ZAP unavailable (require_zap): {exc.reason}")
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - reported, never swallowed silently
            rep.update(status="failed", error=f"{type(exc).__name__}: {exc}"[:300])
        finally:
            if lease is not None:
                lease.release()
        if self.is_cancelled() and rep["status"] == "running":
            rep["status"] = "cancelled"
        cands = group_sources([*st.normalized.sources, *sources_from_observations(st.observations, redactor)])
        if self.s.security_visitor_view:
            cands = [c for c in cands if c.wtype not in OWNER_ONLY]
            rep["visitor_view"] = True
        explain_info = await self._explain(req, cands, st, redactor)
        findings = self._build_findings(scan_id, cands, st, explain_info)
        if rep["status"] == "running":
            rep["status"] = "completed"
        rep.update(self._report_parts(req, target, st, cands, findings, explain_info, time.monotonic() - t0))
        rep["finished_at"] = _iso()
        return rep

    # ------------------------------------------------------------------ collection
    async def _collect(
        self,
        req: SecurityRequest,
        scan_id: str,
        target: CheckedTarget,
        decision: dict[str, Any],
        redactor: Redactor,
        st: _State,
        t0: float,
    ) -> None:
        # the target's own origin is scoped to ITS port; additional approved hosts get their default web ports only
        scope = {f"{target.host}:{target.port}", *[h for h in decision["scope_hosts"] if h != target.host]}
        st.scope = sorted(scope)
        scope_regex = (
            "^https?://("
            + "|".join(re.escape(e) if ":" in e else re.escape(e) + r"(:80|:443)?" for e in sorted(scope))
            + r")(/.*)?$"
        )
        async with scoped_client(self.policy, scope, st.blocked, timeout=15.0) as (direct, proxy):
            zap: ZapInstance | None = None
            try:
                st.stage = "zap_start"
                try:
                    zap = ZapInstance(
                        self.s,
                        egress_port=proxy.port,
                        scope_regex=scope_regex,
                        is_cancelled=self.is_cancelled,
                    )
                    await zap.start()
                    st.zap = {
                        "status": "ok",
                        "version": zap.version,
                        "startup_seconds": zap.ready_seconds,
                        "bind": "127.0.0.1 (loopback only, random port, per-run API key)",
                        "mode": "passive scan only; active scan/spider/fuzzer APIs blocked",
                    }
                except ZapUnavailable as exc:
                    if req.require_zap:
                        raise
                    st.zap = {
                        "status": "unavailable",
                        "reason": exc.reason,
                        "effect": "degraded run: only A3's native passive checks produced findings; no ZAP alerts",
                    }
                    if zap is not None:
                        await zap.stop()
                    zap = None
                st.stage = "crawl"
                crawl_deadline = time.monotonic() + req.max_seconds * 0.5
                zap_client = None
                if zap is not None:
                    zap_client = httpx.AsyncClient(
                        proxy=zap.proxy_url,
                        trust_env=False,
                        verify=False,
                        follow_redirects=False,
                        timeout=15.0,
                        headers={
                            "User-Agent": USER_AGENT,
                            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                        },
                    )
                try:
                    crawler = PassiveCrawler(
                        zap_client or direct,
                        scope,
                        max_pages=req.max_pages,
                        max_requests=req.max_requests,
                        deadline=crawl_deadline,
                        is_cancelled=self.is_cancelled,
                    )
                    st.crawl = await crawler.run(target.url)
                finally:
                    if zap_client is not None:
                        await zap_client.aclose()
                recs = st.crawl.records
                if zap is not None and not self.is_cancelled():
                    st.stage = "zap_drain"
                    st.zap["passive_queue_drained"] = await zap.drain(min(45.0, req.max_seconds * 0.2))
                    st.stage = "zap_alerts"
                    origins = sorted({f"{u.scheme}://{u.netloc}" for u in (urlsplit(r.url) for r in recs)})
                    alerts: list[dict[str, Any]] = []
                    for o in origins:
                        alerts += await zap.alerts(o)
                    st.normalized = normalize_zap(alerts, redactor)
                    st.zap["rules_enabled"] = sorted(
                        str(r["id"])
                        for r in await zap.scanner_rules()
                        if str(r.get("enabled")).lower() == "true"
                    )
                    st.raw_alerts = alerts
                    self.raw_alerts_sanitized = [_sanitize_alert(a, redactor) for a in alerts]
                    ev = self.store.add(
                        scan_id,
                        "report",
                        {"zap_version": zap.version, "alerts": self.raw_alerts_sanitized},
                        {"role": "zap_raw_alerts", "agent": "a3_security", "alerts": len(alerts)},
                    )
                    st.raw_evidence_id = ev.evidence_id
            finally:
                if zap is not None:
                    st.stage = "zap_stop"
                    await zap.stop()
            if self.is_cancelled():
                return
            st.stage = "native_checks"
            st.observations, st.skipped_checks = run_native_checks(
                st.crawl.records if st.crawl else [], loopback_dev_target=target.dev_local
            )
            st.stage = "transport"
            await self._transport(target, direct, st)
            if req.confirm and not self.is_cancelled():
                st.stage = "confirm"
                cands = group_sources(
                    [*st.normalized.sources, *sources_from_observations(st.observations, redactor)]
                )
                st.confirmations, st.confirm_requests = await confirm_candidates(
                    cands, direct, is_cancelled=self.is_cancelled
                )
                self._confirm_transport(cands, st)
                ev = self.store.add(
                    scan_id,
                    "log",
                    {
                        k: {"status": c.status, "note": c.note, "runs": c.runs}
                        for k, c in st.confirmations.items()
                    },
                    {"role": "independent_confirmation", "agent": "a3_security"},
                )
                st.confirm_evidence_id = ev.evidence_id
            st.stage = "done"

    async def _transport(self, target: CheckedTarget, direct: httpx.AsyncClient, st: _State) -> None:
        origin = target.origin
        if target.dev_local and target.origin.startswith("http://"):
            st.skipped_checks.append("transport.no_tls (loopback development target is plain HTTP by design)")
            return
        if target.origin.startswith("http://"):
            st.observations.append(
                Observation(
                    "transport.no_tls", origin, "", "target is served over http:// only", check_id="N-NO-TLS"
                )
            )
            return
        probes = []
        for _ in range(2):  # two independent handshakes: certificate facts must agree
            try:
                p = await probe_tls(target)
            except (OSError, ValueError) as exc:
                st.transport = {"error": f"{type(exc).__name__}: TLS probe failed"}
                return
            probes.append(p)
            st.transport_keys_seen.append({o.wtype for o in observations_from_probe(p, origin)})
        st.transport = probes[0]
        st.observations += observations_from_probe(probes[0], origin)
        if target.port == 443:
            try:
                r = await direct.get(f"http://{target.host}/")
                loc = r.headers.get("location", "")
                st.transport["http_redirect"] = {"status": r.status_code, "location": loc[:120]}
                if not (r.status_code in (301, 302, 307, 308) and loc.startswith("https://")):
                    st.observations.append(
                        Observation(
                            "transport.no_https_redirect",
                            f"http://{target.host}/",
                            "",
                            f"HTTP responded {r.status_code} without redirecting to HTTPS",
                            check_id="N-NO-REDIRECT",
                        )
                    )
            except (httpx.HTTPError, OSError):
                st.transport["http_redirect"] = {"note": "port 80 not reachable (no HTTP listener observed)"}

    @staticmethod
    def _confirm_transport(cands: list[Candidate], st: _State) -> None:
        for c in cands:
            if c.wtype.startswith("transport.") and st.transport_keys_seen:
                ok = (
                    all(c.wtype in seen for seen in st.transport_keys_seen)
                    or c.wtype == "transport.no_https_redirect"
                )
                st.confirmations[c.key] = Confirmation(
                    "confirmed" if ok else "not_reproduced",
                    "reproduced by two independent TLS handshakes"
                    if ok
                    else "not reproduced by the second handshake",
                )
            elif c.wtype == "transport.no_tls":
                st.confirmations[c.key] = Confirmation(
                    "confirmed", "scheme of the authorized target URL is http"
                )

    # ------------------------------------------------------------------ explanation
    async def _explain(
        self, req: SecurityRequest, cands: list[Candidate], st: _State, redactor: Redactor
    ) -> dict[str, Any]:
        info: dict[str, Any] = {
            "requested": req.use_llm,
            "status": "not_requested",
            "by_index": {},
            "rejected": [],
        }
        if not req.use_llm or not cands:
            return info
        if self.provider is None:
            info["status"] = (
                "blocked: no LLM provider configured (set LLM_PROVIDER=gemini and GEMINI_API_KEY); scanner/catalog text is used instead"
            )
            return info
        items = [self._item_for_llm(c, st) for c in cands]
        llm = ManagedLLM(self.provider, LLMConfig.from_settings(self.s), is_cancelled=self.is_cancelled)
        try:
            res = await explain_findings(llm, items, redactor)
            info.update(
                status="ok",
                provider=getattr(self.provider, "name", "llm"),
                by_index=res["by_index"],
                rejected=res["rejected"],
                injection_phrases_removed=res["injection_phrases_removed"],
                offered=min(len(items), 25),
            )
        except LLMError as exc:
            info["status"] = f"degraded: {type(exc).__name__}; scanner/catalog text is used instead"
        info["usage"] = llm.usage_summary(self.s.llm_price_input_per_mtok, self.s.llm_price_output_per_mtok)
        return info

    @staticmethod
    def _class_of(c: Candidate, st: _State) -> str:
        conf = st.confirmations.get(c.key)
        return "confirmed_issue" if conf is not None and conf.status == "confirmed" else "potential_weakness"

    def _item_for_llm(self, c: Candidate, st: _State) -> dict[str, Any]:
        w = CATALOG[c.wtype]
        ev = next((s.evidence for s in c.sources if s.evidence), "") or next(
            (s.other for s in c.sources if s.other), ""
        )
        sol = next((s.solution for s in c.sources if s.solution), "")
        title = w.title + (f" ('{c.name}')" if c.name else "") + (f" [{c.variant}]" if c.variant else "")
        return {
            "wtype": c.wtype,
            "title": title,
            "classification": self._class_of(c, st),
            "severity": c.severity.value,
            "scanners": sorted(c.source_counts),
            "affected": c.representative_url,
            "occurrences": c.occurrences,
            "evidence": ev,
            "scanner_solution": sol,
        }

    # ------------------------------------------------------------------ findings
    def _build_findings(
        self, scan_id: str, cands: list[Candidate], st: _State, ex: dict[str, Any]
    ) -> list[Finding]:
        out: list[Finding] = []
        for i, c in enumerate(cands):
            w = CATALOG[c.wtype]
            conf = st.confirmations.get(c.key)
            cls = self._class_of(c, st)
            not_reproduced = conf is not None and conf.status == "not_reproduced"
            confidence = 0.9 if cls == "confirmed_issue" else (0.3 if not_reproduced else min(c.score, 0.6))
            sol = next((s.solution for s in c.sources if s.solution), "")
            llm_item = ex["by_index"].get(i)
            text = llm_item or fallback_text(c.wtype, sol)
            title = (
                w.title
                + (f" (cookie '{c.name}')" if c.name else "")
                + (f" [{c.variant}]" if c.variant else "")
            )
            ev_ids = [e for e in (st.raw_evidence_id, st.confirm_evidence_id) if e]
            zap_orig = [
                {
                    k: s.__dict__[k]
                    for k in (
                        "original_id",
                        "alert_ref",
                        "message_id",
                        "risk",
                        "confidence",
                        "cwe",
                        "wasc",
                        "method",
                        "param",
                    )
                }
                for s in c.sources
                if s.source == "zap"
            ]
            out.append(
                Finding(
                    scan_id=scan_id,
                    title=title,
                    description=text["explanation"],
                    category=FindingCategory.SECURITY,
                    source_agent=AgentId.A3_SECURITY,
                    severity=c.severity,
                    confidence=round(confidence, 2),
                    affected_resource=c.representative_url,
                    evidence_ids=ev_ids,
                    reproduction=ReproductionInfo(
                        steps=[
                            f"Passive scan of {c.scope_value} (GET requests only)",
                            *([f"Independent confirmation: {conf.note}"] if conf else []),
                        ],
                        expected="the security control/configuration described by the cited rule",
                        actual=(next((s.evidence for s in c.sources if s.evidence), "") or w.title)[:300],
                        environment={
                            "security": {
                                "classification": cls,
                                "wtype": c.wtype,
                                "rule": w.rule,
                                "cwe": w.cwe,
                                "scope": w.scope,
                                "severity_basis": "scanner rating"
                                if "zap" in c.source_counts
                                else "A3 catalog default",
                                "occurrences": c.occurrences,
                                "affected_urls": c.urls,
                                "source_counts": c.source_counts,
                                "sources": [s.to_dict() for s in c.sources[:12]],
                                "zap_original_alerts": zap_orig[:12],
                                "confirmation": {
                                    "status": conf.status if conf else "not_attempted",
                                    "note": conf.note if conf else "confirmation disabled",
                                    "runs": (conf.runs if conf else [])[:4],
                                },
                                "explanation": {
                                    "source": f"llm:{ex.get('provider', 'llm')}"
                                    if llm_item
                                    else "scanner_and_catalog",
                                    "text": text["explanation"],
                                    "why_it_matters": text["why_it_matters"],
                                    "caveats": text.get("caveats", ""),
                                },
                                "remediation": text["remediation"],
                                "scanner_solution": sol,
                                "repair_candidate": c.wtype in REPAIRABLE and cls == "confirmed_issue",
                                "security_sensitive": True,
                                "passive_only": True,
                                "disclaimer": DISCLAIMER,
                            }
                        },
                    ),
                    validation_status=ValidationStatus.INCONCLUSIVE
                    if not_reproduced
                    else ValidationStatus.UNVALIDATED,
                    repair_eligible=False,
                )
            )
        return out

    # ------------------------------------------------------------------ report
    def _report_parts(
        self,
        req: SecurityRequest,
        target: CheckedTarget,
        st: _State,
        cands: list[Candidate],
        findings: list[Finding],
        ex: dict[str, Any],
        seconds: float,
    ) -> dict[str, Any]:
        recs = st.crawl.records if st.crawl else []
        by_class = Counter(f.reproduction.environment["security"]["classification"] for f in findings)
        by_sev = Counter(f.severity.value for f in findings)
        ok, why = get_mobile_scanner(self.s).availability()
        n = st.normalized
        return {
            "findings": [json.loads(f.model_dump_json()) for f in findings],
            "summary": {
                "findings": len(findings),
                "confirmed_issue": by_class.get("confirmed_issue", 0),
                "potential_weakness": by_class.get("potential_weakness", 0),
                "by_severity": dict(by_sev),
                "duplicates_merged": max(0, sum(c.occurrences for c in cands) - len(cands)),
                "raw_zap_alerts": n.raw_alert_count,
                "false_positive_alerts_dropped": n.false_positives,
            },
            "scanners": {
                "zap": st.zap,
                "mobsf": {"status": "available" if ok else "unavailable", "reason": why},
            },
            "coverage": {
                "pages_fetched": len(recs),
                "requests_made": (st.crawl.requests_made if st.crawl else 0),
                "confirmation_requests": st.confirm_requests,
                "stop_reason": st.crawl.stop_reason if st.crawl else None,
                "scope": st.scope,
                "urls": [r.url for r in recs][:60],
                "skipped_urls": (st.crawl.skipped if st.crawl else [])[:30],
                "skipped_checks": st.skipped_checks,
                "blocked_requests": st.blocked[:30],
                "transport": st.transport,
                "informational_alerts": n.informational,
                "unmapped_alerts": n.unmapped,
                "raw_alerts_evidence_id": st.raw_evidence_id,
                "confirmation_evidence_id": st.confirm_evidence_id,
                "seconds": round(seconds, 1),
            },
            "explanation": {k: v for k, v in ex.items() if k != "by_index"}
            | {"items_explained_by_llm": len(ex["by_index"])},
        }


def _empty_summary() -> dict[str, Any]:
    return {
        "findings": 0,
        "confirmed_issue": 0,
        "potential_weakness": 0,
        "by_severity": {},
        "duplicates_merged": 0,
        "raw_zap_alerts": 0,
        "false_positive_alerts_dropped": 0,
    }


def _sanitize_alert(a: dict[str, Any], redactor: Redactor) -> dict[str, Any]:
    out = dict(a)
    for k in ("evidence", "other", "attack", "solution"):
        if k in out:
            out[k] = sanitize_evidence(str(out[k]), redactor, 600)
    out["url"] = redactor.url(str(out.get("url", "")))
    out.pop("nodeName", None)
    return out


_SECRET: str | None = None


def _process_secret(settings: Settings) -> str:
    global _SECRET
    if settings.security_ownership_secret:
        return settings.security_ownership_secret
    if _SECRET is None:
        import secrets

        _SECRET = secrets.token_hex(24)
    return _SECRET


def write_report(settings: Settings, report: dict[str, Any]) -> Path:
    d = Path(settings.reports_dir)
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"security-{report['scan_id']}.json"
    p.write_text(json.dumps(report, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    return p
