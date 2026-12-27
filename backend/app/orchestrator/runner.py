"""OrchestratorRunner: wires settings, LLM, browser session, agents and the LangGraph workflow; produces a report."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any
from uuid import uuid4

from app.agents.validation_agent.agent import apply_decision
from app.appsec.models import AuthorizationEvidence, SecurityRequest
from app.config.settings import Settings
from app.evidence.collector import now_iso
from app.evidence.redaction import Redactor
from app.evidence.store import EvidenceStore
from app.hci.models import HciRequest
from app.llm import LLMConfig, LLMProvider, ManagedLLM
from app.orchestrator.dispatch import (
    AssessPagesArgs,
    ClickControlArgs,
    Dispatcher,
    MeasurePagesArgs,
    PassiveScanArgs,
    ValidateFindingArgs,
    VisitLinkArgs,
    implemented_agents,
)
from app.orchestrator.graph import OState, Runtime, build_graph
from app.orchestrator.models import OrchestratorRunCreate
from app.orchestrator.planner import HeuristicPlanner, LLMPlanner
from app.perf.models import PerfRequest
from app.research.aibv.cost import CostModel
from app.research.aibv.engine import AIBVEngine, EngineConfig
from app.research.aibv.matrix import TEST_IDS
from app.research.aibv.tools import default_tools
from app.research.aibv.types import Expectations, ValidationContext
from app.schemas import AgentId, Finding
from app.security.target_guard import TargetNotAllowed, TargetPolicy, acheck_url
from app.tools.browser_session import BrowserSession

LIMITATIONS = [
    "Findings are suspected defects until A5 (AIBV) validates them; only functional/runtime findings are routed to AIBV.",
    "A2 (HCI), A3 (security) and A4 (performance) are advisory when selected: their findings are held, never sent to AIBV, never auto-confirmed. A3 only runs with "
    "authorization evidence and only PASSIVELY. A4 runs real Lighthouse audits, and an orchestrated run that selects A4 runs ALONE (exclusive workload gate). A6 (repair) "
    "and A7 (verification) are not orchestrator tools; repair is started on demand through /api/repair after developer (and, for security, additional) approval.",
    "The LLM only chooses among options the orchestrator offers; it has no tool, URL, selector or shell access.",
    "Sanitisation reduces but cannot eliminate prompt-injection exposure; the structural allowlist is the real control.",
    "Scan state lives in memory; evidence/reports are on local disk.",
]


class OrchestratorRunner:
    def __init__(
        self,
        settings: Settings,
        *,
        provider: LLMProvider | None = None,
        llm_config: LLMConfig | None = None,
        is_cancelled: Callable[[], bool] = lambda: False,
        expectations: Expectations | None = None,
        prefilled_findings: list[Finding] | None = None,
        evidence_store: EvidenceStore | None = None,
        on_state: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.settings = settings
        self.on_state = (
            on_state  # product layer: called with every streamed graph state (real progress events)
        )
        self.provider = provider
        self.llm_config = llm_config or LLMConfig.from_settings(settings)
        self.is_cancelled = is_cancelled
        self.expectations = expectations or Expectations()
        self.prefilled = prefilled_findings or []
        self.store = evidence_store or EvidenceStore(settings.evidence_dir)
        self.reports_dir = Path(settings.reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.policy = TargetPolicy.from_settings(settings)
        self._security_auth: AuthorizationEvidence | None = None

    async def run(self, req: OrchestratorRunCreate, scan_id: str | None = None) -> dict[str, Any]:
        if not req.attestation:
            raise PermissionError("attestation must be true: you must be authorized to test this target")
        scan_id = scan_id or str(uuid4())
        self._security_auth = req.security_authorization
        try:
            target = await acheck_url(req.target_url, self.policy)
        except TargetNotAllowed as exc:
            raise PermissionError(f"target not allowed: {exc.reason}") from exc
        t0 = time.monotonic()
        started = now_iso()
        redactor = Redactor()
        available = implemented_agents()
        selected = [a for a in req.selected_agents if a in available]
        unavailable = sorted(
            {a.value for a in AgentId if a not in available}
            | {a.value for a in req.selected_agents if a not in available}
        )
        llm: ManagedLLM | None = None
        planner: LLMPlanner | None = None
        if req.use_llm and self.provider is not None:
            llm = ManagedLLM(self.provider, self.llm_config, is_cancelled=self.is_cancelled)
            loader = self._screenshot_loader(scan_id) if self.llm_config.send_screenshots else None
            planner = LLMPlanner(llm, redactor, loader)

        final: OState = {}
        status = "completed"
        error: str | None = None
        async with BrowserSession(
            scan_id=scan_id, target=target, policy=self.policy, store=self.store, redactor=redactor
        ) as session:
            engine = AIBVEngine(default_tools(), CostModel.load(TEST_IDS), EngineConfig())
            rt = Runtime(
                scan_id=scan_id,
                target=target,
                policy=self.policy,
                store=self.store,
                session=session,
                dispatcher=Dispatcher({}, available),
                budget=req.budget,
                redactor=redactor,
                heuristic=HeuristicPlanner(),
                planner=planner,
                llm=llm,
                expectations=self.expectations,
                prefilled=self.prefilled,
                is_cancelled=self.is_cancelled,
            )
            rt.dispatcher.handlers = self._handlers(rt, engine)
            graph = build_graph(rt)
            initial: OState = {
                "scan_id": scan_id,
                "target_url": req.target_url,
                "origin": target.origin,
                "objective": req.objective,
                "authorization": {
                    "attested": True,
                    "scope_origin": target.origin,
                    "dev_local_target": target.dev_local,
                    "resolved_ips": list(target.ips),
                },
                "selected_agents": [a.value for a in selected],
                "unavailable_agents": unavailable,
                "budget": req.budget.model_dump(),
                "usage": {"steps": 0, "seconds": 0.0, "pages": 0, "validations": 0, "plan_rejections": 0},
                "app_states": [],
                "evidence_ids": [],
                "findings": [],
                "validation_decisions": [],
                "pending_validation": [],
                "held_findings": [],
                "contradictions": [],
                "errors": [],
                "messages": [],
                "action_log": [],
                "node_log": [],
                "plan_attempts": 0,
                "stop_reason": None,
            }
            try:
                async for st in graph.astream(initial, config={"recursion_limit": 400}, stream_mode="values"):
                    final = st
                    if self.on_state is not None:
                        try:
                            self.on_state(st)
                        except Exception:  # noqa: BLE001, S110 - progress reporting must never break a scan
                            pass
            except asyncio.CancelledError:
                status, error = "cancelled", "task cancelled"
                final = {**initial, **final, "stop_reason": "cancelled"}
            except Exception as exc:  # report what we have; never lose evidence/logs
                status, error = "failed", f"{type(exc).__name__}: {exc}"
            if self.is_cancelled() and status == "completed":
                status = "cancelled"
            report = self._report(
                scan_id,
                req,
                final,
                rt,
                llm,
                status,
                error,
                started,
                time.monotonic() - t0,
                selected,
                unavailable,
            )
        path = self.reports_dir / f"orchestrator-{scan_id}.json"
        path.write_text(json.dumps(report, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        report["report_path"] = str(path)
        return report

    # ------------------------------------------------------------------ handlers (agent tools)
    def _handlers(self, rt: Runtime, engine: AIBVEngine) -> dict:
        s = rt.session

        async def visit_link(args: VisitLinkArgs) -> dict[str, Any]:
            url, text = s.link_url(args.option_id), s.link_text(args.option_id)
            parent = s.parent_path()
            obs = await s.visit(
                url, [*parent, f"Follow link '{rt.redactor.text(text)}' ({rt.redactor.url(url)})"]
            )
            return {"observation": obs.model_dump()}

        async def click_control(args: ClickControlArgs) -> dict[str, Any]:
            return {"observation": (await s.click(args.option_id)).model_dump()}

        async def validate_finding(args: ValidateFindingArgs) -> dict[str, Any]:
            f = rt.accumulator.findings.get(args.finding_id)
            if f is None:
                raise KeyError("unknown finding")
            ctx = ValidationContext(
                f, s.report_view(), rt.store, rt.policy, rt.target.origin, rt.expectations
            )
            result = await engine.validate(ctx)
            rt.accumulator.findings[f.finding_id] = apply_decision(f, result)
            return {"result": result.to_dict()}

        async def assess_pages(args: AssessPagesArgs) -> dict[str, Any]:
            from app.hci.engine import HciEngine  # lazy: circular import otherwise

            urls: list[str] = []
            for p in s.pages:
                if p.get("status") and p["status"] < 400 and p["url"] not in urls:
                    urls.append(p["url"])
            urls = urls[: args.max_pages] or [rt.target.url]
            engine_a2 = HciEngine(
                self.settings, store=rt.store, policy=rt.policy, is_cancelled=self.is_cancelled
            )
            rep = await engine_a2.run(
                HciRequest(target_url=rt.target.url, attestation=True, pages=urls, max_pages=args.max_pages),
                scan_id=rt.scan_id,
            )
            if rep["status"] == "failed":
                raise RuntimeError(rep.get("error") or "A2 failed")
            return {"findings": rep["findings"], "summary": rep["summary"]}

        async def passive_scan(args: PassiveScanArgs) -> dict[str, Any]:
            from app.appsec.engine import SecurityEngine  # lazy: circular import otherwise

            if self._security_auth is None:
                raise PermissionError(
                    "A3 needs authorization evidence (verified ownership or documented authorization); none was provided"
                )
            engine_a3 = SecurityEngine(
                self.settings, store=rt.store, policy=rt.policy, is_cancelled=self.is_cancelled
            )
            rep = await engine_a3.run(
                SecurityRequest(
                    target_url=rt.target.url,
                    attestation=True,
                    authorization=self._security_auth,
                    max_pages=args.max_pages,
                ),
                scan_id=rt.scan_id,
            )
            if rep["status"] in ("failed", "rejected"):
                raise RuntimeError(rep.get("error") or "A3 failed")
            return {
                "findings": rep["findings"],
                "summary": rep["summary"],
                "scanners": rep["scanners"],
                "coverage_stop": rep["coverage"].get("stop_reason"),
            }

        async def measure_pages(args: MeasurePagesArgs) -> dict[str, Any]:
            from app.perf.engine import PerfEngine  # lazy: circular import otherwise

            urls: list[str] = []
            for p in s.pages:
                if (
                    p.get("status")
                    and p["status"] < 400
                    and p["url"] not in urls
                    and p["url"] != rt.target.url
                ):
                    urls.append(p["url"])
            engine_a4 = PerfEngine(
                self.settings, store=rt.store, policy=rt.policy, is_cancelled=self.is_cancelled
            )
            rep = await engine_a4.run(
                PerfRequest(
                    target_url=rt.target.url,
                    attestation=True,
                    pages=urls[: args.max_pages - 1],
                    runs=args.runs,
                ),
                scan_id=rt.scan_id,
            )
            if rep["status"] in ("failed", "rejected", "unavailable"):
                raise RuntimeError(rep.get("error") or "A4 failed")
            return {
                "findings": rep["findings"],
                "summary": rep["summary"],
                "measurement": rep.get("measurement", {}),
            }

        return {
            (AgentId.A4_PERFORMANCE, "measure_pages"): measure_pages,
            (AgentId.A2_HCI, "assess_pages"): assess_pages,
            (AgentId.A3_SECURITY, "passive_scan"): passive_scan,
            (AgentId.A1_FUNCTIONAL, "visit_link"): visit_link,
            (AgentId.A1_FUNCTIONAL, "click_control"): click_control,
            (AgentId.A5_VALIDATION, "validate_finding"): validate_finding,
        }

    def _screenshot_loader(self, scan_id: str):  # noqa: ANN202
        def load(evidence_ids: list[str]) -> bytes | None:
            for ev in self.store.list(scan_id):
                if ev.evidence_id in evidence_ids and ev.kind == "screenshot":
                    p = self.store.path_for(scan_id, ev.evidence_id)
                    return p.read_bytes() if p else None
            return None

        return load

    # ------------------------------------------------------------------ report
    def _report(
        self, scan_id, req, st, rt, llm, status, error, started, wall, selected, unavailable
    ) -> dict[str, Any]:  # noqa: ANN001
        findings = [json.loads(f.model_dump_json()) for f in rt.accumulator.findings.values()]
        u = dict(st.get("usage", {}))
        flags = sorted({fl for a in st.get("app_states", []) for fl in a.get("injection_flags", [])})
        return {
            "report_version": 1,
            "scan_id": scan_id,
            "status": status,
            "error": error,
            "stop_reason": st.get("stop_reason"),
            "objective": req.objective,
            "target_url": req.target_url,
            "started_at": started,
            "finished_at": now_iso(),
            "authorization": st.get("authorization", {}),
            "agents": {"selected": [a.value for a in selected], "unavailable": unavailable},
            "planner": {
                "configured": "llm" if rt.planner else "heuristic",
                "llm_degraded": rt.llm_degraded,
                "plan_sources": sorted(
                    {a.get("plan_source") for a in st.get("action_log", []) if a.get("plan_source")}
                ),
            },
            "budget": req.budget.model_dump(),
            "usage": u,
            "execution_cost": {
                "wall_seconds": round(wall, 2),
                "steps": u.get("steps"),
                "pages_visited": u.get("pages"),
                "llm": llm.usage_summary(
                    self.settings.llm_price_input_per_mtok, self.settings.llm_price_output_per_mtok
                )
                if llm
                else {"requests": 0, "total_tokens": 0, "note": "no LLM used"},
                "aibv_tests_executed": sum(d["tests_executed"] for d in st.get("validation_decisions", [])),
                "aibv_normalised_cost": round(
                    sum(d["total_cost"] for d in st.get("validation_decisions", [])), 2
                ),
            },
            "summary": {
                "findings": len(findings),
                "validated": len(st.get("validation_decisions", [])),
                "confirmed_defects": sum(
                    d["decision"] == "confirmed_defect" for d in st.get("validation_decisions", [])
                ),
                "repair_eligible": sum(f["repair_eligible"] for f in findings),
                "held_unvalidated": len(st.get("held_findings", [])),
                "contradictions": len(st.get("contradictions", [])),
                "errors": len(st.get("errors", [])),
                "blocked_requests": len(rt.session.blocked),
                "injection_phrases_removed": flags,
                "evidence_items": len(self.store.list(scan_id)),
            },
            "findings": findings,
            "validation_decisions": st.get("validation_decisions", []),
            "held_findings": st.get("held_findings", []),
            "contradictions": st.get("contradictions", []),
            "errors": st.get("errors", []),
            "action_log": st.get("action_log", []),
            "messages": st.get("messages", []),
            "node_log": st.get("node_log", []),
            "app_states": st.get("app_states", []),
            "blocked_requests": rt.session.blocked,
            "llm_records": [r.model_dump() for r in (llm.records if llm else [])],
            "evidence": [json.loads(e.model_dump_json()) for e in self.store.list(scan_id)],
            "limitations": LIMITATIONS,
        }
