"""LangGraph workflow of the central orchestrator.

    init -> observe -> plan -> execute -> analyze -> route_agents -> evaluate -+-> observe (loop)
                         |  ^                                                   |
                         |  +-- invalid plan, bounded retries                   +-> validate -> finalize
                         +-> fallback_plan (heuristic) after retries exhausted        (budget/stop/finish)

Shared state holds scan id, authorization, agents, application states, evidence ids, findings, validation
decisions, budget/usage and errors. Nodes return partial updates; list fields have reducers.
"""

from __future__ import annotations

import json
import operator
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Annotated, Any, TypedDict
from urllib.parse import urlsplit
from uuid import uuid4

from langgraph.graph import END, START, StateGraph

from app.agents.functional_agent.analysis import build_findings, dedup_key
from app.evidence.collector import Observation, now_iso
from app.evidence.redaction import Redactor
from app.evidence.store import EvidenceStore
from app.llm import LLMError, ManagedLLM
from app.orchestrator.dispatch import Dispatcher
from app.orchestrator.models import AgentRequest, PageObservation, PlanDecision, RunBudget
from app.orchestrator.planner import HeuristicPlanner, LLMPlanner, validate_plan
from app.orchestrator.policy import policy_for
from app.research.aibv.types import Expectations
from app.schemas import AgentId, Finding, FindingCategory
from app.security.target_guard import CheckedTarget, TargetPolicy
from app.tools.browser_session import BrowserSession

MAX_REJECT_STREAK = 3
MAX_LLM_CONSECUTIVE_FAILURES = 2


def _merge_findings(left: list[dict], right: list[dict]) -> list[dict]:
    d = {f["finding_id"]: f for f in (left or [])}
    d.update({f["finding_id"]: f for f in (right or [])})
    return list(d.values())


def _uniq(left: list[str], right: list[str]) -> list[str]:
    out = list(left or [])
    out += [x for x in (right or []) if x not in out]
    return out


class OState(TypedDict, total=False):
    scan_id: str
    target_url: str
    origin: str
    objective: str
    authorization: dict[str, Any]
    selected_agents: list[str]
    unavailable_agents: list[str]
    budget: dict[str, Any]
    usage: dict[str, Any]
    app_states: Annotated[list[dict[str, Any]], operator.add]
    evidence_ids: Annotated[list[str], _uniq]
    findings: Annotated[list[dict[str, Any]], _merge_findings]
    validation_decisions: Annotated[list[dict[str, Any]], operator.add]
    pending_validation: list[str]
    held_findings: Annotated[list[dict[str, Any]], operator.add]
    hci_summary: dict[str, Any]
    security_summary: dict[str, Any]
    performance_summary: dict[str, Any]
    contradictions: Annotated[list[dict[str, Any]], operator.add]
    errors: Annotated[list[dict[str, Any]], operator.add]
    messages: Annotated[list[dict[str, Any]], operator.add]
    action_log: Annotated[list[dict[str, Any]], operator.add]
    node_log: Annotated[list[dict[str, Any]], operator.add]
    current_observation: dict[str, Any]
    last_new_findings: list[str]
    plan: dict[str, Any] | None
    plan_valid: bool
    plan_attempts: int
    plan_feedback: str | None
    stop_reason: str | None


class FindingAccumulator:
    """Merges A1-style observations into stable, deduplicated findings across steps."""

    def __init__(self, scan_id: str) -> None:
        self.scan_id = scan_id
        self.by_key: dict[tuple, str] = {}
        self.findings: dict[str, Finding] = {}

    def add(
        self, observations: list[Observation], environment: dict[str, Any]
    ) -> tuple[list[str], list[str]]:
        groups: dict[tuple, list[Observation]] = {}
        for o in observations:
            groups.setdefault(dedup_key(o), []).append(o)
        new_ids: list[str] = []
        updated: list[str] = []
        for key, group in groups.items():
            fid = self.by_key.get(key)
            if fid is None:
                f = build_findings(self.scan_id, group, environment)[0]
                self.by_key[key] = f.finding_id
                self.findings[f.finding_id] = f
                new_ids.append(f.finding_id)
            else:
                f = self.findings[fid]
                ev = list(f.evidence_ids)
                for o in group:
                    ev += [e for e in o.evidence_ids if e not in ev]
                env = dict(f.reproduction.environment)
                env["occurrences"] = int(env.get("occurrences", 1)) + len(group)
                self.findings[fid] = f.model_copy(
                    update={
                        "evidence_ids": ev[:10],
                        "reproduction": f.reproduction.model_copy(update={"environment": env}),
                    }
                )
                updated.append(fid)
        return new_ids, updated


@dataclass
class Runtime:
    scan_id: str
    target: CheckedTarget
    policy: TargetPolicy
    store: EvidenceStore
    session: BrowserSession
    dispatcher: Dispatcher
    budget: RunBudget
    redactor: Redactor
    heuristic: HeuristicPlanner
    planner: LLMPlanner | None = None
    llm: ManagedLLM | None = None
    expectations: Expectations = field(default_factory=Expectations)
    prefilled: list[Finding] = field(default_factory=list)
    is_cancelled: Callable[[], bool] = lambda: False
    t0: float = field(default_factory=time.monotonic)
    llm_failures: int = 0
    llm_degraded: bool = False
    accumulator: FindingAccumulator = field(init=False)
    reported_flips: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        self.accumulator = FindingAccumulator(self.scan_id)


def _req(agent: AgentId, tool: str, args: dict[str, Any]) -> AgentRequest:
    return AgentRequest(request_id=uuid4().hex[:12], agent_id=agent, tool=tool, args=args)


def build_graph(rt: Runtime):  # noqa: ANN201
    def logged(name: str, fn: Callable[[OState], Awaitable[dict[str, Any]]]):  # noqa: ANN202
        async def wrapper(state: OState) -> dict[str, Any]:
            t = time.monotonic()
            out = await fn(state)
            entry = {
                "node": name,
                "step": state.get("usage", {}).get("steps", 0),
                "ts": now_iso(),
                "seconds": round(time.monotonic() - t, 3),
            }
            out["node_log"] = [entry]
            return out

        return wrapper

    def usage_of(state: OState) -> dict[str, Any]:
        u = dict(state["usage"])
        u["seconds"] = round(time.monotonic() - rt.t0, 2)
        u["pages"] = len(rt.session.visited)
        u["duplicates_avoided"] = rt.session.dup_skipped
        if rt.llm is not None:
            u["llm_requests"], u["llm_tokens"] = rt.llm.requests_used, rt.llm.tokens_used
        return u

    def sync_findings() -> list[dict[str, Any]]:
        return [json.loads(f.model_dump_json()) for f in rt.accumulator.findings.values()]

    # ------------------------------------------------------------------ nodes
    async def init(state: OState) -> dict[str, Any]:
        out: dict[str, Any] = {"messages": [], "errors": [], "action_log": []}
        try:
            obs = await rt.session.visit(rt.target.url, [])
        except Exception as exc:
            return {
                "stop_reason": "start_unreachable",
                "errors": [{"node": "init", "error": f"{type(exc).__name__}: {exc}"}],
                "current_observation": {},
                "usage": usage_of(state),
            }
        ids = []
        for f in rt.prefilled:  # findings produced by other agents / earlier runs
            rt.accumulator.findings[f.finding_id] = f
            ids.append(f.finding_id)
        out.update(
            current_observation=obs.model_dump(),
            evidence_ids=obs.evidence_ids,
            last_new_findings=ids,
            app_states=[_summary(obs)],
            findings=sync_findings(),
            usage=usage_of(state),
            action_log=[
                {"step": 0, "action": "visit_start", "url": obs.url, "status": obs.status, "ts": now_iso()}
            ],
        )
        new, _ = rt.accumulator.add(rt.session.new_observations(), rt.session.environment)
        out["last_new_findings"] = ids + new
        out["findings"] = sync_findings()
        return out

    async def observe(state: OState) -> dict[str, Any]:
        obs = await rt.session.observe()
        return {
            "current_observation": obs.model_dump(),
            "app_states": [_summary(obs)],
            "evidence_ids": obs.evidence_ids,
            "plan": None,
            "plan_valid": False,
            "plan_attempts": 0,
            "plan_feedback": None,
        }

    async def plan(state: OState) -> dict[str, Any]:
        obs = PageObservation(**state["current_observation"])
        u = usage_of(state)
        ctx = {
            "objective": state["objective"],
            "steps_left": rt.budget.max_steps - u["steps"],
            "visited": u["pages"],
            "finding_titles": [f["title"] for f in state.get("findings", [])],
        }
        attempts = state.get("plan_attempts", 0)
        feedback = state.get("plan_feedback")
        errors: list[dict[str, Any]] = []
        decision: PlanDecision | None = None
        source = "heuristic"
        if rt.planner is not None and not rt.llm_degraded:
            try:
                decision = await rt.planner.plan(ctx, obs, feedback)
                source = "llm"
                rt.llm_failures = 0
            except LLMError as exc:
                rt.llm_failures += 1
                errors.append(
                    {"node": "plan", "error": f"{type(exc).__name__}: {exc}", "fallback": "heuristic planner"}
                )
                if rt.llm_failures >= MAX_LLM_CONSECUTIVE_FAILURES or type(exc).__name__ in (
                    "BudgetExceeded",
                    "LLMPermanent",
                    "LLMNotConfigured",
                ):
                    rt.llm_degraded = True
                    errors.append(
                        {
                            "node": "plan",
                            "error": "LLM planning disabled for the rest of the run (degraded mode)",
                        }
                    )
        if decision is None:
            decision = await rt.heuristic.plan(ctx, obs, None)
            source = "heuristic"
        problem = validate_plan(decision, obs)
        u["plan_source"] = source
        out: dict[str, Any] = {
            "errors": errors,
            "usage": u,
            "plan": decision.model_dump(),
            "plan_valid": problem is None,
            "plan_feedback": problem,
        }
        if problem:
            u["plan_rejections"] = u.get("plan_rejections", 0) + 1
            out.update(plan_attempts=attempts + 1, usage=u)
            out["errors"] = errors + [
                {"node": "plan", "error": f"plan rejected: {problem}", "plan": decision.model_dump()}
            ]
        elif decision.action == "finish":
            out["stop_reason"] = "planner_finished"
        return out

    async def fallback_plan(state: OState) -> dict[str, Any]:
        obs = PageObservation(**state["current_observation"])
        decision = await rt.heuristic.plan({}, obs, None)
        out: dict[str, Any] = {
            "plan": decision.model_dump(),
            "plan_valid": True,
            "plan_feedback": None,
            "messages": [
                {
                    "from": "orchestrator",
                    "type": "fallback_plan",
                    "note": "LLM plan rejected too many times; heuristic plan used",
                    "ts": now_iso(),
                }
            ],
        }
        if decision.action == "finish":
            out["stop_reason"] = "planner_finished"
        return out

    async def execute(state: OState) -> dict[str, Any]:
        p = state["plan"] or {}
        agent_tool = {"visit_link": "visit_link", "click_control": "click_control"}.get(p.get("action", ""))
        u = usage_of(state)
        u["steps"] += 1
        if agent_tool is None:
            return {
                "usage": u,
                "errors": [{"node": "execute", "error": f"no tool for action {p.get('action')!r}"}],
            }
        req = _req(AgentId.A1_FUNCTIONAL, agent_tool, {"option_id": p.get("option_id")})
        resp = await rt.dispatcher.dispatch(req, rt.budget.step_timeout_seconds)
        msg = {
            "from": "orchestrator",
            "to": req.agent_id.value,
            "request": req.model_dump(mode="json"),
            "response_status": resp.status,
            "error": resp.error,
            "seconds": resp.duration_seconds,
            "ts": now_iso(),
        }
        out: dict[str, Any] = {
            "messages": [msg],
            "action_log": [
                {
                    "step": u["steps"],
                    "action": p.get("action"),
                    "option_id": p.get("option_id"),
                    "status": resp.status,
                    "rationale": p.get("rationale", ""),
                    "plan_source": u.get("plan_source"),
                    "error": resp.error,
                    "ts": now_iso(),
                }
            ],
        }
        if resp.status == "ok":
            obs = PageObservation(**resp.output["observation"])
            u["reject_streak"] = 0
            out.update(
                current_observation=obs.model_dump(),
                app_states=[_summary(obs)],
                evidence_ids=obs.evidence_ids,
            )
        else:
            u["reject_streak"] = u.get("reject_streak", 0) + 1
            out["errors"] = [{"node": "execute", "error": f"{resp.status}: {resp.error}"}]
        out["usage"] = u
        return out

    async def analyze(state: OState) -> dict[str, Any]:
        new, updated = rt.accumulator.add(rt.session.new_observations(), rt.session.environment)
        contradictions: list[dict[str, Any]] = []
        for res, statuses in rt.session.status_by_resource.items():
            if res in rt.reported_flips:
                continue
            ok = sorted(s for s in statuses if s < 400)
            bad = sorted(s for s in statuses if s >= 400)
            if ok and bad:
                rt.reported_flips.add(res)
                contradictions.append(
                    {
                        "type": "status_flip",
                        "resource": res,
                        "ok_statuses": ok,
                        "failing_statuses": bad,
                        "ts": now_iso(),
                        "note": "the same resource was observed both succeeding and failing; both observations are kept "
                        "(possible transient failure, state-dependent behaviour or an agent artefact)",
                    }
                )
        return {
            "findings": sync_findings(),
            "last_new_findings": new,
            "contradictions": contradictions,
            "messages": [
                {
                    "from": "a1_functional",
                    "to": "orchestrator",
                    "type": "findings_update",
                    "new": new,
                    "updated": updated,
                    "ts": now_iso(),
                }
            ]
            if new or updated
            else [],
        }

    async def route_agents(state: OState) -> dict[str, Any]:
        selected = set(state.get("selected_agents", []))
        pending = list(state.get("pending_validation", []))
        held: list[dict[str, Any]] = []
        msgs: list[dict[str, Any]] = []
        for fid in state.get("last_new_findings", []):
            f = rt.accumulator.findings.get(fid)
            if f is None:
                continue
            pol = policy_for(f.category)
            owner = pol.owner_agent
            available = owner in rt.dispatcher.available and owner.value in selected
            if pol.validator == "aibv" and available:
                pending.append(fid)
                msgs.append(
                    {
                        "from": "orchestrator",
                        "to": owner.value,
                        "type": "route_finding",
                        "finding_id": fid,
                        "category": f.category.value,
                        "status": "queued_for_aibv",
                        "ts": now_iso(),
                    }
                )
            else:
                if owner in rt.dispatcher.available and owner.value in selected:
                    reason = (
                        "owned by an advisory agent (not AIBV): evaluated separately, human review required"
                    )
                elif owner in rt.dispatcher.available:
                    reason = "agent not selected"
                else:
                    reason = f"agent {owner.value} is unavailable"
                held.append(
                    {
                        "finding_id": fid,
                        "category": f.category.value,
                        "owner_agent": owner.value,
                        "reason": reason,
                        "required_validation": pol.validator,
                        "auto_confirm_allowed": pol.auto_confirm_allowed,
                        "policy_note": pol.note,
                    }
                )
                msgs.append(
                    {
                        "from": "orchestrator",
                        "to": owner.value,
                        "type": "route_finding",
                        "finding_id": fid,
                        "category": f.category.value,
                        "status": "held_unvalidated",
                        "reason": reason,
                        "ts": now_iso(),
                    }
                )
        return {
            "pending_validation": pending,
            "held_findings": held,
            "messages": msgs,
            "last_new_findings": [],
        }

    async def evaluate(state: OState) -> dict[str, Any]:
        u = usage_of(state)
        obs = PageObservation(**state["current_observation"])
        stop = state.get("stop_reason")
        if not stop:
            if rt.is_cancelled():
                stop = "cancelled"
            elif u["seconds"] >= rt.budget.max_seconds:
                stop = "budget_max_seconds"
            elif u["steps"] >= rt.budget.max_steps:
                stop = "budget_max_steps"
            elif u["pages"] >= rt.budget.max_pages:
                stop = "budget_max_pages"
            elif u.get("reject_streak", 0) >= MAX_REJECT_STREAK:
                stop = "repeated_tool_rejections"
            elif not obs.options and rt.session.frontier_size == 0:
                stop = "nothing_left_to_explore"
        return {"usage": u, "stop_reason": stop}

    async def validate(state: OState) -> dict[str, Any]:
        pending = list(state.get("pending_validation", []))
        decisions: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        msgs: list[dict[str, Any]] = []
        contradictions: list[dict[str, Any]] = []
        u = usage_of(state)
        cancelled = state.get("stop_reason") == "cancelled"
        todo = [] if cancelled else pending[: rt.budget.max_validations]
        if len(pending) > len(todo):
            skipped = pending[len(todo) :]
            errors.append(
                {
                    "node": "validate",
                    "error": f"{len(skipped)} finding(s) left unvalidated "
                    f"({'run cancelled' if cancelled else 'validation budget exhausted'})",
                    "finding_ids": skipped,
                }
            )
        for fid in todo:
            if rt.is_cancelled():
                errors.append(
                    {"node": "validate", "error": "cancelled during validation", "finding_ids": [fid]}
                )
                break
            req = _req(AgentId.A5_VALIDATION, "validate_finding", {"finding_id": fid})
            resp = await rt.dispatcher.dispatch(req, rt.budget.validation_timeout_seconds)
            u["validations"] = u.get("validations", 0) + 1
            msgs.append(
                {
                    "from": "orchestrator",
                    "to": req.agent_id.value,
                    "request": req.model_dump(mode="json"),
                    "response_status": resp.status,
                    "error": resp.error,
                    "seconds": resp.duration_seconds,
                    "ts": now_iso(),
                }
            )
            if resp.status != "ok":
                errors.append(
                    {"node": "validate", "error": f"{resp.status}: {resp.error}", "finding_id": fid}
                )
                continue
            res = resp.output["result"]
            f = rt.accumulator.findings[fid]
            decisions.append(
                {
                    "finding_id": fid,
                    "decision": res["decision"],
                    "repair_eligible": res["repair_eligible"],
                    "remaining_hypotheses": res["remaining_hypotheses"],
                    "stop_reason": res["stop_reason"],
                    "tests_executed": res["tests_executed"],
                    "total_cost": res["total_cost"],
                    "assumptions": res["assumptions"],
                    "trace": res["trace"],
                }
            )
            if (
                res["decision"] in ("agent_mistake", "environment_failure", "expected_behavior")
                and f.confidence >= 0.6
            ):
                contradictions.append(
                    {
                        "type": "validation_disagrees_with_detector",
                        "finding_id": fid,
                        "a1_confidence": f.confidence,
                        "aibv_decision": res["decision"],
                        "remaining_hypotheses": res["remaining_hypotheses"],
                        "ts": now_iso(),
                        "note": "A1 reported this with confidence >= 0.6 but independent validation did not confirm it; "
                        "both the finding and the decision are kept",
                    }
                )
            if "contradictory" in res["stop_reason"]:
                contradictions.append(
                    {
                        "type": "aibv_contradictory_evidence",
                        "finding_id": fid,
                        "ts": now_iso(),
                        "note": "independent diagnostics disagreed with each other; finding left uncertain",
                    }
                )
        return {
            "validation_decisions": decisions,
            "errors": errors,
            "messages": msgs,
            "contradictions": contradictions,
            "findings": sync_findings(),
            "pending_validation": [],
            "usage": u,
        }

    async def hci(state: OState) -> dict[str, Any]:
        """A2 (HCI) pass over the pages the exploration visited. Advisory only: findings are held, never confirmed."""
        selected = set(state.get("selected_agents", []))
        if (
            AgentId.A2_HCI.value not in selected
            or AgentId.A2_HCI not in rt.dispatcher.available
            or state.get("stop_reason") == "cancelled"
            or rt.is_cancelled()
        ):
            return {}
        req = _req(AgentId.A2_HCI, "assess_pages", {"max_pages": 3})
        resp = await rt.dispatcher.dispatch(req, 240)
        out: dict[str, Any] = {
            "messages": [
                {
                    "from": "orchestrator",
                    "to": req.agent_id.value,
                    "request": req.model_dump(mode="json"),
                    "response_status": resp.status,
                    "error": resp.error,
                    "seconds": resp.duration_seconds,
                    "ts": now_iso(),
                }
            ]
        }
        if resp.status != "ok":
            out["errors"] = [{"node": "hci", "error": f"{resp.status}: {resp.error}"}]
            return out
        held: list[dict[str, Any]] = []
        pol = policy_for(FindingCategory.UX)
        for fd in resp.output.get("findings", []):
            f = Finding.model_validate(fd)
            rt.accumulator.findings[f.finding_id] = f
            held.append(
                {
                    "finding_id": f.finding_id,
                    "category": f.category.value,
                    "owner_agent": pol.owner_agent.value,
                    "reason": "evaluated by A2: advisory result, human review required",
                    "required_validation": pol.validator,
                    "auto_confirm_allowed": False,
                    "policy_note": pol.note,
                    "hci_class": f.reproduction.environment.get("hci", {}).get("classification"),
                }
            )
        out.update(findings=sync_findings(), held_findings=held, hci_summary=resp.output.get("summary", {}))
        return out

    async def security(state: OState) -> dict[str, Any]:
        """A3 (security) passive assessment of the target. Advisory: findings are held, never sent to AIBV or auto-confirmed."""
        selected = set(state.get("selected_agents", []))
        if (
            AgentId.A3_SECURITY.value not in selected
            or AgentId.A3_SECURITY not in rt.dispatcher.available
            or state.get("stop_reason") == "cancelled"
            or rt.is_cancelled()
        ):
            return {}
        req = _req(AgentId.A3_SECURITY, "passive_scan", {"max_pages": 8})
        resp = await rt.dispatcher.dispatch(req, 600)
        out: dict[str, Any] = {
            "messages": [
                {
                    "from": "orchestrator",
                    "to": req.agent_id.value,
                    "request": req.model_dump(mode="json"),
                    "response_status": resp.status,
                    "error": resp.error,
                    "seconds": resp.duration_seconds,
                    "ts": now_iso(),
                }
            ]
        }
        if resp.status != "ok":
            out["errors"] = [{"node": "security", "error": f"{resp.status}: {resp.error}"}]
            return out
        held: list[dict[str, Any]] = []
        pol = policy_for(FindingCategory.SECURITY)
        for fd in resp.output.get("findings", []):
            f = Finding.model_validate(fd)
            rt.accumulator.findings[f.finding_id] = f
            held.append(
                {
                    "finding_id": f.finding_id,
                    "category": f.category.value,
                    "owner_agent": pol.owner_agent.value,
                    "reason": "assessed by A3 (passive): advisory result, human triage required; repair needs developer + security-change approval",
                    "required_validation": pol.validator,
                    "auto_confirm_allowed": False,
                    "policy_note": pol.note,
                    "security_class": f.reproduction.environment.get("security", {}).get("classification"),
                }
            )
        out.update(
            findings=sync_findings(), held_findings=held, security_summary=resp.output.get("summary", {})
        )
        return out

    async def performance(state: OState) -> dict[str, Any]:
        """A4 (performance) Lighthouse measurement of the target (and a few visited pages). Advisory: findings are held, never confirmed."""
        selected = set(state.get("selected_agents", []))
        if (
            AgentId.A4_PERFORMANCE.value not in selected
            or AgentId.A4_PERFORMANCE not in rt.dispatcher.available
            or state.get("stop_reason") == "cancelled"
            or rt.is_cancelled()
        ):
            return {}
        req = _req(AgentId.A4_PERFORMANCE, "measure_pages", {"max_pages": 2, "runs": 2})
        resp = await rt.dispatcher.dispatch(req, 900)
        out: dict[str, Any] = {
            "messages": [
                {
                    "from": "orchestrator",
                    "to": req.agent_id.value,
                    "request": req.model_dump(mode="json"),
                    "response_status": resp.status,
                    "error": resp.error,
                    "seconds": resp.duration_seconds,
                    "ts": now_iso(),
                }
            ]
        }
        if resp.status != "ok":
            out["errors"] = [{"node": "performance", "error": f"{resp.status}: {resp.error}"}]
            return out
        held: list[dict[str, Any]] = []
        pol = policy_for(FindingCategory.PERFORMANCE)
        for fd in resp.output.get("findings", []):
            f = Finding.model_validate(fd)
            rt.accumulator.findings[f.finding_id] = f
            held.append(
                {
                    "finding_id": f.finding_id,
                    "category": f.category.value,
                    "owner_agent": pol.owner_agent.value,
                    "reason": "measured by A4 (Lighthouse lab data): advisory result, human review required",
                    "required_validation": pol.validator,
                    "auto_confirm_allowed": False,
                    "policy_note": pol.note,
                    "performance_class": f.reproduction.environment.get("performance", {}).get(
                        "classification"
                    ),
                }
            )
        out.update(
            findings=sync_findings(), held_findings=held, performance_summary=resp.output.get("summary", {})
        )
        return out

    async def finalize(state: OState) -> dict[str, Any]:
        return {"usage": usage_of(state), "stop_reason": state.get("stop_reason") or "completed"}

    # ------------------------------------------------------------------ routing
    def after_init(state: OState) -> str:
        return "validate" if state.get("stop_reason") else "route_agents_init"

    def after_plan(state: OState) -> str:
        if state.get("stop_reason"):
            return "validate"
        if state.get("plan_valid"):
            return "execute"
        if state.get("plan_attempts", 0) <= rt.budget.max_plan_retries and not rt.llm_degraded:
            return "plan"
        return "fallback_plan"

    def after_fallback(state: OState) -> str:
        return "validate" if state.get("stop_reason") else "execute"

    def after_evaluate(state: OState) -> str:
        return "validate" if state.get("stop_reason") else "observe"

    g = StateGraph(OState)
    for name, fn in [
        ("init", init),
        ("observe", observe),
        ("plan", plan),
        ("fallback_plan", fallback_plan),
        ("execute", execute),
        ("analyze", analyze),
        ("route_agents", route_agents),
        ("route_agents_init", route_agents),
        ("evaluate", evaluate),
        ("validate", validate),
        ("hci", hci),
        ("security", security),
        ("performance", performance),
        ("finalize", finalize),
    ]:
        g.add_node(name, logged(name, fn))
    g.add_edge(START, "init")
    g.add_conditional_edges(
        "init", after_init, {"validate": "validate", "route_agents_init": "route_agents_init"}
    )
    g.add_edge("route_agents_init", "observe")
    g.add_edge("observe", "plan")
    g.add_conditional_edges(
        "plan",
        after_plan,
        {"validate": "validate", "execute": "execute", "plan": "plan", "fallback_plan": "fallback_plan"},
    )
    g.add_conditional_edges("fallback_plan", after_fallback, {"validate": "validate", "execute": "execute"})
    g.add_edge("execute", "analyze")
    g.add_edge("analyze", "route_agents")
    g.add_edge("route_agents", "evaluate")
    g.add_conditional_edges("evaluate", after_evaluate, {"validate": "validate", "observe": "observe"})
    g.add_edge("validate", "hci")
    g.add_edge("hci", "security")
    g.add_edge("security", "performance")
    g.add_edge("performance", "finalize")
    g.add_edge("finalize", END)
    return g.compile()


def _summary(obs: PageObservation) -> dict[str, Any]:
    return {
        "step": obs.step,
        "url": obs.url,
        "title": obs.title,
        "status": obs.status,
        "dom_hash": obs.dom_hash,
        "options": len(obs.options),
        "evidence_ids": obs.evidence_ids,
        "injection_flags": obs.injection_flags,
        "path": urlsplit(obs.url).path,
    }
