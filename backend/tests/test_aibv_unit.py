"""AIBV unit tests with scripted (fake) diagnostic tools. No browser, no network: they test the algorithm."""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path

import pytest

import app.research.aibv.baselines as baselines
from app.evidence.store import EvidenceStore
from app.research.aibv import matrix
from app.research.aibv.baselines import DirectLLMValidator, LLMNotConfigured, ReplayOnlyValidator
from app.research.aibv.context import AttemptTracker
from app.research.aibv.cost import FLOOR_SECONDS, CostModel
from app.research.aibv.engine import (
    AIBVEngine,
    AIBVStrategy,
    EngineConfig,
    ExhaustiveStrategy,
    FixedOrderStrategy,
    RandomStrategy,
    decide,
)
from app.research.aibv.formula import FORMULA, priority
from app.research.aibv.model import Cause, Decision, all_hypotheses, hypothesis_label, minimal
from app.research.aibv.types import Expectations, ToolResult, ValidationContext
from app.schemas import AgentId, Finding, FindingCategory, ReproductionInfo, Severity
from app.security.target_guard import TargetPolicy

D, A, E, X = Cause.DEFECT, Cause.AGENT_MISTAKE, Cause.ENV_FAILURE, Cause.EXPECTED
IR_FEAS = {"reproduced", "not_reproduced", "intermittent", "replay_infra_failure", "trigger_missing"}
FEAS = {
    "independent_replay": IR_FEAS,
    "clean_session_retest": {"persists", "absent", "unreachable"},
    "environment_health_check": {"healthy", "degraded", "down"},
    "network_inspection": {"supported", "unsupported", "policy_blocked"},
    "expected_behavior_check": {"violates_spec", "allowed_by_spec"},
    "action_trace_verification": {"trace_valid", "trace_fault_found"},
    "console_inspection": {"supported", "unsupported"},
}


class Fake:
    def __init__(self, tid, outcomes, feasible=None):
        self.test_id = tid
        self._f = frozenset(FEAS[tid] if feasible is None else feasible)
        self.outcomes = list(outcomes)
        self.calls = 0

    def feasible(self, ctx):
        return self._f

    async def run(self, ctx):
        o = self.outcomes[min(self.calls, len(self.outcomes) - 1)]
        self.calls += 1
        return ToolResult(o, {"fake": True}, 0.001)


def tools(**outcomes):
    return {t: Fake(t, o if isinstance(o, list) else [o]) for t, o in outcomes.items()}


def costs(**c):
    ids = tuple(sorted(FEAS))
    return CostModel({t: c.get(t, 1.0) for t in ids}, "test-fixed", ids)


def mkctx(
    tmp_path,
    kind="http_error",
    status=404,
    category=FindingCategory.FUNCTIONAL,
    agent=AgentId.A1_FUNCTIONAL,
    path="/missing",
    expectations=None,
    fid=None,
):
    sig = {
        "kind": kind,
        "status": status,
        "method": "GET",
        "resource_type": "document",
        "resource_url": f"http://x{path}",
        "page_url": "http://x/",
        "message": "m",
        "trigger": None,
    }
    f = Finding(
        scan_id="s",
        title="t",
        category=category,
        source_agent=agent,
        severity=Severity.HIGH,
        confidence=0.6,
        affected_resource=f"http://x{path}",
        reproduction=ReproductionInfo(steps=["Open"], environment={"signature": sig, "kind": kind}),
    )
    if fid:
        f = f.model_copy(update={"finding_id": fid})
    return ValidationContext(
        f, {}, EvidenceStore(tmp_path), TargetPolicy(), "http://x", expectations or Expectations()
    )


def run(engine, ctx):
    return asyncio.run(engine.validate(ctx))


# ------------------------------------------------------------------ formula
def test_formula_exact_values():
    assert FORMULA == "P(t) = G(t) / [C(t) * (1 + N(t))]"
    assert priority(3, 2.0, 0) == pytest.approx(1.5)
    assert priority(3, 2.0, 1) == pytest.approx(0.75)
    assert priority(6, 1.5, 3) == pytest.approx(6 / (1.5 * 4))
    assert priority(0, 5.0, 0) == 0.0


def test_formula_monotonicity():
    assert priority(4, 1.0, 0) > priority(3, 1.0, 0)  # more gain -> higher
    assert priority(3, 2.0, 0) < priority(3, 1.0, 0)  # more cost -> lower
    assert priority(3, 1.0, 2) < priority(3, 1.0, 1) < priority(3, 1.0, 0)  # more attempts -> lower


@pytest.mark.parametrize(
    "g,c,n",
    [(1, 0, 0), (1, -1, 0), (1, float("nan"), 0), (-1, 1, 0), (1, 1, -1), (1, 1, 0.5), (1, float("inf"), 0)],
)
def test_formula_rejects_invalid_inputs(g, c, n):
    with pytest.raises(ValueError):
        priority(g, c, n)


# ------------------------------------------------------------------ model / matrix
def test_hypothesis_space():
    hs = all_hypotheses(frozenset(Cause))
    assert len(hs) == 11 and not any(D in h and X in h for h in hs)
    assert len(all_hypotheses(frozenset({D, A, E}))) == 7
    assert [hypothesis_label(h) for h in hs[:4]] == [
        "defect",
        "agent_mistake",
        "environment_failure",
        "expected_behavior",
    ]


def test_minimal_keeps_only_fewest_causes():
    assert minimal([frozenset({D}), frozenset({D, E}), frozenset({A, E})]) == [frozenset({D})]
    assert minimal([frozenset({D, E}), frozenset({A, E}), frozenset({A, D, E})]) == [
        frozenset({D, E}),
        frozenset({A, E}),
    ]
    assert minimal([]) == []


def test_gain_counts_only_guaranteed_distinct_pairs():
    singles = [frozenset({c}) for c in (D, A, E, X)]
    g = {t: matrix.gain(t, singles, frozenset(FEAS[t])) for t in FEAS}
    assert (
        g["independent_replay"] == 3 and g["clean_session_retest"] == 2 and g["expected_behavior_check"] == 2
    )
    assert (
        g["network_inspection"]
        == g["console_inspection"]
        == g["action_trace_verification"]
        == g["environment_health_check"]
        == 0
    )


def test_overlapping_outcomes_are_not_assumed_distinguishable():
    singles = [frozenset({c}) for c in (D, A, E, X)]
    pairs = matrix.distinguishable_pairs("independent_replay", singles, frozenset(IR_FEAS))
    labels = {frozenset(hypothesis_label(h) for h in p) for p in pairs}
    assert frozenset({"defect", "environment_failure"}) not in labels  # share 'intermittent'
    assert frozenset({"agent_mistake", "environment_failure"}) not in labels  # share 'not_reproduced'
    assert frozenset({"defect", "expected_behavior"}) not in labels  # both predict 'reproduced'
    # one-sided tests keep partial gain (logged) but zero guaranteed gain
    assert matrix.partial_gain("network_inspection", singles, frozenset(FEAS["network_inspection"])) > 0


def test_feasible_restriction_and_unconstrained_fallback():
    # without trigger_missing, A can only predict not_reproduced
    assert matrix.predicted("independent_replay", {A}, frozenset({"reproduced", "not_reproduced"})) == {
        "not_reproduced"
    }
    # prediction entirely outside what the test can produce -> unconstrained (cannot be eliminated)
    assert matrix.predicted("environment_health_check", {D}, frozenset({"degraded", "down"})) == {
        "degraded",
        "down",
    }


def test_hypothesis_update_eliminates_inconsistent_causes():
    hs = all_hypotheses(frozenset(Cause))
    obs = {"independent_replay": ("reproduced", frozenset(IR_FEAS))}
    assert {hypothesis_label(h) for h in minimal(matrix.consistent(hs, obs))} == {
        "defect",
        "expected_behavior",
    }
    obs = {"independent_replay": ("trigger_missing", frozenset(IR_FEAS))}
    assert [hypothesis_label(h) for h in minimal(matrix.consistent(hs, obs))] == ["agent_mistake"]


def test_multiple_causes_emerge_only_when_singletons_fail():
    hs = all_hypotheses(frozenset(Cause))
    obs = {
        "independent_replay": ("reproduced", frozenset(IR_FEAS)),
        "clean_session_retest": ("absent", frozenset(FEAS["clean_session_retest"])),
    }
    R = minimal(matrix.consistent(hs, obs))
    assert R and all(len(h) >= 2 for h in R)  # no single cause explains both outcomes
    assert frozenset({D, E}) in R
    assert decide(R, False)[0] == Decision.UNCERTAIN or Cause.DEFECT in frozenset.intersection(*R)


def test_decide_rules():
    assert decide([frozenset({D})], False)[0] == Decision.CONFIRMED_DEFECT
    assert decide([frozenset({D}), frozenset({X})], False)[0] == Decision.UNCERTAIN
    assert decide([frozenset({A}), frozenset({E})], False)[0] == Decision.UNCERTAIN
    d, sec, _ = decide([frozenset({A, E})], False)
    assert d == Decision.AGENT_MISTAKE and sec == [E]
    assert decide([], False)[0] == Decision.UNCERTAIN
    assert decide([frozenset({D})], True)[0] == Decision.UNCERTAIN


# ------------------------------------------------------------------ cost / attempts
def test_cost_normalisation_rule():
    med = {"a": 0.001, "b": 2.0, "c": 0.05}
    c = CostModel.normalise(med)
    assert c["a"] == pytest.approx(1.0)
    assert c["b"] == pytest.approx((2.0 + FLOOR_SECONDS) / (0.001 + FLOOR_SECONDS))
    assert all(v > 0 for v in c.values())


def test_cost_from_samples_uses_median_and_labels_source():
    m = CostModel.from_samples({"a": [0.1, 0.1, 9.0], "b": [1.0, 1.0, 1.0]}, "calibrated:x")
    assert m.cost("a") == pytest.approx(1.0) and m.cost("b") == pytest.approx(1.05 / 0.15)
    assert m.source == "calibrated:x"


def test_cost_uncalibrated_is_uniform_and_flagged(tmp_path):
    m = CostModel.load(tuple(FEAS), tmp_path / "missing.json")
    assert m.source == "uniform-uncalibrated" and all(m.cost(t) == 1.0 for t in FEAS)


def test_cost_loads_file_and_rejects_incomplete(tmp_path):
    p = tmp_path / "c.json"
    p.write_text(json.dumps({"measured_at": "now", "tests": {"a": {"samples_seconds": [0.1, 0.2, 0.3]}}}))
    assert CostModel.load(("a",), p).cost("a") == pytest.approx(1.0)
    with pytest.raises(ValueError):
        CostModel.load(("a", "b"), p)
    with pytest.raises(ValueError):
        CostModel({"a": 0.0}, "x", ("a",))


def test_shipped_calibration_is_real_and_complete():
    p = Path(__file__).resolve().parents[1] / "app" / "research" / "aibv" / "cost_calibration.json"
    assert p.exists(), "run scripts/calibrate_aibv_costs.py"
    data = json.loads(p.read_text())
    assert set(data["tests"]) == set(matrix.TEST_IDS)
    assert all(len(v["samples_seconds"]) >= 3 for v in data["tests"].values())
    assert data["provenance"]["chromium"] and data["provenance"]["python"]
    m = CostModel.load(matrix.TEST_IDS, p)
    assert min(m.cost(t) for t in matrix.TEST_IDS) == pytest.approx(1.0) and m.source.startswith("calibrated")


def test_attempts_tracked_independently_per_context():
    a = AttemptTracker()
    assert a.attempts("f1", "t") == 0
    a.record("f1", "t")
    a.record("f1", "t")
    a.record("f2", "t")
    a.record("f1", "u")
    assert (a.attempts("f1", "t"), a.attempts("f2", "t"), a.attempts("f1", "u"), a.attempts("f3", "t")) == (
        2,
        1,
        1,
        0,
    )
    assert a.snapshot("f1") == {"t": 2, "u": 1}


# ------------------------------------------------------------------ engine behaviour
def engine(t, cfg=None, strategy=None, cost=None, **kw):
    return AIBVEngine(t, cost or costs(), cfg or EngineConfig(), strategy, **kw)


def test_defect_confirmed_then_repair_eligible_after_corroboration(tmp_path):
    t = tools(
        independent_replay="reproduced",
        clean_session_retest="persists",
        environment_health_check="healthy",
        network_inspection="supported",
    )
    r = run(engine(t), mkctx(tmp_path))
    assert (
        r.decision == Decision.CONFIRMED_DEFECT and r.repair_eligible and r.remaining_hypotheses == ["defect"]
    )
    assert [s.phase for s in r.trace] == ["selection", "selection", "confirmation", "confirmation"]
    assert [s.selected for s in r.trace[:2]] == ["clean_session_retest", "independent_replay"]
    assert {s.selected for s in r.trace[2:]} == {"environment_health_check", "network_inspection"}
    assert any("EXPECTED excluded by presumption" in a for a in r.assumptions)


def test_selection_follows_highest_priority_and_cost_changes_order(tmp_path):
    base = dict(
        independent_replay="reproduced", clean_session_retest="persists", environment_health_check="healthy"
    )
    # equal costs, equal gain (1 each over {D,A,E}) -> deterministic alphabetical tie-break
    r = run(engine(tools(**base)), mkctx(tmp_path))
    assert r.trace[0].selected == "clean_session_retest"
    # making clean-session expensive flips the choice to replay
    r2 = run(engine(tools(**base), cost=costs(clean_session_retest=5.0)), mkctx(tmp_path))
    assert r2.trace[0].selected == "independent_replay"
    cand = {c["test"]: c for c in r2.trace[0].candidates}
    assert cand["independent_replay"]["P"] == pytest.approx(1.0) and cand["clean_session_retest"][
        "P"
    ] == pytest.approx(0.2)


def test_selection_is_deterministic(tmp_path):
    def mk():
        return tools(
            independent_replay="reproduced",
            clean_session_retest="persists",
            environment_health_check="healthy",
        )

    a = run(engine(mk()), mkctx(tmp_path, fid="f"))
    b = run(engine(mk()), mkctx(tmp_path, fid="f"))
    assert [s.selected for s in a.trace] == [s.selected for s in b.trace]
    assert [s.priority for s in a.trace] == [s.priority for s in b.trace]


def test_previous_attempts_lower_priority_in_candidates(tmp_path):
    ctx = mkctx(tmp_path, fid="fx")
    eng = engine(tools(independent_replay="reproduced"))
    R = [frozenset({D}), frozenset({A}), frozenset({E})]
    feas = {"independent_replay": frozenset(IR_FEAS)}
    p0 = eng._candidates(ctx, R, feas)[0].priority
    eng.attempts.record("fx", "independent_replay")
    c1 = eng._candidates(ctx, R, feas)[0]
    assert c1.attempts == 1 and c1.priority == pytest.approx(p0 / 2)
    eng.attempts.record("fx", "independent_replay")  # reaches max_attempts_per_test=2 -> inadmissible
    assert eng._candidates(ctx, R, feas) == []


def test_retry_limit_caps_executions_per_context(tmp_path):
    # exhaustive-like strategy that asks again: limit must hold
    class Again:
        name = "again"
        stop_when_resolved = False

        def select(self, cands, executed):
            return next((c for c in cands if c.test_id == "independent_replay"), None)

    t = tools(independent_replay=["reproduced", "not_reproduced", "reproduced"])
    r = run(
        AIBVEngine(t, costs(), EngineConfig(max_attempts_per_test=2, require_confirmation=False), Again()),
        mkctx(tmp_path),
    )
    assert r.tests_executed == 2 and t["independent_replay"].calls == 2
    assert r.trace[1].aggregated_outcome == "intermittent"


def test_intermittent_outcome_is_preserved_not_forced(tmp_path):
    t = tools(
        independent_replay="intermittent", clean_session_retest="persists", environment_health_check="healthy"
    )
    r = run(engine(t), mkctx(tmp_path))
    assert r.trace[0].aggregated_outcome in ("intermittent", "persists")


def test_budget_max_tests_stops_with_uncertain(tmp_path):
    t = tools(
        independent_replay="not_reproduced", clean_session_retest="absent", environment_health_check="healthy"
    )
    r = run(engine(t, EngineConfig(max_tests=1)), mkctx(tmp_path))
    assert (
        r.tests_executed == 1
        and r.stop_reason.startswith("budget_max_tests")
        and r.decision == Decision.UNCERTAIN
    )
    assert not r.repair_eligible


def test_budget_max_cost_stops(tmp_path):
    t = tools(
        independent_replay="not_reproduced", clean_session_retest="absent", environment_health_check="healthy"
    )
    r = run(engine(t, EngineConfig(max_cost=0.5)), mkctx(tmp_path))
    assert r.tests_executed == 1 and r.stop_reason.startswith("budget_max_cost")


def test_no_informative_test_keeps_uncertain(tmp_path):
    t = tools(
        network_inspection="supported",
        action_trace_verification="trace_valid",
        environment_health_check="healthy",
    )
    r = run(engine(t), mkctx(tmp_path))
    assert r.tests_executed == 0 and r.stop_reason.startswith("no_informative_test")
    assert r.decision == Decision.UNCERTAIN and not r.repair_eligible
    assert set(r.remaining_hypotheses) == {"defect", "agent_mistake", "environment_failure"}


def test_not_reproduced_stays_uncertain_between_agent_and_environment(tmp_path):
    t = tools(
        independent_replay="not_reproduced", clean_session_retest="absent", environment_health_check="healthy"
    )
    r = run(engine(t), mkctx(tmp_path))
    assert r.decision == Decision.UNCERTAIN
    assert set(r.remaining_hypotheses) == {
        "agent_mistake",
        "environment_failure",
    }  # overlap never assumed resolved
    assert not r.repair_eligible


def test_agent_mistake_decision_on_missing_trigger(tmp_path):
    r = run(engine(tools(independent_replay="trigger_missing")), mkctx(tmp_path))
    assert (
        r.decision == Decision.AGENT_MISTAKE
        and not r.repair_eligible
        and r.remaining_hypotheses == ["agent_mistake"]
    )


def test_environment_failure_decision_on_infra_failure(tmp_path):
    r = run(engine(tools(independent_replay="replay_infra_failure")), mkctx(tmp_path))
    assert r.decision == Decision.ENVIRONMENT_FAILURE and not r.repair_eligible


def test_contradictory_evidence_yields_uncertain(tmp_path):
    t = tools(
        independent_replay="reproduced", clean_session_retest="absent", environment_health_check="healthy"
    )
    r = run(engine(t, EngineConfig(require_confirmation=False), ExhaustiveStrategy()), mkctx(tmp_path))
    assert r.decision != Decision.CONFIRMED_DEFECT or not r.repair_eligible
    assert not r.repair_eligible
    assert all(
        len(h.split("+")) >= 2 for h in r.remaining_hypotheses
    )  # only multi-cause explanations survive


def test_confirmation_can_only_downgrade(tmp_path):
    t = tools(
        independent_replay="reproduced",
        clean_session_retest="persists",
        environment_health_check="degraded",
        network_inspection="supported",
    )
    r = run(engine(t), mkctx(tmp_path))
    assert not r.repair_eligible and "environment_failure" in r.secondary_causes + [
        c for h in r.remaining_hypotheses for c in h.split("+")
    ]
    assert any("confirmation" in b or "{defect}" in b for b in r.repair_blockers)


def test_unsupported_network_claim_blocks_repair(tmp_path):
    t = tools(
        independent_replay="reproduced",
        clean_session_retest="persists",
        environment_health_check="healthy",
        network_inspection="unsupported",
    )
    r = run(engine(t), mkctx(tmp_path))
    assert not r.repair_eligible


def test_expected_behavior_with_declared_spec(tmp_path):
    exp = Expectations(expected_statuses={"/legacy": [404]})
    t = tools(
        independent_replay="reproduced",
        expected_behavior_check="allowed_by_spec",
        clean_session_retest="persists",
        environment_health_check="healthy",
    )
    r = run(engine(t), mkctx(tmp_path, path="/legacy", expectations=exp))
    assert r.decision == Decision.EXPECTED_BEHAVIOR and not r.repair_eligible
    assert not any("presumption" in a for a in r.assumptions)
    assert [s.selected for s in r.trace][:2] == ["independent_replay", "expected_behavior_check"]


def test_expected_vs_defect_without_declaration_stays_uncertain(tmp_path):
    t = tools(
        independent_replay="reproduced", clean_session_retest="persists", environment_health_check="healthy"
    )
    r = run(engine(t), mkctx(tmp_path, status=403))
    assert r.decision == Decision.UNCERTAIN and set(r.remaining_hypotheses) == {"defect", "expected_behavior"}
    assert not r.repair_eligible


@pytest.mark.parametrize(
    "cat,agent", [(FindingCategory.UX, AgentId.A2_HCI), (FindingCategory.SECURITY, AgentId.A3_SECURITY)]
)
def test_hci_and_security_never_auto_confirmed(tmp_path, cat, agent):
    t = tools(independent_replay="reproduced")
    r = run(engine(t), mkctx(tmp_path, category=cat, agent=agent))
    assert r.decision == Decision.UNCERTAIN and not r.repair_eligible and r.tests_executed == 0
    assert t["independent_replay"].calls == 0 and r.stop_reason.startswith("out_of_scope")


def test_non_repairable_kind_confirmed_but_not_eligible(tmp_path):
    t = tools(
        independent_replay="reproduced", clean_session_retest="persists", environment_health_check="healthy"
    )
    r = run(engine(t), mkctx(tmp_path, kind="request_failed", status=None))
    assert r.decision == Decision.CONFIRMED_DEFECT and not r.repair_eligible
    assert any("not auto-repairable" in b for b in r.repair_blockers)


def test_trace_records_everything_required(tmp_path):
    t = tools(
        independent_replay="reproduced", clean_session_retest="persists", environment_health_check="healthy"
    )
    r = run(engine(t, cost=costs(independent_replay=2.0)), mkctx(tmp_path))
    d = json.loads(json.dumps(r.to_dict()))
    assert (
        d["formula"] == FORMULA and d["decision"] == "confirmed_defect" and d["cost_source"] == "test-fixed"
    )
    s = d["trace"][0]
    for key in (
        "selected",
        "gain",
        "cost",
        "attempts_before",
        "priority",
        "outcome",
        "hypotheses_before",
        "hypotheses_after",
        "candidates",
        "phase",
        "duration_seconds",
        "details",
    ):
        assert key in s
    assert all({"test", "G", "C", "N", "P"} <= set(c) for c in s["candidates"])
    assert s["priority"] == pytest.approx(s["gain"] / (s["cost"] * (1 + s["attempts_before"])), rel=1e-3)


def test_tool_outcome_outside_feasible_set_is_an_error(tmp_path):
    t = {"independent_replay": Fake("independent_replay", ["bogus"])}
    with pytest.raises(RuntimeError):
        run(engine(t), mkctx(tmp_path))


def test_possible_gain_ablation_selects_one_sided_tests(tmp_path):
    t = tools(
        network_inspection="supported",
        independent_replay="reproduced",
        clean_session_retest="persists",
        environment_health_check="healthy",
    )
    r = run(engine(t, EngineConfig(gain_mode="possible"), AIBVStrategy("possible")), mkctx(tmp_path))
    assert r.strategy == "aibv_possible_gain"
    assert any(c["G_partial_logged"] > c["G"] for c in r.trace[0].candidates)


# ------------------------------------------------------------------ baselines
def _all_tools():
    return tools(
        network_inspection="supported",
        action_trace_verification="trace_valid",
        expected_behavior_check="violates_spec",
        independent_replay="reproduced",
        clean_session_retest="persists",
        environment_health_check="healthy",
    )


def test_fixed_order_baseline_follows_fixed_list(tmp_path):
    r = run(
        engine(_all_tools(), EngineConfig(require_confirmation=False), FixedOrderStrategy()), mkctx(tmp_path)
    )
    order = [s.selected for s in r.trace]
    assert order == [
        t
        for t in (
            "network_inspection",
            "action_trace_verification",
            "expected_behavior_check",
            "independent_replay",
            "clean_session_retest",
            "environment_health_check",
        )
        if t in order
    ]
    assert order[0] == "network_inspection"


def test_random_baseline_is_seed_reproducible(tmp_path):
    def seq(seed):
        r = run(
            engine(_all_tools(), EngineConfig(require_confirmation=False), RandomStrategy(seed)),
            mkctx(tmp_path),
        )
        return [s.selected for s in r.trace]

    assert seq(7) == seq(7)
    assert len({tuple(seq(s)) for s in range(12)}) > 1  # different seeds really do change the order


def test_exhaustive_baseline_runs_every_applicable_test_once(tmp_path):
    t = _all_tools()
    r = run(
        engine(t, EngineConfig(max_tests=20, require_confirmation=False), ExhaustiveStrategy()),
        mkctx(tmp_path),
    )
    assert r.tests_executed == len(t) and all(f.calls == 1 for f in t.values())


def test_replay_only_baseline_maps_outcomes(tmp_path, monkeypatch):
    class FakeIR(Fake):
        def __init__(self):
            super().__init__("independent_replay", ["reproduced"])

    monkeypatch.setattr(baselines, "IndependentReplay", FakeIR)
    r = asyncio.run(ReplayOnlyValidator().validate(mkctx(tmp_path)))
    assert (
        r.decision == Decision.CONFIRMED_DEFECT and r.repair_eligible and r.tests_executed == 1
    )  # no safeguards by design


def test_direct_llm_baseline_is_interface_only(tmp_path):
    ctx = mkctx(tmp_path)
    with pytest.raises(LLMNotConfigured):
        asyncio.run(DirectLLMValidator().validate(ctx))

    class Client:
        def classify(self, finding_json):
            assert "finding_id" in finding_json
            return {"label": "confirmed_defect", "rationale": "looks broken"}

    r = asyncio.run(DirectLLMValidator(Client()).validate(ctx))
    assert (
        r.decision == Decision.CONFIRMED_DEFECT
        and r.trace == []
        and r.evidence_level == "unverified_llm_claim"
    )

    class Bad:
        def classify(self, finding_json):
            return {"label": "maybe"}

    with pytest.raises(ValueError):
        asyncio.run(DirectLLMValidator(Bad()).validate(ctx))


# ------------------------------------------------------------------ separation from ground truth
def test_aibv_code_never_touches_ground_truth_or_benchmark():
    root = Path(__file__).resolve().parents[1] / "app"
    files = list((root / "research" / "aibv").glob("*.py")) + [
        root / "agents" / "validation_agent" / "agent.py",
        root / "tools" / "replay_browser.py",
    ]
    for f in files:
        src = f.read_text(encoding="utf-8")
        assert not re.search(r"ground_truth|benchmark/", src), (
            f"{f.name} references ground truth / benchmark data"
        )
