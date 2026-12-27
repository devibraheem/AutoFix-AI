"""Phase 9 tests: the information-gain baseline (B6), the Gemini direct baseline plumbing and the statistics helpers.
Scripted fake tools only: no browser, no network, no model."""

from __future__ import annotations

import asyncio
import importlib.util
import math
import sys
from pathlib import Path

import pytest

from app.research.aibv.baselines import DirectLLMValidator
from app.research.aibv.engine import EngineConfig
from app.research.aibv.infogain import InfoGainEngine, Likelihood, entropy
from app.research.aibv.model import Cause, Decision
from tests.test_aibv_unit import FEAS, Fake, costs, mkctx

D, A, E, X = Cause.DEFECT, Cause.AGENT_MISTAKE, Cause.ENV_FAILURE, Cause.EXPECTED


def _load_analysis():
    p = Path(__file__).resolve().parents[1] / "scripts" / "analyze_aibv_phase9.py"
    spec = importlib.util.spec_from_file_location("analyze_aibv_phase9", p)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    sys.modules["analyze_aibv_phase9"] = mod
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


ST = _load_analysis()


def _tools(**outcomes):
    return {t: Fake(t, o if isinstance(o, list) else [o]) for t, o in outcomes.items()}


# ------------------------------------------------------------------ entropy / likelihood
def test_entropy_values():
    assert entropy({D: 1.0}) == 0.0
    assert entropy({D: 0.5, A: 0.5}) == pytest.approx(1.0)
    assert entropy({D: 0.25, A: 0.25, E: 0.25, X: 0.25}) == pytest.approx(2.0)


def test_uniform_likelihood_follows_the_rule_matrix():
    lik = Likelihood()
    feas = frozenset(FEAS["independent_replay"])
    # A's cell is {not_reproduced, trigger_missing}: two outcomes, each 1/2; 'reproduced' is impossible under A
    assert lik.p("independent_replay", A, "not_reproduced", feas) == pytest.approx(0.5)
    assert lik.p("independent_replay", A, "reproduced", feas) == 0.0
    assert lik.p("independent_replay", D, "reproduced", frozenset({"reproduced"})) == 1.0
    assert lik.p("independent_replay", D, "not_a_real_outcome", feas) == 0.0


def test_calibrated_likelihood_is_laplace_smoothed_and_normalised():
    feas = frozenset({"persists", "absent", "unreachable"})
    lik = Likelihood({("clean_session_retest", D, "persists"): 9})
    total = sum(lik.p("clean_session_retest", D, o, feas) for o in feas)
    assert total == pytest.approx(1.0)
    assert lik.p("clean_session_retest", D, "persists", feas) == pytest.approx(10 / 12)
    assert lik.p("clean_session_retest", D, "absent", feas) == pytest.approx(1 / 12)  # never zero: smoothing


# ------------------------------------------------------------------ engine behaviour
def test_infogain_picks_an_informative_test_and_decides_like_the_engine(tmp_path):
    ctx = mkctx(tmp_path)
    t = _tools(
        independent_replay="reproduced",
        clean_session_retest="persists",
        environment_health_check="healthy",
        network_inspection="supported",
    )
    eng = InfoGainEngine(t, costs(), EngineConfig(), Likelihood(), "infogain_uniform")
    res = asyncio.run(eng.validate(ctx))
    assert res.strategy == "infogain_uniform"
    assert res.decision == Decision.CONFIRMED_DEFECT
    assert res.repair_eligible  # same confirmation phase and gate as AIBV
    assert res.tests_executed >= 1
    assert all(s.gain in (0, 1) for s in res.trace if s.phase == "selection")  # documented informative flag


def test_infogain_never_repeats_a_test_and_stops_when_nothing_is_informative(tmp_path):
    ctx = mkctx(tmp_path)
    t = _tools(independent_replay="intermittent", environment_health_check="healthy")
    res = asyncio.run(InfoGainEngine(t, costs(), EngineConfig(require_confirmation=False)).validate(ctx))
    ran = [s.selected for s in res.trace]
    assert len(ran) == len(set(ran))
    assert res.decision in (Decision.UNCERTAIN, Decision.ENVIRONMENT_FAILURE, Decision.CONFIRMED_DEFECT)


def test_infogain_zero_information_test_is_not_chosen(tmp_path):
    """health check alone cannot separate defect from agent mistake: IG = 0, so it is never selected for them."""
    ctx = mkctx(tmp_path)
    t = _tools(environment_health_check="healthy")
    eng = InfoGainEngine(t, costs(), EngineConfig(require_confirmation=False))
    res = asyncio.run(eng.validate(ctx))
    # with only the health check available the engine may run it once (it can separate environment failure),
    # but must never run it twice
    assert [s.selected for s in res.trace].count("environment_health_check") <= 1


# ------------------------------------------------------------------ direct LLM baseline
class _AsyncClient:
    def __init__(self, label):
        self.label, self.seen = label, []

    async def aclassify(self, text):
        self.seen.append(text)
        return {"label": self.label, "rationale": "r"}


def test_direct_llm_uses_the_neutral_renderer_and_async_client(tmp_path):
    ctx = mkctx(tmp_path)
    client = _AsyncClient("confirmed_defect")
    v = DirectLLMValidator(client, render=lambda c: "NEUTRAL")
    res = asyncio.run(v.validate(ctx))
    assert client.seen == ["NEUTRAL"]
    assert res.decision == Decision.CONFIRMED_DEFECT and res.evidence_level == "unverified_llm_claim"
    assert res.tests_executed == 0


def test_direct_llm_rejects_an_invalid_label(tmp_path):
    ctx = mkctx(tmp_path)
    with pytest.raises(ValueError):
        asyncio.run(DirectLLMValidator(_AsyncClient("maybe")).validate(ctx))


# ------------------------------------------------------------------ statistics helpers
def test_wilson_interval_known_values():
    lo, hi = ST.wilson(0, 10)
    assert lo == pytest.approx(0.0, abs=1e-9) and hi == pytest.approx(0.2775, abs=1e-3)
    lo, hi = ST.wilson(5, 10)
    assert (lo, hi) == (pytest.approx(0.2366, abs=1e-3), pytest.approx(0.7634, abs=1e-3))
    assert all(math.isnan(v) for v in ST.wilson(0, 0))


def test_mcnemar_exact_known_values():
    assert ST.mcnemar_exact(0, 0) == 1.0
    assert ST.mcnemar_exact(5, 5) == 1.0
    assert ST.mcnemar_exact(0, 7) == pytest.approx(2 * (1 / 128))  # 2 * P(X <= 0 | n=7, p=.5)
    assert ST.mcnemar_exact(1, 9) == pytest.approx(2 * (1 + 10) / 1024)


def test_holm_adjustment():
    assert ST.holm([0.01, 0.04, 0.03]) == pytest.approx([0.03, 0.06, 0.06])
    assert ST.holm([0.5]) == [0.5]
    assert max(ST.holm([0.4, 0.9])) <= 1.0


def test_bootstrap_ci_contains_the_mean_and_is_reproducible():
    diffs = [0.0, 1.0, 1.0, 0.0, 1.0, 0.0, 0.0, 1.0]
    m1, lo1, hi1 = ST.boot_ci(diffs, 2000, seed=3)
    m2, lo2, hi2 = ST.boot_ci(diffs, 2000, seed=3)
    assert (m1, lo1, hi1) == (m2, lo2, hi2)
    assert lo1 <= m1 <= hi1 and m1 == pytest.approx(0.5)
    assert ST.boot_ci([0.0, 0.0, 0.0], 500)[1:] == (0.0, 0.0)


# ------------------------------------------------------------------ Phase 9b experimental variants (approved AIBV untouched)
def test_expected_gain_is_between_zero_and_guaranteed_pairs():
    from app.research.aibv import matrix

    hyps = [frozenset({D}), frozenset({A}), frozenset({E})]
    feas = frozenset(FEAS["network_inspection"])
    eg = matrix.expected_gain("network_inspection", hyps, feas)
    g = matrix.gain("network_inspection", hyps, feas)
    assert g == 0 and 0 < eg < 3  # overlapping cells: nothing guaranteed, but some chance to separate
    feas_r = frozenset(FEAS["independent_replay"])
    assert matrix.expected_gain("independent_replay", hyps, feas_r) >= matrix.gain(
        "independent_replay", hyps, feas_r
    )
    assert (
        matrix.expected_gain("independent_replay", [frozenset({D})], feas_r) == 0.0
    )  # one hypothesis: nothing to separate


def _agent_mistake_tools():
    return _tools(
        clean_session_retest="absent",
        network_inspection="unsupported",
        independent_replay="not_reproduced",
        environment_health_check="healthy",
    )


def test_default_aibv_is_unchanged_and_stops_uncertain_where_final_test_helps(tmp_path):
    from app.research.aibv.engine import AIBVEngine, AIBVStrategy

    ctx = mkctx(tmp_path, kind="api_error", status=500)
    cost = costs(
        clean_session_retest=1.0, network_inspection=5.0, independent_replay=9.0, environment_health_check=9.0
    )
    base = asyncio.run(
        AIBVEngine(
            _agent_mistake_tools(), cost, EngineConfig(require_confirmation=False), AIBVStrategy()
        ).validate(ctx)
    )
    assert (
        not EngineConfig().final_cheap_test and EngineConfig().gain_mode == "guaranteed"
    )  # approved defaults
    final = asyncio.run(
        AIBVEngine(
            _agent_mistake_tools(),
            cost,
            EngineConfig(require_confirmation=False, final_cheap_test=True),
            AIBVStrategy(),
        ).validate(ctx)
    )
    assert final.tests_executed <= base.tests_executed + 1
    if base.decision == Decision.UNCERTAIN:  # the situation the variant is designed for
        assert final.tests_executed == base.tests_executed + 1
        assert final.decision == Decision.AGENT_MISTAKE
    else:  # approved AIBV already resolved it: the variant must not change a resolved case
        assert final.decision == base.decision and final.tests_executed == base.tests_executed


def test_final_cheap_test_runs_at_most_once(tmp_path):
    from app.research.aibv.engine import AIBVEngine, AIBVStrategy

    ctx = mkctx(tmp_path, kind="api_error", status=500)
    t = _tools(
        clean_session_retest="absent",
        network_inspection="supported",
        independent_replay="intermittent",
        environment_health_check="healthy",
    )
    res = asyncio.run(
        AIBVEngine(
            t, costs(), EngineConfig(require_confirmation=False, final_cheap_test=True), AIBVStrategy()
        ).validate(ctx)
    )
    ran = [s.selected for s in res.trace]
    assert len(ran) == len(set(ran)) <= 5


def test_expected_gain_strategy_runs_and_keeps_the_repair_gate(tmp_path):
    from app.research.aibv.engine import AIBVEngine, AIBVExpectedGainStrategy

    ctx = mkctx(tmp_path, kind="api_error", status=500)
    t = _tools(
        independent_replay="reproduced",
        clean_session_retest="persists",
        environment_health_check="healthy",
        network_inspection="supported",
    )
    res = asyncio.run(
        AIBVEngine(t, costs(), EngineConfig(gain_mode="expected"), AIBVExpectedGainStrategy()).validate(ctx)
    )
    assert res.decision == Decision.CONFIRMED_DEFECT and res.repair_eligible


# ------------------------------------------------------------------ AIBV v2 pieces (learned matrix, deterministic tests once)
def test_fit_cells_learns_observed_outcomes_and_falls_back_for_unseen_pairs():
    from app.research.aibv.learn import fit_cells
    from app.research.aibv.matrix import BASE_MATRIX

    obs = [
        ("environment_failure", "independent_replay", "reproduced"),
        ("environment_failure", "independent_replay", "not_reproduced"),
        ("confirmed_defect", "independent_replay", "reproduced"),
        ("uncertain", "independent_replay", "intermittent"),  # no cause: skipped
    ]
    cells, report = fit_cells(obs)
    assert cells["independent_replay"][E] == frozenset({"reproduced", "not_reproduced"})
    assert cells["independent_replay"][D] == frozenset({"reproduced"})
    assert (
        cells["independent_replay"][A] == BASE_MATRIX["independent_replay"][A]
    )  # never observed -> hand-written fallback
    assert "independent_replay/agent_mistake" in report["fallback_to_hand_written"]
    cells2, _ = fit_cells(obs, min_count=2)  # an outcome seen once is dropped when two are required
    assert cells2["independent_replay"][E] == BASE_MATRIX["independent_replay"][E]


def test_custom_cells_change_what_is_consistent(tmp_path):
    from app.research.aibv import matrix

    feas = frozenset(FEAS["independent_replay"])
    obs = {"independent_replay": ("reproduced", feas)}
    hyps = [frozenset({D}), frozenset({E})]
    assert matrix.consistent(hyps, obs) == [frozenset({D})]  # hand-written matrix: only a defect reproduces
    learned = {
        "independent_replay": {**matrix.BASE_MATRIX["independent_replay"], E: frozenset({"reproduced"})}
    }
    assert set(matrix.consistent(hyps, obs, learned)) == {frozenset({D}), frozenset({E})}


def test_deterministic_once_never_offers_a_stored_evidence_test_twice(tmp_path):
    from app.research.aibv.engine import AIBVEngine, AIBVExpectedGainStrategy

    ctx = mkctx(tmp_path, kind="api_error", status=500)
    t = _tools(
        network_inspection="supported",
        action_trace_verification="trace_valid",
        independent_replay="reproduced",
        clean_session_retest="persists",
        environment_health_check="healthy",
    )
    cfg = EngineConfig(gain_mode="expected", deterministic_once=True)
    res = asyncio.run(AIBVEngine(t, costs(), cfg, AIBVExpectedGainStrategy()).validate(ctx))
    ran = [s.selected for s in res.trace]
    for det in ("network_inspection", "action_trace_verification"):
        assert ran.count(det) <= 1
    assert (
        res.decision == Decision.CONFIRMED_DEFECT and res.repair_eligible
    )  # the Phase 9b failure mode is gone
