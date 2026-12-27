"""AIBV v3 tests: the `repeated_retest` decision logic, its matrix row, and the engine wiring. Scripted fake tools: no browser, no network.
The real test against real servers is exercised by scripts/run_aibv_v3.py (see docs/aibv-v3-preregistration.md)."""

from __future__ import annotations

import asyncio

from app.research.aibv import matrix
from app.research.aibv.engine import AIBVEngine, AIBVStrategy, EngineConfig
from app.research.aibv.formula import FORMULA
from app.research.aibv.model import Cause, Decision
from app.research.aibv.repeated import (
    EXT_FIXED_ORDER,
    EXT_ROW,
    OUTCOMES,
    TEST_ID,
    classify,
    exhaustive_ext,
    extended_cells,
    fixed_order_ext,
)
from app.research.aibv.types import ToolResult
from tests.test_aibv_unit import FEAS, Fake, costs, mkctx

D, A, E, X = Cause.DEFECT, Cause.AGENT_MISTAKE, Cause.ENV_FAILURE, Cause.EXPECTED
FEAS_RR = frozenset(OUTCOMES)


def test_classify_counts():
    assert classify(8, 0, 0, 8) == "persistent_failure"
    assert classify(4, 4, 0, 8) == "intermittent_failure"
    assert classify(1, 7, 0, 8) == "intermittent_failure"
    assert classify(0, 8, 0, 8) == "not_observed"
    assert classify(0, 0, 8, 8) == "unreachable"
    assert classify(3, 0, 5, 8) == "unreachable"  # half or more of the probes errored: no evidence about the application
    assert classify(7, 0, 1, 8) == "persistent_failure"  # one stray error does not turn a persistent failure into 'unreachable'
    assert classify(3, 0, 0, 3) == "persistent_failure" and classify(2, 1, 0, 3) == "intermittent_failure"


def test_every_outcome_is_covered_by_some_cell():
    union = set().union(*EXT_ROW.values())
    assert union == set(OUTCOMES)


def test_defect_and_environment_cells_are_disjoint_so_the_approved_gain_is_positive():
    assert not (EXT_ROW[D] & EXT_ROW[E])
    hyps = [frozenset({D}), frozenset({E})]
    cells = extended_cells()
    assert matrix.gain(TEST_ID, hyps, FEAS_RR, cells) == 1  # guaranteed separation: the approved G counts this pair


def test_extending_the_matrix_does_not_touch_the_approved_one():
    before = {t: dict(r) for t, r in matrix.BASE_MATRIX.items()}
    cells = extended_cells()
    assert TEST_ID in cells and TEST_ID not in matrix.BASE_MATRIX
    assert {t: dict(r) for t, r in matrix.BASE_MATRIX.items()} == before
    for t in matrix.BASE_MATRIX:
        assert cells[t] == matrix.BASE_MATRIX[t]
    assert FORMULA == "P(t) = G(t) / [C(t) * (1 + N(t))]"


def test_fixed_order_ext_appends_the_new_test_last_and_exhaustive_does_not_stop():
    assert EXT_FIXED_ORDER[-1] == TEST_ID and EXT_FIXED_ORDER[:-1] == tuple(FEAS_ORIGINAL_ORDER)
    assert fixed_order_ext().stop_when_resolved is True and exhaustive_ext().stop_when_resolved is False


FEAS_ORIGINAL_ORDER = (
    "network_inspection",
    "console_inspection",
    "action_trace_verification",
    "expected_behavior_check",
    "independent_replay",
    "clean_session_retest",
    "environment_health_check",
)


def _tools(rr_outcome, **others):
    out = {t: Fake(t, [o]) for t, o in others.items()}
    out[TEST_ID] = Fake(TEST_ID, [rr_outcome], feasible=FEAS_RR)
    return out


def _cost():
    c = costs()
    c._costs[TEST_ID] = 5.0
    return c


FEAS_PATCH = dict(FEAS)
FEAS_PATCH[TEST_ID] = set(OUTCOMES)


def _learned_like():
    """What the Phase 9c learning found: under an intermittent infrastructure failure a replay can say `reproduced` and the retest
    `persists`, so those outcomes no longer exclude the environment-failure hypothesis."""
    base = {t: dict(r) for t, r in matrix.BASE_MATRIX.items()}
    base["independent_replay"][E] = base["independent_replay"][E] | {"reproduced"}
    base["clean_session_retest"][E] = base["clean_session_retest"][E] | {"persists"}
    return base


def _run(tmp_path, rr_outcome, retest, replay="reproduced", **cfg):
    # Same evidence as a persistent defect AND an intermittent failure for every old test (what Phase 9c found); only the new test differs.
    tools = _tools(
        rr_outcome,
        independent_replay=replay,
        clean_session_retest=retest,
        environment_health_check="healthy",
        network_inspection="supported",
    )
    eng = AIBVEngine(tools, _cost(), EngineConfig(max_tests=8, **cfg), AIBVStrategy("guaranteed"), cells=extended_cells(_learned_like()))
    return asyncio.run(eng.validate(mkctx(tmp_path))), tools


def test_new_test_separates_persistent_defect_from_intermittent_failure(tmp_path):
    persistent, _ = _run(tmp_path, "persistent_failure", "persists")
    assert persistent.decision == Decision.CONFIRMED_DEFECT and persistent.repair_eligible
    assert TEST_ID in [s.selected for s in persistent.trace]


def test_intermittent_outcome_makes_it_an_environment_failure_and_never_repairable(tmp_path):
    res, _ = _run(tmp_path, "intermittent_failure", "persists")
    assert res.decision == Decision.ENVIRONMENT_FAILURE
    assert not res.repair_eligible


def test_unreachable_origin_is_not_a_defect(tmp_path):
    res, _ = _run(tmp_path, "unreachable", "unreachable", replay="replay_infra_failure")
    assert res.decision != Decision.CONFIRMED_DEFECT and not res.repair_eligible


def test_with_the_hand_matrix_the_old_tests_already_exclude_environment_so_the_new_test_is_not_needed(tmp_path):
    """Documents a limit of v3_min: the hand-written cells (E never `reproduced`/`persists`) are what v2 showed to be wrong."""
    tools = _tools(
        "persistent_failure",
        independent_replay="reproduced",
        clean_session_retest="persists",
        environment_health_check="healthy",
        network_inspection="supported",
    )
    eng = AIBVEngine(tools, _cost(), EngineConfig(max_tests=8), AIBVStrategy("guaranteed"), cells=extended_cells())
    res = asyncio.run(eng.validate(mkctx(tmp_path)))
    assert res.decision == Decision.CONFIRMED_DEFECT and TEST_ID not in [s.selected for s in res.trace]


def test_original_engine_with_original_tools_is_unaffected_by_this_module(tmp_path):
    from tests.test_aibv_unit import tools as base_tools

    eng = AIBVEngine(
        base_tools(independent_replay="reproduced", clean_session_retest="persists", environment_health_check="healthy", network_inspection="supported"),
        costs(),
        EngineConfig(),
        AIBVStrategy("guaranteed"),
    )
    res = asyncio.run(eng.validate(mkctx(tmp_path)))
    assert all(s.selected != TEST_ID for s in res.trace)


def test_toolresult_outcome_must_be_inside_the_feasible_set(tmp_path):
    bad = _tools("persistent")  # not a valid outcome
    eng = AIBVEngine(bad, _cost(), EngineConfig(max_tests=8), AIBVStrategy("guaranteed"), cells=extended_cells())
    try:
        asyncio.run(eng.validate(mkctx(tmp_path)))
    except RuntimeError as exc:
        assert "outside its feasible set" in str(exc)
    else:
        raise AssertionError("an outcome outside the feasible set must be rejected")


def test_toolresult_type_is_the_shared_one():
    assert ToolResult("persistent_failure").outcome in OUTCOMES
