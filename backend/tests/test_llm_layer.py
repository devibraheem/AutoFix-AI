"""ManagedLLM behaviour with a scripted provider: retries, budgets, timeouts, validation, cancellation, usage."""

from __future__ import annotations

import asyncio

import pytest
from pydantic import ValidationError

from app.llm import (
    BudgetExceeded,
    LLMCancelled,
    LLMConfig,
    LLMInvalidResponse,
    LLMNotConfigured,
    LLMPermanent,
    LLMRateLimited,
    LLMRequest,
    LLMTimeout,
    LLMTransient,
    ManagedLLM,
    build_provider,
)
from app.llm.mock import ScriptedProvider
from app.orchestrator.models import PlanDecision

GOOD = PlanDecision(action="visit_link", option_id="L1", rationale="next page")
REQ = LLMRequest(system="sys", user="user", purpose="t")


def mk(responses, **cfg):
    sleeps: list[float] = []

    async def fake_sleep(s: float) -> None:
        sleeps.append(s)

    base = dict(backoff_base_seconds=1.0, backoff_max_seconds=10.0, timeout_seconds=2.0)
    base.update(cfg)
    prov = ScriptedProvider(responses)
    return ManagedLLM(prov, LLMConfig(**base), sleep=fake_sleep), prov, sleeps


def run(coro):
    return asyncio.run(coro)


def test_valid_structured_response_is_parsed_and_usage_recorded():
    llm, prov, _ = mk([GOOD])
    out = run(llm.structured(REQ, PlanDecision))
    assert out == GOOD and llm.requests_used == 1
    assert (
        llm.records[0].ok and llm.records[0].usage.total_tokens > 0 and llm.records[0].usage.estimated is True
    )
    assert llm.tokens_used == llm.records[0].usage.total_tokens


def test_code_fenced_json_is_accepted():
    llm, _, _ = mk(["```json\n" + GOOD.model_dump_json() + "\n```"])
    assert run(llm.structured(REQ, PlanDecision)) == GOOD


def test_rate_limit_is_retried_with_exponential_backoff_and_retry_after():
    llm, prov, sleeps = mk([LLMRateLimited("429"), LLMRateLimited("429", retry_after=7), GOOD], max_retries=3)
    assert run(llm.structured(REQ, PlanDecision)) == GOOD
    assert sleeps == [1.0, 7.0]  # 2nd wait honours retry_after (> computed 2.0)
    assert llm.requests_used == 3 and [r.ok for r in llm.records] == [False, False, True]


def test_backoff_is_capped():
    llm, _, sleeps = mk(
        [LLMTransient("x")] * 4 + [GOOD], max_retries=4, backoff_base_seconds=4.0, backoff_max_seconds=10.0
    )
    run(llm.structured(REQ, PlanDecision))
    assert sleeps == [4.0, 8.0, 10.0, 10.0]


def test_transient_retries_are_bounded_then_raised():
    llm, prov, _ = mk([LLMTransient("down")] * 5, max_retries=2)
    with pytest.raises(LLMTransient):
        run(llm.structured(REQ, PlanDecision))
    assert llm.requests_used == 3  # 1 try + 2 retries


def test_permanent_errors_are_not_retried():
    llm, _, sleeps = mk([LLMPermanent("403"), GOOD])
    with pytest.raises(LLMPermanent):
        run(llm.structured(REQ, PlanDecision))
    assert llm.requests_used == 1 and sleeps == []


@pytest.mark.parametrize(
    "bad",
    [
        "not json",
        "{}",
        '{"action":"delete_everything"}',
        '{"action":"visit_link","option_id":"L1","tool":"shell","cmd":"rm -rf /"}',
        '{"action":"visit_link"}',
    ],
)
def test_invalid_structured_output_is_rejected_after_bounded_reask(bad):
    llm, _, _ = mk([bad, bad, GOOD], max_invalid_retries=1)
    with pytest.raises(LLMInvalidResponse):
        run(llm.structured(REQ, PlanDecision))
    assert llm.requests_used == 2


def test_invalid_then_valid_is_recovered():
    llm, _, _ = mk(["garbage", GOOD], max_invalid_retries=1)
    assert run(llm.structured(REQ, PlanDecision)) == GOOD and llm.requests_used == 2


def test_request_budget_counts_retries_and_is_enforced():
    llm, _, _ = mk([LLMTransient("x"), GOOD, GOOD], request_budget=2, max_retries=5)
    run(llm.structured(REQ, PlanDecision))  # used 2
    with pytest.raises(BudgetExceeded):
        run(llm.structured(REQ, PlanDecision))
    assert llm.requests_used == 2


def test_token_budget_is_enforced():
    llm, _, _ = mk([GOOD, GOOD], token_budget=1)
    run(llm.structured(REQ, PlanDecision))  # first call allowed (budget checked before the call)
    with pytest.raises(BudgetExceeded):
        run(llm.structured(REQ, PlanDecision))


def test_timeout_becomes_retryable_timeout_error():
    async def slow(_req):
        await asyncio.sleep(5)

    prov = ScriptedProvider([slow, GOOD])

    async def go():
        sleeps = []

        async def fs(s):
            sleeps.append(s)

        llm = ManagedLLM(
            prov, LLMConfig(timeout_seconds=0.2, max_retries=1, backoff_base_seconds=0.0), sleep=fs
        )
        return await llm.structured(REQ, PlanDecision), llm

    out, llm = run(go())
    assert out == GOOD and "LLMTimeout" in (llm.records[0].error or "")


def test_timeout_without_retries_raises():
    async def slow(_req):
        await asyncio.sleep(5)

    llm = ManagedLLM(ScriptedProvider([slow]), LLMConfig(timeout_seconds=0.1, max_retries=0))
    with pytest.raises(LLMTimeout):
        run(llm.structured(REQ, PlanDecision))


def test_cancellation_stops_before_any_call():
    llm = ManagedLLM(ScriptedProvider([GOOD]), LLMConfig(), is_cancelled=lambda: True)
    with pytest.raises(LLMCancelled):
        run(llm.structured(REQ, PlanDecision))
    assert llm.requests_used == 0


def test_usage_summary_and_cost_only_from_configured_prices():
    llm, _, _ = mk([GOOD, GOOD])
    run(llm.structured(REQ, PlanDecision))
    run(llm.structured(REQ, PlanDecision))
    s = llm.usage_summary()
    assert s["requests"] == 2 and s["cost_usd"] is None and "not configured" in s["cost_note"]
    s2 = llm.usage_summary(price_in=1.0, price_out=2.0)
    expected = round((s["prompt_tokens"] * 1.0 + s["completion_tokens"] * 2.0) / 1e6, 6)
    assert s2["cost_usd"] == expected and s["tokens_estimated"] is True


def test_plan_decision_schema_is_strict():
    with pytest.raises(ValidationError):
        PlanDecision(action="visit_link")  # option required
    with pytest.raises(ValidationError):
        PlanDecision(action="finish", tool="shell")  # extra field forbidden
    with pytest.raises(ValidationError):
        PlanDecision(action="run_shell", option_id="L1")
    assert PlanDecision(action="finish").option_id is None


def test_build_provider_rules():
    from app.config.settings import Settings

    assert build_provider(Settings(llm_provider="none")) is None
    with pytest.raises(LLMNotConfigured):
        build_provider(Settings(llm_provider="gemini", gemini_api_key=""))
    with pytest.raises(LLMNotConfigured):
        build_provider(Settings(llm_provider="unknown"))
    p = build_provider(Settings(llm_provider="gemini", gemini_api_key="k", gemini_model="m-1"))
    assert p.name == "gemini" and p.model == "m-1"


def test_settings_never_expose_key_in_repr():
    from app.config.settings import Settings

    assert "super-secret" not in repr(Settings(gemini_api_key="super-secret"))
