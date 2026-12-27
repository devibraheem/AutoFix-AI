"""ManagedLLM: budgets, timeout, bounded retries with backoff, cancellation, schema validation, usage log."""

from __future__ import annotations

import asyncio
import re
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime

from pydantic import ValidationError

from app.llm.errors import (
    BudgetExceeded,
    LLMCancelled,
    LLMError,
    LLMInvalidResponse,
    LLMPermanent,
    LLMRateLimited,
    LLMTimeout,
    LLMTransient,
)
from app.llm.types import LLMConfig, LLMProvider, LLMRecord, LLMRequest, T, Usage

_FENCE = re.compile(r"^\s*```(?:json)?\s*|\s*```\s*$", re.I)


class ManagedLLM:
    def __init__(
        self,
        provider: LLMProvider,
        config: LLMConfig,
        *,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        is_cancelled: Callable[[], bool] = lambda: False,
    ) -> None:
        self.provider, self.config = provider, config
        self._sleep, self._cancelled = sleep, is_cancelled
        self.records: list[LLMRecord] = []

    # ------------------------------------------------------------------ accounting
    @property
    def requests_used(self) -> int:
        return len(self.records)

    @property
    def tokens_used(self) -> int:
        return sum(r.usage.total_tokens for r in self.records)

    def usage_summary(self, price_in: float | None = None, price_out: float | None = None) -> dict:
        p = sum(r.usage.prompt_tokens for r in self.records)
        c = sum(r.usage.completion_tokens for r in self.records)
        cost = (
            None if price_in is None or price_out is None else round((p * price_in + c * price_out) / 1e6, 6)
        )
        return {
            "provider": self.provider.name,
            "model": self.provider.model,
            "requests": self.requests_used,
            "failed_requests": sum(not r.ok for r in self.records),
            "prompt_tokens": p,
            "completion_tokens": c,
            "total_tokens": p + c,
            "tokens_estimated": any(r.usage.estimated for r in self.records),
            "cost_usd": cost,
            "cost_note": "pricing not configured" if cost is None else "from configured prices",
            "total_latency_seconds": round(sum(r.latency_seconds for r in self.records), 3),
        }

    def _check_budget(self) -> None:
        if self._cancelled():
            raise LLMCancelled("cancelled")
        if self.requests_used >= self.config.request_budget:
            raise BudgetExceeded(f"LLM request budget exhausted ({self.config.request_budget})")
        if self.tokens_used >= self.config.token_budget:
            raise BudgetExceeded(f"LLM token budget exhausted ({self.config.token_budget})")

    # ------------------------------------------------------------------ main entry
    async def structured(self, request: LLMRequest, schema: type[T]) -> T:
        """Return a validated `schema` instance or raise a typed LLMError. Never returns unvalidated text."""
        cfg = self.config
        transient_left, invalid_left = cfg.max_retries, cfg.max_invalid_retries
        attempt = 0
        while True:
            self._check_budget()
            attempt += 1
            t0 = time.monotonic()
            usage = Usage()
            try:
                try:
                    text, usage = await asyncio.wait_for(
                        self.provider.generate(request, schema, cfg), timeout=cfg.timeout_seconds
                    )
                except TimeoutError as exc:
                    raise LLMTimeout(f"no answer within {cfg.timeout_seconds}s") from exc
                try:
                    parsed = schema.model_validate_json(_FENCE.sub("", text or ""))
                except (ValidationError, ValueError) as exc:
                    raise LLMInvalidResponse(
                        f"response is not a valid {schema.__name__}: {str(exc)[:200]}"
                    ) from exc
                self._record(request, attempt, True, None, t0, usage)
                return parsed
            except LLMCancelled:
                raise
            except LLMError as exc:
                self._record(request, attempt, False, f"{type(exc).__name__}: {exc}", t0, usage)
                if isinstance(exc, LLMInvalidResponse):
                    if invalid_left <= 0:
                        raise
                    invalid_left -= 1
                    continue
                if isinstance(exc, (LLMRateLimited, LLMTransient)):
                    if transient_left <= 0:
                        raise
                    transient_left -= 1
                    delay = min(cfg.backoff_max_seconds, cfg.backoff_base_seconds * 2 ** (attempt - 1))
                    if isinstance(exc, LLMRateLimited) and exc.retry_after:
                        delay = min(cfg.backoff_max_seconds, max(delay, exc.retry_after))
                    await self._sleep(delay)
                    continue
                raise  # LLMPermanent, BudgetExceeded, LLMNotConfigured ...

    def _record(
        self, req: LLMRequest, attempt: int, ok: bool, err: str | None, t0: float, usage: Usage
    ) -> None:
        self.records.append(
            LLMRecord(
                timestamp=datetime.now(UTC).isoformat(),
                purpose=req.purpose,
                provider=self.provider.name,
                model=self.provider.model,
                attempt=attempt,
                ok=ok,
                error=err,
                latency_seconds=round(time.monotonic() - t0, 3),
                usage=usage,
            )
        )


__all__ = ["ManagedLLM", "LLMPermanent"]
