"""Typed LLM failures so callers can decide: retry, degrade, or stop."""

from __future__ import annotations


class LLMError(Exception):
    """Base class."""


class LLMNotConfigured(LLMError):
    """No provider/credentials configured."""


class LLMRateLimited(LLMError):
    def __init__(self, message: str = "rate limited", retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


class LLMTransient(LLMError):
    """Server-side / network failure worth retrying."""


class LLMTimeout(LLMTransient):
    pass


class LLMPermanent(LLMError):
    """Authentication/permission/bad-request failures: retrying cannot help."""


class LLMInvalidResponse(LLMError):
    """The model answered but not with a valid instance of the requested schema."""


class BudgetExceeded(LLMError):
    """Request or token budget for this run is used up."""


class LLMCancelled(LLMError):
    pass
