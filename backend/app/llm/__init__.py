from .errors import (
    BudgetExceeded,
    LLMCancelled,
    LLMError,
    LLMInvalidResponse,
    LLMNotConfigured,
    LLMPermanent,
    LLMRateLimited,
    LLMTimeout,
    LLMTransient,
)
from .managed import ManagedLLM
from .types import LLMConfig, LLMImage, LLMProvider, LLMRecord, LLMRequest, Usage


def build_provider(settings, *, fallback: bool = False):  # noqa: ANN001
    """Provider factory driven by configuration. Returns None for provider 'none' (heuristic planning only).
    With fallback=True the Gemini provider moves to GEMINI_FALLBACK_MODELS when its model has no quota left or is gone."""
    name = (settings.llm_provider or "none").lower()
    if name == "none":
        return None
    if name == "gemini":
        from .gemini import GeminiProvider

        def one(model: str) -> GeminiProvider:
            return GeminiProvider(
                settings.gemini_api_key, model, timeout_seconds=settings.llm_timeout_seconds
            )

        main = one(settings.gemini_model)
        if not fallback:
            return main
        from .fallback import FallbackProvider

        extra = [
            m.strip()
            for m in (settings.gemini_fallback_models or "").split(",")
            if m.strip() and m.strip() != settings.gemini_model
        ]
        return FallbackProvider([main, *[one(m) for m in extra]]) if extra else main
    raise LLMNotConfigured(f"unknown LLM provider '{name}'")


__all__ = [
    "BudgetExceeded",
    "LLMCancelled",
    "LLMConfig",
    "LLMError",
    "LLMImage",
    "LLMInvalidResponse",
    "LLMNotConfigured",
    "LLMPermanent",
    "LLMProvider",
    "LLMRateLimited",
    "LLMRecord",
    "LLMRequest",
    "LLMTimeout",
    "LLMTransient",
    "ManagedLLM",
    "Usage",
    "build_provider",
]
