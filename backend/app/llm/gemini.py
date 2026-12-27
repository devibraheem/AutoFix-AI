"""Gemini provider using the OFFICIAL Google Gen AI SDK (`google-genai`).

The API key comes from the environment (GEMINI_API_KEY via Settings), never from code. One attempt per call:
SDK-level retries are disabled so ManagedLLM owns the retry/budget policy and every call is counted.
Supports text + images (multimodal) and structured output via a Pydantic response schema.
"""

from __future__ import annotations

from pydantic import BaseModel

from app.llm.errors import LLMInvalidResponse, LLMNotConfigured, LLMPermanent, LLMRateLimited, LLMTransient
from app.llm.types import LLMConfig, LLMRequest, Usage


class GeminiProvider:
    name = "gemini"

    def __init__(
        self, api_key: str, model: str, *, base_url: str | None = None, timeout_seconds: float = 30.0
    ) -> None:
        if not api_key:
            raise LLMNotConfigured("GEMINI_API_KEY is not set")
        from google import genai
        from google.genai import types

        self.model = model
        http = {"timeout": int(timeout_seconds * 1000), "retry_options": types.HttpRetryOptions(attempts=1)}
        if base_url:
            http["base_url"] = base_url  # used by contract tests against a local fake server
        self._types = types
        self._client = genai.Client(api_key=api_key, http_options=types.HttpOptions(**http))

    async def generate(
        self, request: LLMRequest, schema: type[BaseModel], config: LLMConfig
    ) -> tuple[str, Usage]:
        from google.genai import errors

        t = self._types
        parts = [t.Part.from_text(text=request.user)]
        parts += [t.Part.from_bytes(data=i.data, mime_type=i.mime_type) for i in request.images]
        cfg = t.GenerateContentConfig(
            system_instruction=request.system,
            temperature=config.temperature,
            max_output_tokens=request.max_output_tokens or config.max_output_tokens,
            # Gemini 3.x are thinking models: unbounded thinking can consume the whole output budget and truncate the JSON
            # (seen on the first real call: 983 of 1024 tokens spent thinking). Keep thinking low for structured tasks.
            thinking_config=t.ThinkingConfig(thinking_level="low")
            if self.model.startswith("gemini-3")
            else None,
            response_mime_type="application/json",
            # JSON Schema route: the SDK's `response_schema=<pydantic class>` conversion emits `additional_properties`
            # (from extra="forbid"), which the Gemini API rejects with HTTP 400 (found on the first real API call, Phase 6B).
            response_json_schema=schema.model_json_schema(),
        )
        try:
            resp = await self._client.aio.models.generate_content(
                model=self.model, contents=parts, config=cfg
            )
        except errors.ClientError as exc:
            code = getattr(exc, "code", 0)
            if code == 429:
                raise LLMRateLimited(str(exc)[:200]) from exc
            if code in (408, 409):
                raise LLMTransient(str(exc)[:200]) from exc
            raise LLMPermanent(f"HTTP {code}: {str(exc)[:200]}") from exc
        except errors.ServerError as exc:
            raise LLMTransient(f"HTTP {getattr(exc, 'code', '5xx')}: {str(exc)[:200]}") from exc
        except errors.APIError as exc:
            raise LLMTransient(str(exc)[:200]) from exc
        except Exception as exc:  # network errors surface as httpx exceptions
            raise LLMTransient(f"{type(exc).__name__}: {str(exc)[:200]}") from exc
        text = getattr(resp, "text", None)
        um = getattr(resp, "usage_metadata", None)
        usage = Usage(
            prompt_tokens=int(getattr(um, "prompt_token_count", 0) or 0),
            completion_tokens=int(getattr(um, "candidates_token_count", 0) or 0),
            total_tokens=int(getattr(um, "total_token_count", 0) or 0),
        )
        if not text:
            raise LLMInvalidResponse("empty or blocked response (no text returned)")
        return text, usage
