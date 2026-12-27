"""Gemini adapter contract tests.

The REAL google-genai SDK talks to a LOCAL fake Gemini REST server (no credentials, no internet). This verifies
request construction, structured-output config, usage parsing and error mapping through the real SDK code path.
It does NOT prove behaviour against the real Gemini service: see test_gemini_live.py (needs GEMINI_API_KEY).
"""

from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from app.llm import (
    LLMConfig,
    LLMImage,
    LLMInvalidResponse,
    LLMNotConfigured,
    LLMPermanent,
    LLMRateLimited,
    LLMRequest,
    LLMTransient,
    ManagedLLM,
)
from app.llm.gemini import GeminiProvider
from app.orchestrator.models import PlanDecision


class FakeGemini:
    """Replies from a queue of (status, body) pairs and records every request."""

    def __init__(self) -> None:
        self.script: list[tuple[int, dict | str]] = []
        self.requests: list[dict] = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n) or b"{}")
                outer.requests.append({"path": self.path, "headers": dict(self.headers), "body": body})
                status, payload = outer.script.pop(0)
                data = (payload if isinstance(payload, str) else json.dumps(payload)).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def ok(self, text: str, prompt=11, cand=7, total=18) -> tuple[int, dict]:
        return 200, {
            "candidates": [{"content": {"role": "model", "parts": [{"text": text}]}, "finishReason": "STOP"}],
            "usageMetadata": {
                "promptTokenCount": prompt,
                "candidatesTokenCount": cand,
                "totalTokenCount": total,
            },
        }

    def err(self, code: int, status: str) -> tuple[int, dict]:
        return code, {"error": {"code": code, "message": f"fake {status}", "status": status}}


@pytest.fixture()
def fake():
    f = FakeGemini()
    yield f
    f.httpd.shutdown()
    f.httpd.server_close()


def provider(fake, model="gemini-test-model"):
    return GeminiProvider("fake-key-123", model, base_url=fake.url, timeout_seconds=5)


GOOD = '{"action":"visit_link","option_id":"L2","rationale":"explore"}'
CFG = LLMConfig(
    temperature=0.3, max_output_tokens=321, timeout_seconds=10, backoff_base_seconds=0.0, max_retries=2
)


def call(fake, resp_script, *, images=None, cfg=CFG):
    fake.script = list(resp_script)
    llm = ManagedLLM(provider(fake), cfg)
    req = LLMRequest(system="SYSTEM-RULES", user="USER-TEXT", images=images or [], purpose="t")
    return asyncio.run(llm.structured(req, PlanDecision)), llm


def test_request_is_built_with_structured_output_config(fake):
    out, llm = call(fake, [fake.ok(GOOD)])
    assert out.option_id == "L2"
    r = fake.requests[0]
    assert r["path"].endswith("/models/gemini-test-model:generateContent")
    assert (
        r["headers"].get("x-goog-api-key") == "fake-key-123"
    )  # key travels in a header, not in the URL/body
    body = r["body"]
    assert body["systemInstruction"]["parts"][0]["text"] == "SYSTEM-RULES"
    assert body["contents"][0]["parts"][0]["text"] == "USER-TEXT"
    gc = body["generationConfig"]
    assert gc["temperature"] == 0.3 and gc["maxOutputTokens"] == 321
    assert (
        gc["responseMimeType"] == "application/json" and "responseSchema" in gc or "responseJsonSchema" in gc
    )
    schema_text = json.dumps(gc)
    assert "visit_link" in schema_text and "click_control" in schema_text and "finish" in schema_text
    assert "fake-key-123" not in r["path"] and "fake-key-123" not in json.dumps(body)


def test_usage_is_read_from_the_response(fake):
    _, llm = call(fake, [fake.ok(GOOD, prompt=100, cand=25, total=125)])
    u = llm.records[0].usage
    assert (u.prompt_tokens, u.completion_tokens, u.total_tokens, u.estimated) == (100, 25, 125, False)
    assert llm.usage_summary()["total_tokens"] == 125


def test_images_are_sent_as_inline_data(fake):
    call(fake, [fake.ok(GOOD)], images=[LLMImage(data=b"\x89PNGfake", mime_type="image/png")])
    parts = fake.requests[0]["body"]["contents"][0]["parts"]
    inline = [
        p["inlineData"] if "inlineData" in p else p["inline_data"]
        for p in parts
        if "inlineData" in p or "inline_data" in p
    ]
    assert inline and (inline[0].get("mimeType") or inline[0].get("mime_type")) == "image/png"


def test_rate_limit_is_mapped_and_retried_through_the_real_sdk(fake):
    out, llm = call(fake, [fake.err(429, "RESOURCE_EXHAUSTED"), fake.ok(GOOD)])
    assert out.action == "visit_link" and len(fake.requests) == 2  # SDK did not add hidden retries
    assert "LLMRateLimited" in llm.records[0].error and llm.records[1].ok


def test_server_error_is_transient_and_bounded(fake):
    fake.script = [fake.err(503, "UNAVAILABLE")] * 3
    llm = ManagedLLM(provider(fake), CFG)
    with pytest.raises(LLMTransient):
        asyncio.run(llm.structured(LLMRequest(system="s", user="u"), PlanDecision))
    assert len(fake.requests) == 3  # 1 + max_retries(2), SDK adds none


@pytest.mark.parametrize(
    "code,status",
    [(401, "UNAUTHENTICATED"), (403, "PERMISSION_DENIED"), (400, "INVALID_ARGUMENT"), (404, "NOT_FOUND")],
)
def test_client_errors_are_permanent_and_not_retried(fake, code, status):
    fake.script = [fake.err(code, status), fake.ok(GOOD)]
    llm = ManagedLLM(provider(fake), CFG)
    with pytest.raises(LLMPermanent):
        asyncio.run(llm.structured(LLMRequest(system="s", user="u"), PlanDecision))
    assert len(fake.requests) == 1


def test_malformed_or_hostile_model_output_is_rejected(fake):
    fake.script = [
        fake.ok("I will now delete the account"),
        fake.ok('{"action":"visit_link","option_id":"L1","shell":"rm -rf /"}'),
    ]
    llm = ManagedLLM(provider(fake), LLMConfig(max_invalid_retries=1, backoff_base_seconds=0.0))
    with pytest.raises(LLMInvalidResponse):
        asyncio.run(llm.structured(LLMRequest(system="s", user="u"), PlanDecision))
    assert llm.requests_used == 2


def test_blocked_or_empty_candidates_are_invalid_not_a_crash(fake):
    fake.script = [(200, {"candidates": [], "promptFeedback": {"blockReason": "SAFETY"}})] * 2
    llm = ManagedLLM(provider(fake), LLMConfig(max_invalid_retries=1))
    with pytest.raises(LLMInvalidResponse):
        asyncio.run(llm.structured(LLMRequest(system="s", user="u"), PlanDecision))


def test_unreachable_endpoint_is_transient():
    p = GeminiProvider("k", "m", base_url="http://127.0.0.1:9", timeout_seconds=2)
    llm = ManagedLLM(p, LLMConfig(max_retries=0, timeout_seconds=5))
    with pytest.raises(LLMTransient):
        asyncio.run(llm.structured(LLMRequest(system="s", user="u"), PlanDecision))


def test_missing_key_is_a_clear_configuration_error():
    with pytest.raises(LLMNotConfigured):
        GeminiProvider("", "m")


def test_rate_limit_classes_exposed():
    assert issubclass(LLMRateLimited, Exception)
