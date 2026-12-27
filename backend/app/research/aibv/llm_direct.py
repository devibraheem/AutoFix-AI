"""Baseline B1 client: a Gemini model classifies the finding from its text alone (no diagnostics are run).

The prompt gives the model the same four operational definitions AIBV uses, so the comparison does not depend on
the model being told less. Answers are cached on disk per finding so a rerun never spends quota twice and the
exact answers behind a result stay inspectable. A quota or model error is raised, never replaced by a guess.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel

from app.llm import LLMConfig, LLMRequest, ManagedLLM

SYSTEM = """You review a bug report produced by an automated website-testing agent. Decide which ONE cause best explains it.
Labels:
- confirmed_defect: the failing behaviour is real and persists when anyone re-checks it.
- agent_mistake: the agent's claim is wrong (the resource is healthy, the control or page does not exist, the error is not thrown).
- environment_failure: the failure was transient or infrastructure-level (it vanishes, flickers, or the server was down).
- expected_behavior: the site behaves as designed (for example an intentionally removed or restricted page).
- uncertain: the report alone does not allow a decision, or it is not a functional bug (for example a UX or passive security note).
You only see the report text. Answer with the label and a one-sentence reason."""


class _Answer(BaseModel):
    label: Literal[
        "confirmed_defect", "agent_mistake", "environment_failure", "expected_behavior", "uncertain"
    ]
    rationale: str


class GeminiDirectClient:
    def __init__(self, llm: ManagedLLM, cache_file: Path, model_name: str) -> None:
        self.llm = llm
        self.model_name = model_name
        self.cache_file = cache_file
        self.cache: dict[str, Any] = {}
        if cache_file.exists():
            self.cache = json.loads(cache_file.read_text(encoding="utf-8"))
        self.calls = 0

    @staticmethod
    def _key(finding_json: str) -> str:
        return hashlib.sha256(finding_json.encode()).hexdigest()[:24]

    async def aclassify(self, finding_json: str) -> dict[str, Any]:
        k = self._key(finding_json)
        if k in self.cache:
            return self.cache[k]
        ans = await self.llm.structured(
            LLMRequest(system=SYSTEM, user="Bug report (JSON):\n" + finding_json, purpose="aibv_direct_llm"),
            _Answer,
        )
        self.calls += 1
        out = {"label": ans.label, "rationale": ans.rationale, "model": self.model_name}
        self.cache[k] = out
        self.cache_file.parent.mkdir(parents=True, exist_ok=True)
        self.cache_file.write_text(json.dumps(self.cache, indent=1), encoding="utf-8")
        return out


def make_client(provider: Any, model_name: str, cache_file: Path) -> GeminiDirectClient:
    cfg = LLMConfig(
        model=model_name, temperature=0.0, request_budget=400, token_budget=2_000_000, max_output_tokens=512
    )
    return GeminiDirectClient(ManagedLLM(provider, cfg), cache_file, model_name)
