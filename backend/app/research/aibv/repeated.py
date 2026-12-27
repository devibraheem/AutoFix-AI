"""AIBV v3 (experimental, additive): one new diagnostic test, `repeated_retest`, and everything needed to use it.

Why: in Phase 9c a persistent defect and an intermittent infrastructure failure gave identical outcomes on every existing
test (single replay `reproduced`, single retest `persists`). A test that measures the failure RATE can separate them:
a persistent defect fails every time, an intermittent failure only sometimes.

Nothing here changes the approved formula (formula.py), the hand-written BASE_MATRIX, or the seven original tools. The new
test and its matrix row live only in this module and are passed to the engine explicitly (`tools=extended_tools()`,
`cells=extended_cells()`), so v1 behaves exactly as before.

Scope: network findings (GET) get 8 cookie-less HTTP probes; runtime findings (JS exception, console error) get 3 fresh-browser
replays (fewer because each costs seconds). Other kinds (navigation failures, non-GET) do not get the test.
"""

from __future__ import annotations

import json
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

import httpx

from app.research.aibv import matrix
from app.research.aibv.cost import DEFAULT_FILE, CostModel
from app.research.aibv.engine import FIXED_ORDER, Candidate
from app.research.aibv.model import Cause
from app.research.aibv.tools import DiagnosticTool, _matches, _status_class, default_tools
from app.research.aibv.types import NETWORK_KINDS, RUNTIME_KINDS, ToolResult, ValidationContext, path_of
from app.security.egress_proxy import EgressProxy
from app.tools import replay_browser

TEST_ID = "repeated_retest"
PROBES = 8  # HTTP probes (network findings)
BROWSER_PROBES = 3  # fresh-browser replays (runtime findings)
OUTCOMES = frozenset({"persistent_failure", "intermittent_failure", "not_observed", "unreachable"})

# Hand-written row (pre-registered BEFORE held-out-4 was run; no data was used to set it). A defect fails every time;
# an environment failure never fails (already recovered), fails only sometimes, or the origin is unreachable.
EXT_ROW: dict[Cause, frozenset[str]] = {
    Cause.DEFECT: frozenset({"persistent_failure"}),
    Cause.AGENT_MISTAKE: frozenset({"persistent_failure", "not_observed"}),
    Cause.ENV_FAILURE: frozenset({"not_observed", "intermittent_failure", "unreachable"}),
    Cause.EXPECTED: frozenset({"persistent_failure"}),
}

EXT_FIXED_ORDER = (*FIXED_ORDER, TEST_ID)


def classify(fails: int, oks: int, errors: int, probes: int) -> str:
    """Outcome from probe counts. Errors (connection refused/dropped, timeouts, scanner-policy blocks) are not evidence
    about the application: if half or more of the probes errored, or none produced an answer, the origin is unreachable."""
    if oks + fails == 0 or errors * 2 >= probes:
        return "unreachable"
    if fails == 0:
        return "not_observed"
    return "persistent_failure" if oks == 0 else "intermittent_failure"


class RepeatedRetest:
    test_id = TEST_ID

    def __init__(self, probes: int = PROBES) -> None:
        self.probes = probes

    def feasible(self, ctx: ValidationContext) -> frozenset[str] | None:
        sig = ctx.signature
        if ctx.kind in NETWORK_KINDS and (sig.get("method") or "GET") == "GET" and sig.get("resource_url"):
            return OUTCOMES
        if ctx.kind in RUNTIME_KINDS and sig.get("page_url"):
            return OUTCOMES
        return None

    async def _browser(self, ctx: ValidationContext) -> ToolResult:
        t0 = time.monotonic()
        sig = ctx.signature
        url = urljoin(ctx.scope_origin + "/", path_of(sig["page_url"]).lstrip("/"))
        trig = (sig.get("trigger") or {}).get("text")
        seq: list[str] = []
        for _ in range(BROWSER_PROBES):  # every probe is a brand-new browser context (observe() isolates them)
            obs = await replay_browser.observe(
                url, ctx.policy, ctx.scope_origin, trigger_text=trig, pre_delay_s=1.0, viewport=(1366, 768), disable_cache=True
            )
            matched, _why = _matches(sig, obs)
            if matched:
                seq.append("fail")
            elif (obs.nav_error and not obs.responses) or obs.trigger_refused_unsafe:
                seq.append("error")
            else:
                seq.append("ok")
        fails, oks, errors = seq.count("fail"), seq.count("ok"), seq.count("error")
        details: dict[str, Any] = {"url": url, "probes": BROWSER_PROBES, "sequence": seq, "fail": fails, "ok": oks, "error": errors}
        return ToolResult(classify(fails, oks, errors, BROWSER_PROBES), details, time.monotonic() - t0)

    async def run(self, ctx: ValidationContext) -> ToolResult:
        if ctx.kind in RUNTIME_KINDS:
            return await self._browser(ctx)
        t0 = time.monotonic()
        sig = ctx.signature
        url = urljoin(ctx.scope_origin + "/", path_of(sig["resource_url"]).lstrip("/"))
        want = _status_class(sig.get("status"))
        request_failed = sig.get("kind") == "request_failed"
        proxy = EgressProxy(ctx.policy)
        port = await proxy.start()
        seq: list[str] = []
        try:
            async with httpx.AsyncClient(
                proxy=f"http://127.0.0.1:{port}", timeout=5.0, follow_redirects=False
            ) as client:  # one fresh client: no cookies, no cache
                for _ in range(self.probes):
                    try:
                        r = await client.get(url)
                        if r.headers.get("x-autofix-blocked"):
                            seq.append("error")
                        elif request_failed:
                            seq.append("ok")
                        else:
                            seq.append("fail" if r.status_code >= 400 and _status_class(r.status_code) == want else "ok")
                    except (httpx.RemoteProtocolError, httpx.ReadError):
                        seq.append("fail" if request_failed else "error")
                    except (httpx.TimeoutException, httpx.ConnectError, httpx.ProxyError):
                        seq.append("error")
        finally:
            await proxy.stop()
        fails, oks, errors = seq.count("fail"), seq.count("ok"), seq.count("error")
        details: dict[str, Any] = {"url": url, "probes": self.probes, "sequence": seq, "fail": fails, "ok": oks, "error": errors}
        return ToolResult(classify(fails, oks, errors, self.probes), details, time.monotonic() - t0)


CALIBRATION_FILE = Path(__file__).with_name("repeated_cost_calibration.json")


def extended_cost_model() -> CostModel:
    """Same normalisation rule as the approved cost model (cost.py), applied to the original calibration samples plus the
    separately measured samples of `repeated_retest` (scripts/calibrate_repeated_retest.py, measured on held-out-3 sites,
    never on held-out-4)."""
    base = json.loads(DEFAULT_FILE.read_text(encoding="utf-8"))
    extra = json.loads(CALIBRATION_FILE.read_text(encoding="utf-8"))
    samples = {t: [float(x) for x in v["samples_seconds"]] for t, v in base["tests"].items()}
    samples[TEST_ID] = [float(x) for x in extra["samples_seconds"]]
    return CostModel.from_samples(samples, f"calibrated:{DEFAULT_FILE.name}+{CALIBRATION_FILE.name}")


def extended_tools() -> dict[str, DiagnosticTool]:
    return {**default_tools(), TEST_ID: RepeatedRetest()}


def extended_cells(base: Mapping | None = None) -> dict[str, dict[Cause, frozenset[str]]]:
    """`base` = the hand-written BASE_MATRIX (default) or cells learned from data; the new row is added to either."""
    cells = {t: dict(row) for t, row in (base or matrix.BASE_MATRIX).items()}
    cells[TEST_ID] = dict(EXT_ROW)
    return cells


class _OrderedStrategy:
    """Fixed order over a given list of tests, one attempt each."""

    stop_when_resolved = True

    def __init__(self, name: str, order: tuple[str, ...], stop_when_resolved: bool) -> None:
        self.name = name
        self.order = order
        self.stop_when_resolved = stop_when_resolved

    def select(self, cands: list[Candidate], executed: list[str]) -> Candidate | None:
        by_id = {c.test_id: c for c in cands if c.attempts == 0}
        for t in self.order:
            if t in by_id:
                return by_id[t]
        return None


def fixed_order_ext() -> _OrderedStrategy:
    return _OrderedStrategy("fixed_order_ext", EXT_FIXED_ORDER, True)


def exhaustive_ext() -> _OrderedStrategy:
    return _OrderedStrategy("exhaustive_ext", EXT_FIXED_ORDER, False)
