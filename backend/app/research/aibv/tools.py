"""The seven real diagnostic tools. Each exposes:
    feasible(ctx)  -> frozenset of outcomes it can produce for this finding, or None if inapplicable
    run(ctx)       -> ToolResult (real evidence reads / real browser / real HTTP; nothing simulated)

Replay and retest never trust the original agent's claim: they re-derive the observation from scratch in a
new browser (replay) or a cookie-less HTTP client (retest).
"""

from __future__ import annotations

import json
import re
import time
from typing import Any, Protocol
from urllib.parse import urljoin

import httpx

from app.research.aibv.matrix import BASE_MATRIX
from app.research.aibv.types import NETWORK_KINDS, RUNTIME_KINDS, ToolResult, ValidationContext, path_of
from app.security.egress_proxy import EgressProxy
from app.tools import replay_browser

_DIGITS = re.compile(r"\d+")


def _norm(msg: str) -> str:
    first = (msg or "").strip().splitlines()[0] if (msg or "").strip() else ""
    return _DIGITS.sub("N", first)[:200]


def _status_class(code: int | None) -> int | None:
    return None if code is None else code // 100


class DiagnosticTool(Protocol):
    test_id: str

    def feasible(self, ctx: ValidationContext) -> frozenset[str] | None: ...

    async def run(self, ctx: ValidationContext) -> ToolResult: ...


def _evidence_logs(ctx: ValidationContext, log_type: str) -> list[Any]:
    out: list[Any] = []
    for ev in ctx.store.list(ctx.finding.scan_id):
        if (
            ev.evidence_id in ctx.finding.evidence_ids
            and ev.kind == "log"
            and ev.metadata.get("log_type") == log_type
        ):
            p = ctx.store.path_for(ctx.finding.scan_id, ev.evidence_id)
            if p:
                try:
                    out.extend(json.loads(p.read_text(encoding="utf-8")))
                except (ValueError, OSError):
                    continue
    return out


def _matches(sig: dict[str, Any], obs: replay_browser.ReplayObservation) -> tuple[bool, str]:
    """Does the fresh observation contain the claimed failure? Compared on path + status class, never on the
    agent's wording or ids."""
    kind = sig.get("kind")
    rpath = path_of(sig.get("resource_url") or "")
    if kind in ("http_error", "api_error", "resource_error"):
        want = _status_class(sig.get("status"))
        for r in obs.responses:
            if path_of(r["url"]) == rpath and r["status"] >= 400 and _status_class(r["status"]) == want:
                return True, f"{r['method']} {rpath} -> {r['status']}"
        return (
            False,
            f"no failing response for {rpath} (saw {[(path_of(r['url']), r['status']) for r in obs.responses][:8]})",
        )
    if kind == "request_failed":
        for f in obs.failures:
            if path_of(f["url"]) == rpath:
                return True, f"failure on {rpath}: {f['failure']}"
        return False, f"no failed request for {rpath}"
    if kind == "js_exception":
        want_msg = _norm(sig.get("message", ""))
        for e in obs.exceptions:
            if _norm(e) == want_msg:
                return True, "same exception observed"
        return False, f"exceptions seen: {[_norm(e) for e in obs.exceptions][:4]}"
    if kind == "console_error":
        want_msg = _norm(sig.get("message", ""))
        for e in obs.console_errors:
            if _norm(e) == want_msg:
                return True, "same console error observed"
        return False, "console error not observed"
    if kind == "nav_failure":
        return (obs.nav_error is not None), (obs.nav_error or "navigation succeeded")
    return False, f"unsupported kind {kind}"


# ----------------------------------------------------------------------------- evidence-based tools
class NetworkInspection:
    test_id = "network_inspection"

    def feasible(self, ctx: ValidationContext) -> frozenset[str] | None:
        if ctx.kind not in NETWORK_KINDS or not _evidence_logs(ctx, "network"):
            return None
        return frozenset({"supported", "unsupported", "policy_blocked"})

    async def run(self, ctx: ValidationContext) -> ToolResult:
        t0 = time.monotonic()
        sig, rpath = (
            ctx.signature,
            path_of(ctx.signature.get("resource_url") or ctx.finding.affected_resource),
        )
        entries = [e for e in _evidence_logs(ctx, "network") if path_of(e.get("url", "")) == rpath]
        for e in entries:
            if "ERR_BLOCKED" in str(e.get("failure", "")) or "ERR_TUNNEL" in str(e.get("failure", "")):
                return ToolResult("policy_blocked", {"entry": e}, time.monotonic() - t0)
        if sig.get("kind") == "request_failed":
            ok = any(e.get("failure") for e in entries)
        else:
            want = _status_class(sig.get("status"))
            ok = any(
                _status_class(e.get("status")) == want and (e.get("status") or 0) >= 400 for e in entries
            )
        return ToolResult(
            "supported" if ok else "unsupported",
            {"path": rpath, "matching_entries": len(entries), "claimed_status": sig.get("status")},
            time.monotonic() - t0,
        )


class ConsoleInspection:
    test_id = "console_inspection"

    def feasible(self, ctx: ValidationContext) -> frozenset[str] | None:
        if ctx.kind not in RUNTIME_KINDS or not _evidence_logs(ctx, "console"):
            return None
        return frozenset({"supported", "unsupported"})

    async def run(self, ctx: ValidationContext) -> ToolResult:
        t0 = time.monotonic()
        want = _norm(ctx.signature.get("message", ""))
        hit = any(_norm(e.get("text", "")) == want for e in _evidence_logs(ctx, "console"))
        return ToolResult("supported" if hit else "unsupported", {"claimed": want}, time.monotonic() - t0)


class ActionTraceVerification:
    """Checks the claim against the agent's own recorded action history."""

    test_id = "action_trace_verification"

    def feasible(self, ctx: ValidationContext) -> frozenset[str] | None:
        if not ctx.scan_report.get("action_history"):
            return None
        return frozenset({"trace_valid", "trace_fault_found"})

    async def run(self, ctx: ValidationContext) -> ToolResult:
        t0 = time.monotonic()
        sig, rep = ctx.signature, ctx.scan_report
        faults: list[str] = []
        page_path = path_of(sig.get("page_url") or ctx.finding.affected_resource)
        visited = {path_of(p.get("url", "")) for p in rep.get("pages", [])}
        if page_path not in visited:
            faults.append(f"claimed page {page_path} was never visited")
        trig = sig.get("trigger")
        if trig:
            clicks = [
                a
                for a in rep["action_history"]
                if a["type"] == "click"
                and a["target"] == trig.get("text")
                and path_of(a["page_url"]) == page_path
            ]
            if not clicks:
                faults.append(f"no recorded click on '{trig.get('text')}' at {page_path}")
            elif all(c["result"] == "error" for c in clicks):
                faults.append("the recorded click itself errored (element not actionable)")
        rpath = path_of(sig.get("resource_url") or "")
        if any(
            path_of(b.get("url", "")) == rpath
            for b in rep.get("blocked_requests", [])
            if "/" in b.get("url", "")
        ):
            faults.append("resource was blocked by the scanner's own policy")
        return ToolResult(
            "trace_fault_found" if faults else "trace_valid", {"faults": faults}, time.monotonic() - t0
        )


class ExpectedBehaviorCheck:
    """Only against DECLARED expectations; nothing is inferred."""

    test_id = "expected_behavior_check"

    def feasible(self, ctx: ValidationContext) -> frozenset[str] | None:
        sig = ctx.signature
        if ctx.kind in ("http_error", "api_error", "resource_error") and ctx.expectations.statuses_for(
            path_of(sig.get("resource_url") or "")
        ):
            return frozenset({"violates_spec", "allowed_by_spec"})
        if ctx.kind in RUNTIME_KINDS and ctx.expectations.allowed_console_substrings:
            return frozenset({"violates_spec", "allowed_by_spec"})
        return None

    async def run(self, ctx: ValidationContext) -> ToolResult:
        t0 = time.monotonic()
        sig = ctx.signature
        if ctx.kind in RUNTIME_KINDS:
            msg = sig.get("message", "")
            allowed = any(s in msg for s in ctx.expectations.allowed_console_substrings)
            return ToolResult(
                "allowed_by_spec" if allowed else "violates_spec",
                {"message": msg[:120]},
                time.monotonic() - t0,
            )
        statuses = ctx.expectations.statuses_for(path_of(sig.get("resource_url") or "")) or []
        ok = sig.get("status") in statuses
        return ToolResult(
            "allowed_by_spec" if ok else "violates_spec",
            {"observed_status": sig.get("status"), "declared_allowed": statuses},
            time.monotonic() - t0,
        )


# ----------------------------------------------------------------------------- live tools
class IndependentReplay:
    test_id = "independent_replay"

    def feasible(self, ctx: ValidationContext) -> frozenset[str] | None:
        if ctx.kind not in NETWORK_KINDS | RUNTIME_KINDS | {"nav_failure"} or not ctx.signature.get(
            "page_url"
        ):
            return None
        base = {"reproduced", "not_reproduced", "intermittent", "replay_infra_failure"}
        if (ctx.signature.get("trigger") or {}).get("text"):
            base.add("trigger_missing")
        return frozenset(base)

    async def run(self, ctx: ValidationContext) -> ToolResult:
        sig = ctx.signature
        url = urljoin(ctx.scope_origin + "/", path_of(sig["page_url"]).lstrip("/"))
        trig = (sig.get("trigger") or {}).get("text")
        obs = await replay_browser.observe(url, ctx.policy, ctx.scope_origin, trigger_text=trig)
        matched, why = _matches(sig, obs)
        details: dict[str, Any] = {
            "replay_url": url,
            "match": why,
            "page_status": obs.page_status,
            "trigger_found": obs.trigger_found,
            "trigger_clicked": obs.trigger_clicked,
            "nav_error": obs.nav_error,
            "blocked": obs.blocked[:3],
        }
        if matched:
            out = "reproduced"
        elif obs.nav_error and not obs.responses:
            out = "replay_infra_failure"
        elif trig and obs.trigger_found is False:
            out = "trigger_missing"
        elif obs.trigger_refused_unsafe:
            out = "replay_infra_failure"
            details["note"] = "unsafe-looking trigger was refused, replay incomplete"
        else:
            out = "not_reproduced"
        return ToolResult(out, details, obs.duration)


class CleanSessionRetest:
    test_id = "clean_session_retest"

    def feasible(self, ctx: ValidationContext) -> frozenset[str] | None:
        sig = ctx.signature
        if ctx.kind in NETWORK_KINDS and (sig.get("method") or "GET") == "GET" and sig.get("resource_url"):
            return frozenset({"persists", "absent", "unreachable"})
        if ctx.kind in RUNTIME_KINDS and sig.get("page_url"):
            return frozenset({"persists", "absent", "unreachable"})
        return None

    async def run(self, ctx: ValidationContext) -> ToolResult:
        sig = ctx.signature
        if ctx.kind in NETWORK_KINDS:
            return await self._http(ctx, sig)
        url = urljoin(ctx.scope_origin + "/", path_of(sig["page_url"]).lstrip("/"))
        trig = (sig.get("trigger") or {}).get("text")
        obs = await replay_browser.observe(
            url,
            ctx.policy,
            ctx.scope_origin,
            trigger_text=trig,
            pre_delay_s=1.0,
            viewport=(1366, 768),
            disable_cache=True,
        )
        matched, why = _matches(sig, obs)
        out = "persists" if matched else ("unreachable" if obs.nav_error and not obs.responses else "absent")
        return ToolResult(out, {"match": why, "nav_error": obs.nav_error}, obs.duration)

    async def _http(self, ctx: ValidationContext, sig: dict[str, Any]) -> ToolResult:
        t0 = time.monotonic()
        url = urljoin(ctx.scope_origin + "/", path_of(sig["resource_url"]).lstrip("/"))
        proxy = EgressProxy(ctx.policy)
        port = await proxy.start()
        details: dict[str, Any] = {"url": url}
        try:
            async with httpx.AsyncClient(
                proxy=f"http://127.0.0.1:{port}", timeout=8.0, follow_redirects=False
            ) as client:  # fresh client: no cookies, no cache
                try:
                    r = await client.get(url)
                    details["status"] = r.status_code
                    if r.headers.get("x-autofix-blocked"):
                        out = "unreachable"
                        details["blocked"] = True
                    elif sig.get("kind") == "request_failed":
                        out = "absent"
                    else:
                        want = _status_class(sig.get("status"))
                        failing = r.status_code >= 400 and _status_class(r.status_code) == want
                        out = "persists" if failing else "absent"
                except (httpx.RemoteProtocolError, httpx.ReadError) as exc:
                    # connection dropped mid-flight: the same failure class a request_failed claim describes
                    out = "persists" if sig.get("kind") == "request_failed" else "unreachable"
                    details["error"] = type(exc).__name__
                except (httpx.TimeoutException, httpx.ConnectError, httpx.ProxyError) as exc:
                    out = "unreachable"
                    details["error"] = type(exc).__name__
        finally:
            await proxy.stop()
        return ToolResult(out, details, time.monotonic() - t0)


class EnvironmentHealthCheck:
    test_id = "environment_health_check"

    def feasible(self, ctx: ValidationContext) -> frozenset[str] | None:
        return frozenset({"healthy", "degraded", "down"})

    async def run(self, ctx: ValidationContext) -> ToolResult:
        t0 = time.monotonic()
        proxy = EgressProxy(ctx.policy)
        port = await proxy.start()
        results: list[dict[str, Any]] = []
        try:
            async with httpx.AsyncClient(proxy=f"http://127.0.0.1:{port}", timeout=5.0) as client:
                for _ in range(3):
                    s = time.monotonic()
                    try:
                        r = await client.get(ctx.scope_origin + "/")
                        results.append(
                            {
                                "status": r.status_code,
                                "seconds": round(time.monotonic() - s, 3),
                                "ok": r.status_code < 500 and not r.headers.get("x-autofix-blocked"),
                            }
                        )
                    except httpx.HTTPError as exc:
                        results.append(
                            {
                                "error": type(exc).__name__,
                                "seconds": round(time.monotonic() - s, 3),
                                "ok": False,
                            }
                        )
        finally:
            await proxy.stop()
        ok = sum(1 for r in results if r["ok"])
        out = "healthy" if ok == 3 else ("down" if ok == 0 else "degraded")
        return ToolResult(out, {"probes": results}, time.monotonic() - t0)


def default_tools() -> dict[str, DiagnosticTool]:
    tools: list[DiagnosticTool] = [
        NetworkInspection(),
        ConsoleInspection(),
        ActionTraceVerification(),
        ExpectedBehaviorCheck(),
        IndependentReplay(),
        CleanSessionRetest(),
        EnvironmentHealthCheck(),
    ]
    out = {t.test_id: t for t in tools}
    assert set(out) == set(BASE_MATRIX), "every tool needs a matrix row and vice versa"
    return out
