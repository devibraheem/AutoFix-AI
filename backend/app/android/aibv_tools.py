"""A5 for Android: the seven AIBV diagnostic tools re-implemented for a device. The AIBV engine, the formula P(t)=G(t)/[C(t)(1+N(t))] and the decision
methodology are NOT touched: only the tools are replaced (same test ids, same outcome vocabulary as the rule matrix).

network_inspection        not applicable on Android (no network log is collected): feasible() is None.
console_inspection        re-reads the stored logcat events of the scan.
action_trace_verification checks the claim against the recorded interaction trace.
expected_behavior_check   only against declared expectations (allowed log substrings).
independent_replay        clean launch (app data cleared) and replay of the finding's structured steps, up to twice (reproduced / intermittent / not_reproduced).
clean_session_retest      uninstall + reinstall of the APK, then one replay (persists / absent / unreachable).
environment_health_check  adb state, battery, free storage, adb latency (healthy / degraded / down). A crash of the app is NOT an environment failure.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.agents.validation_agent.agent import apply_decision
from app.android.adb import AdbError
from app.android.device import Device
from app.android.explorer import DeviceSession, ExploreConfig, collect_log_events, run_scenario
from app.evidence.store import EvidenceStore
from app.research.aibv.cost import CostModel
from app.research.aibv.engine import AIBVEngine, EngineConfig
from app.research.aibv.matrix import BASE_MATRIX, TEST_IDS
from app.research.aibv.tools import DiagnosticTool
from app.research.aibv.types import RUNTIME_KINDS, Expectations, ToolResult, ValidationContext
from app.schemas import Finding
from app.security.target_guard import TargetPolicy


@dataclass
class AndroidRuntime:
    device: Device
    package: str
    apk: Path | None
    record: Callable[[str, Any, dict[str, Any]], str]
    logcat_events: list[dict[str, Any]] = field(
        default_factory=list
    )  # events of the scan that produced the finding
    sleep: Callable[[float], None] = time.sleep
    settle_seconds: float = 1.0

    def session(self) -> DeviceSession:
        return DeviceSession(
            self.device,
            self.package,
            self.record,
            ExploreConfig(settle_seconds=self.settle_seconds),
            self.sleep,
        )


@dataclass
class AndroidValidationContext(ValidationContext):
    android: AndroidRuntime | None = None


def _norm(msg: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"\d+", "#", msg)).strip().lower()[:120]


def _rt(ctx: ValidationContext) -> AndroidRuntime:
    rt = getattr(ctx, "android", None)
    if rt is None:
        raise AdbError("no Android runtime attached to the validation context")
    return rt


def _replay_once(ctx: ValidationContext) -> tuple[str, dict[str, Any]]:
    """reproduced | not_reproduced | trigger_missing | infra. Runs the structured steps on a clean app state."""
    rt, sig = _rt(ctx), ctx.signature
    steps = list(sig.get("replay") or [])
    if not steps and ctx.kind != "js_exception":
        return "infra", {"reason": "the finding carries no replayable steps"}
    s = rt.session()
    try:
        if ctx.kind == "assertion_failed":
            results = run_scenario(s, steps, scenario_id=str(sig.get("scenario", "")), clean=True)
            failed = results[-1] if results else None
            missing = [t for t in s.trace if t.type in ("tap", "type") and t.result == "error"]
            if failed is not None and not failed["passed"]:
                return "reproduced", {"observed": failed["observed"]}
            if missing:
                return "trigger_missing", {"missing": [m.target for m in missing][:3]}
            return "not_reproduced", {"observed": failed["observed"] if failed else None}
        rt.device.logcat_clear()
        s.launch(clean=True)
        for st in steps:
            if st["action"] == "back":
                rt.device.back()
                rt.sleep(rt.settle_seconds)
                continue
            ok = (
                s.tap(st["target"])
                if st["action"] == "tap"
                else s.type(st["target"], str(st.get("value", "")))
            )
            if not ok:
                return "trigger_missing", {"missing": st["target"]}
        rt.sleep(1.5)
        _, events = collect_log_events(rt.device, rt.package)
        want = _norm(str(sig.get("message", "")))
        hit = [e for e in events if want and (want in _norm(e.summary) or _norm(e.summary) in want)]
        return ("reproduced" if hit else "not_reproduced"), {"events": [e.to_dict() for e in events][:3]}
    except AdbError as exc:
        return "infra", {"error": str(exc)[:200]}


class ConsoleInspection:
    test_id = "console_inspection"

    def feasible(self, ctx: ValidationContext) -> frozenset[str] | None:
        rt = getattr(ctx, "android", None)
        return (
            frozenset({"supported", "unsupported"})
            if ctx.kind in RUNTIME_KINDS and rt is not None and rt.logcat_events
            else None
        )

    async def run(self, ctx: ValidationContext) -> ToolResult:
        t0 = time.monotonic()
        want = _norm(str(ctx.signature.get("message", "")))
        hit = any(
            want and (want in _norm(e.get("summary", "")) or _norm(e.get("summary", "")) in want)
            for e in _rt(ctx).logcat_events
        )
        return ToolResult("supported" if hit else "unsupported", {"claimed": want}, time.monotonic() - t0)


class ActionTraceVerification:
    test_id = "action_trace_verification"

    def feasible(self, ctx: ValidationContext) -> frozenset[str] | None:
        return (
            frozenset({"trace_valid", "trace_fault_found"}) if ctx.scan_report.get("action_history") else None
        )

    async def run(self, ctx: ValidationContext) -> ToolResult:
        t0 = time.monotonic()
        hist = ctx.scan_report["action_history"]
        faults: list[str] = []
        steps = ctx.signature.get("replay") or []
        for st in steps:
            if st["action"] in ("tap", "type"):  # "back" needs no check: it cannot fail the claim
                rec = [h for h in hist if h["type"] == st["action"] and h["target"] == st["target"]]
                if not rec:
                    faults.append(f"no recorded {st['action']} on {st['target']}")
                elif all(h["result"] == "error" for h in rec):
                    faults.append(f"the recorded {st['action']} on {st['target']} itself errored")
        trig = (ctx.signature.get("trigger") or {}).get("testid")
        if trig and not any(h["type"] == "tap" and h["target"] == trig and h["result"] == "ok" for h in hist):
            faults.append(f"the trigger {trig} was never tapped successfully")
        return ToolResult(
            "trace_fault_found" if faults else "trace_valid", {"faults": faults}, time.monotonic() - t0
        )


class ExpectedBehaviorCheck:
    test_id = "expected_behavior_check"

    def feasible(self, ctx: ValidationContext) -> frozenset[str] | None:
        return (
            frozenset({"violates_spec", "allowed_by_spec"})
            if ctx.kind in RUNTIME_KINDS and ctx.expectations.allowed_console_substrings
            else None
        )

    async def run(self, ctx: ValidationContext) -> ToolResult:
        t0 = time.monotonic()
        msg = str(ctx.signature.get("message", ""))
        allowed = any(s in msg for s in ctx.expectations.allowed_console_substrings)
        return ToolResult(
            "allowed_by_spec" if allowed else "violates_spec", {"message": msg[:120]}, time.monotonic() - t0
        )


class IndependentReplay:
    test_id = "independent_replay"

    def feasible(self, ctx: ValidationContext) -> frozenset[str] | None:
        if getattr(ctx, "android", None) is None or ctx.kind not in RUNTIME_KINDS | {"assertion_failed"}:
            return None
        base = {"reproduced", "not_reproduced", "intermittent", "replay_infra_failure"}
        if ctx.signature.get("replay"):
            base.add("trigger_missing")
        return frozenset(base)

    async def run(self, ctx: ValidationContext) -> ToolResult:
        t0 = time.monotonic()
        outs, details = [], []
        for _ in range(2):
            o, d = _replay_once(ctx)
            outs.append(o)
            details.append(d)
            if o in ("infra", "trigger_missing"):
                break
        hits = outs.count("reproduced")
        if "infra" in outs:
            out = "replay_infra_failure"
        elif "trigger_missing" in outs:
            out = "trigger_missing"
        elif hits == len(outs):
            out = "reproduced"
        elif hits:
            out = "intermittent"
        else:
            out = "not_reproduced"
        return ToolResult(out, {"attempts": outs, "details": details[:2]}, time.monotonic() - t0)


class CleanSessionRetest:
    test_id = "clean_session_retest"

    def feasible(self, ctx: ValidationContext) -> frozenset[str] | None:
        rt = getattr(ctx, "android", None)
        return (
            frozenset({"persists", "absent", "unreachable"})
            if rt is not None and rt.apk is not None and ctx.kind in RUNTIME_KINDS | {"assertion_failed"}
            else None
        )

    async def run(self, ctx: ValidationContext) -> ToolResult:
        t0 = time.monotonic()
        rt = _rt(ctx)
        assert rt.apk is not None
        try:
            rt.device.uninstall(rt.package)
            rt.device.install(rt.apk)
        except AdbError as exc:
            return ToolResult("unreachable", {"error": str(exc)[:200]}, time.monotonic() - t0)
        o, d = _replay_once(ctx)
        out = {"reproduced": "persists", "not_reproduced": "absent"}.get(o, "unreachable")
        return ToolResult(out, {"replay": o, **d}, time.monotonic() - t0)


class EnvironmentHealthCheck:
    test_id = "environment_health_check"

    def feasible(self, ctx: ValidationContext) -> frozenset[str] | None:
        return (
            frozenset({"healthy", "degraded", "down"}) if getattr(ctx, "android", None) is not None else None
        )

    async def run(self, ctx: ValidationContext) -> ToolResult:
        t0 = time.monotonic()
        rt = _rt(ctx)
        try:
            s = time.monotonic()
            h = rt.device.health()
            lat = time.monotonic() - s
        except AdbError as exc:
            return ToolResult("down", {"error": str(exc)[:200]}, time.monotonic() - t0)
        if h.get("state") != "device":
            return ToolResult("down", h, time.monotonic() - t0)
        problems = []
        if h.get("battery_level", "").isdigit() and int(h["battery_level"]) < 15:
            problems.append(f"battery {h['battery_level']}%")
        if lat > 3.0:
            problems.append(f"adb latency {lat:.1f}s")
        return ToolResult(
            "degraded" if problems else "healthy",
            {**h, "problems": problems, "adb_latency_s": round(lat, 3)},
            time.monotonic() - t0,
        )


def android_tools() -> dict[str, DiagnosticTool]:
    tools: list[Any] = [
        ConsoleInspection(),
        ActionTraceVerification(),
        ExpectedBehaviorCheck(),
        IndependentReplay(),
        CleanSessionRetest(),
        EnvironmentHealthCheck(),
    ]
    out: dict[str, DiagnosticTool] = {t.test_id: t for t in tools}
    assert set(out) <= set(
        BASE_MATRIX
    )  # network_inspection is intentionally absent: nothing to inspect on a device
    return out


async def validate_android(
    findings: list[Finding],
    scan_report: dict[str, Any],
    runtime: AndroidRuntime,
    store: EvidenceStore,
    *,
    expectations: Expectations | None = None,
    config: EngineConfig | None = None,
) -> tuple[list[Finding], list[Any]]:
    """Runs the unchanged AIBV engine over the findings with the Android tools. Costs are uniform (Android costs were never calibrated)."""
    engine = AIBVEngine(
        android_tools(), CostModel({}, "uniform-uncalibrated", TEST_IDS), config or EngineConfig()
    )
    out, results = [], []
    for f in findings:
        ctx = AndroidValidationContext(
            f,
            scan_report,
            store,
            TargetPolicy(),
            f"android://{runtime.package}",
            expectations or Expectations(),
            android=runtime,
        )
        r = await engine.validate(ctx)
        results.append(r)
        out.append(apply_decision(f, r))
    return out, results
