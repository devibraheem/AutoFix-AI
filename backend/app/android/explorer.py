"""A1 for Android: bounded, safe exploration and scenario assertions on a device. All device access goes through the `Device` protocol.

Evidence: UI hierarchy XML + screenshot per new screen, an interaction trace, logcat (package-filtered events + the full text) and crash detection.
Findings use the common schema; runtime crashes/JS errors map to the existing `js_exception` kind, failed assertions to `assertion_failed`, so the AIBV engine
and its decision methodology are reused unchanged.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from app.android.adb import AdbError
from app.android.device import Device
from app.android.hierarchy import UiNode, find, screen_signature
from app.android.logcat import LogEvent, detect_events, parse_logcat
from app.schemas import AgentId, Finding, FindingCategory, ReproductionInfo, Severity

# Controls whose text/id suggests an irreversible or out-of-scope action are never tapped by the autonomous explorer.
DENY = re.compile(
    r"delete|remove|log ?out|sign ?out|pay|purchase|buy now|uninstall|reset|clear all|factory|erase|wipe|unlink|deactivate",
    re.I,
)
PASSWORD = re.compile(r"pass(word)?|pin|secret|token", re.I)
Recorder = Callable[
    [str, bytes | str | dict | list, dict[str, Any]], str
]  # (kind, data, metadata) -> evidence id


@dataclass
class ExploreConfig:
    max_steps: int = 25
    max_screens: int = 12
    max_seconds: float = 180.0
    settle_seconds: float = 1.0
    test_data: dict[str, str] = field(
        default_factory=dict
    )  # testid -> text; inputs without an entry get a predictable default


@dataclass
class TraceAction:
    step: int
    type: str  # launch | tap | type | back | relaunch | assert
    target: str
    screen: str
    result: str  # ok | error | refused
    detail: str = ""
    value: str = ""  # text typed (synthetic test data only)

    def to_dict(self) -> dict[str, Any]:
        return {
            "step": self.step,
            "type": self.type,
            "target": self.target,
            "screen": self.screen,
            "page_url": self.screen,
            "result": self.result,
            "detail": self.detail,
        }


@dataclass
class ExploreResult:
    package: str
    trace: list[TraceAction] = field(default_factory=list)
    screens: dict[str, dict[str, Any]] = field(default_factory=dict)
    events: list[LogEvent] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)
    logcat_evidence: str = ""
    assertions: list[dict[str, Any]] = field(default_factory=list)
    stopped_because: str = ""

    def report(self) -> dict[str, Any]:
        return {
            "package": self.package,
            "action_history": [t.to_dict() for t in self.trace],
            "screens": self.screens,
            "log_events": [e.to_dict() for e in self.events],
            "assertions": self.assertions,
            "stopped_because": self.stopped_because,
            "pages": [{"url": s} for s in self.screens],
        }


def default_text(n: UiNode, data: dict[str, str]) -> str | None:
    if n.testid in data:
        return data[n.testid]
    key = (n.testid + " " + n.desc + " " + n.text).lower()
    if n.password or PASSWORD.search(key):
        return None  # never guess credentials
    if "email" in key:
        return "tester@example.test"
    if "phone" in key:
        return "+61 400 123 456"
    if "age" in key or "qty" in key or "number" in key:
        return "30"
    return "Test value"


def is_safe(n: UiNode) -> bool:
    return not DENY.search(f"{n.testid} {n.text} {n.desc}")


class DeviceSession:
    """Holds the device, the trace and the evidence recorder for one app under test."""

    def __init__(
        self,
        device: Device,
        package: str,
        record: Recorder,
        cfg: ExploreConfig | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.dev, self.package, self.record, self.cfg, self.sleep = (
            device,
            package,
            record,
            cfg or ExploreConfig(),
            sleep,
        )
        self.trace: list[TraceAction] = []
        self.screens: dict[str, dict[str, Any]] = {}
        self.evidence_ids: list[str] = []
        self.current_screen = ""

    def log(self, type_: str, target: str, result: str, detail: str = "", value: str = "") -> None:
        self.trace.append(
            TraceAction(len(self.trace) + 1, type_, target, self.current_screen, result, detail, value)
        )

    def observe(self, capture: bool = False) -> list[UiNode]:
        nodes: list[UiNode] = []
        for attempt in range(3):
            try:
                xml = self.dev.hierarchy_xml()
                from app.android.hierarchy import parse_hierarchy

                nodes = parse_hierarchy(xml)
                break
            except (AdbError, Exception) as exc:  # noqa: BLE001 - uiautomator dump is flaky while animations run
                if attempt == 2:
                    self.log("observe", "hierarchy", "error", f"{type(exc).__name__}: {str(exc)[:100]}")
                    return []
                self.sleep(0.7)
        self.current_screen = screen_signature(nodes)
        if capture and self.current_screen not in self.screens:
            ids = [self.record("ui_hierarchy", xml, {"screen": self.current_screen, "package": self.package})]
            try:
                ids.append(
                    self.record(
                        "screenshot",
                        self.dev.screenshot(),
                        {"screen": self.current_screen, "package": self.package},
                    )
                )
            except (AdbError, Exception):  # noqa: BLE001
                pass
            self.evidence_ids += ids
            self.screens[self.current_screen] = {
                "evidence": ids,
                "labels": [n.testid or n.text for n in nodes if n.clickable or n.is_input][:20],
            }
        return nodes

    def launch(self, clean: bool = True) -> dict[str, Any]:
        wake = getattr(self.dev, "wake", None)
        if wake is not None:
            wake()  # raises AdbError when the phone is locked: reported as a device error, never as an app crash
        if clean:
            try:
                self.dev.clear_data(self.package)
            except AdbError:
                pass
        self.dev.force_stop(self.package)
        res = self.dev.launch(self.package)
        self.log(
            "launch", self.package, "error" if res.get("error") else "ok", str(res.get("error", ""))[:200]
        )
        self.sleep(self.cfg.settle_seconds)
        return dict(res)

    def tap(self, testid: str) -> bool:
        n = find(self.observe(), testid)
        if n is None:
            self.log("tap", testid, "error", "element not found")
            return False
        self.dev.tap(n)
        self.log("tap", testid, "ok")
        self.sleep(self.cfg.settle_seconds)
        return True

    def type(self, testid: str, text: str) -> bool:
        n = find(self.observe(), testid)
        if n is None or not n.is_input:
            self.log("type", testid, "error", "input not found")
            return False
        self.dev.type_text(n, text)
        self.log("type", testid, "ok", f"{len(text)} chars", text)
        self.sleep(0.3)
        return True


def collect_log_events(dev: Device, package: str) -> tuple[str, list[LogEvent]]:
    text = dev.logcat_text()
    return text, detect_events(parse_logcat(text), package)


class Explorer:
    def __init__(
        self,
        session: DeviceSession,
        is_cancelled: Callable[[], bool] = lambda: False,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.s, self.cancel, self.clock = session, is_cancelled, clock

    def run(self) -> ExploreResult:
        s, cfg = self.s, self.s.cfg
        s.dev.logcat_clear()
        s.launch()
        t0 = self.clock()
        done: set[tuple[str, str]] = set()
        filled: set[tuple[str, str]] = set()
        stack: list[str] = []
        reason = "max_steps"
        foreign = foreign_relaunches = 0
        for _ in range(cfg.max_steps):
            if self.cancel():
                reason = "cancelled"
                break
            if self.clock() - t0 > cfg.max_seconds:
                reason = "max_seconds"
                break
            if not s.dev.is_running(s.package):
                s.log("observe", s.package, "error", "app process not running (crash or exit)")
                reason = "app_not_running"
                break
            nodes = s.observe(capture=True)
            if not nodes:
                reason = "no_hierarchy"
                break
            if any(n.package and n.package != s.package for n in nodes[:3]):
                foreign += 1
                if (
                    foreign > 1
                ):  # Back already did not bring the app back (it left the app, e.g. to the launcher): start it again instead of pressing Back forever
                    s.dev.launch(s.package)
                    s.log("launch", s.package, "ok", "app was no longer in front: started again")
                    foreign = 0
                    if foreign_relaunches >= 3:
                        reason = "left_the_app"
                        break
                    foreign_relaunches += 1
                else:
                    s.dev.back()
                    s.log("back", "foreign package in front", "ok")
                s.sleep(cfg.settle_seconds)
                continue
            foreign = 0
            if len(s.screens) >= cfg.max_screens:
                reason = "max_screens"
                break
            sig = s.current_screen
            progressed = False
            for n in nodes:
                if n.is_input and n.enabled and (sig, n.testid) not in filled:
                    filled.add((sig, n.testid))
                    txt = default_text(n, cfg.test_data)
                    if txt is not None:
                        try:
                            s.dev.type_text(n, txt)
                            s.log("type", n.testid or n.cls, "ok", f"{len(txt)} chars", txt)
                        except AdbError as exc:
                            s.log("type", n.testid or n.cls, "error", str(exc)[:100])
                        progressed = True
            if progressed:
                continue
            cands = [
                n
                for n in nodes
                if n.clickable and n.enabled and not n.is_input and (sig, n.testid or n.label) not in done
            ]
            safe = [n for n in cands if is_safe(n)]
            for n in cands:
                if n not in safe:
                    done.add((sig, n.testid or n.label))
                    s.log(
                        "tap",
                        n.testid or n.label,
                        "refused",
                        "denied by the safety filter (destructive-looking control)",
                    )
            if not safe:
                if stack:
                    s.dev.back()
                    s.log("back", "no new actions", "ok")
                    stack.pop()
                    s.sleep(cfg.settle_seconds)
                    continue
                reason = "exhausted"
                break
            n = safe[0]
            done.add((sig, n.testid or n.label))
            try:
                s.dev.tap(n)
                s.log("tap", n.testid or n.label, "ok")
            except AdbError as exc:
                s.log("tap", n.testid or n.label, "error", str(exc)[:100])
            stack.append(sig)
            s.sleep(cfg.settle_seconds)
        text, events = collect_log_events(s.dev, s.package)
        ev_id = s.record(
            "log", text, {"source": "logcat", "package": s.package, "events": [e.to_dict() for e in events]}
        )
        return ExploreResult(
            s.package, s.trace, s.screens, events, s.evidence_ids + [ev_id], ev_id, [], reason
        )


# ------------------------------------------------------------------------------------------------ scenarios
def run_scenario(
    session: DeviceSession, steps: list[dict[str, Any]], *, scenario_id: str = "", clean: bool = True
) -> list[dict[str, Any]]:
    """Executes structured steps: tap / type / expect_visible / expect_absent / expect_text / expect_enabled / expect_disabled.
    Returns one result per assertion: {step, assertion, target, passed, expected, observed}."""
    s = session
    if clean:
        s.dev.logcat_clear()
        s.launch()
    out: list[dict[str, Any]] = []
    for i, st in enumerate(steps, 1):
        a, target = st["action"], st.get("target", "")
        if a == "tap":
            s.tap(target)
        elif a == "type":
            s.type(target, str(st.get("value", "")))
        elif a == "back":
            s.dev.back()
            s.log("back", "", "ok")
            s.sleep(s.cfg.settle_seconds)
        elif a.startswith("expect_"):
            nodes = s.observe(capture=True)
            n = find(nodes, target)
            if a == "expect_visible":
                ok, obs = n is not None, "present" if n else "absent"
            elif a == "expect_absent":
                ok, obs = n is None, "present" if n else "absent"
            elif a == "expect_text":
                obs = n.label if n else "<absent>"
                ok = n is not None and (
                    (st.get("equals") is not None and obs == st["equals"])
                    or (st.get("contains") is not None and st["contains"] in obs)
                )
            elif a in ("expect_enabled", "expect_disabled"):
                ok, obs = (
                    n is not None and (n.enabled == (a == "expect_enabled")),
                    "<absent>" if n is None else ("enabled" if n.enabled else "disabled"),
                )
            else:
                raise ValueError(f"unknown step {a}")
            r = {
                "scenario": scenario_id,
                "step": i,
                "assertion": a,
                "target": target,
                "passed": bool(ok),
                "expected": {k: v for k, v in st.items() if k in ("equals", "contains")} or a,
                "observed": obs,
            }
            out.append(r)
            s.log("assert", f"{a} {target}", "ok" if ok else "error", f"observed {obs}")
        else:
            raise ValueError(f"unknown step {a}")
    return out


def replay_steps(trace: list[TraceAction]) -> list[dict[str, Any]]:
    """The successful interactions of a trace as structured steps (what an independent replay executes)."""
    return [
        {
            "action": t.type,
            "target": t.target if t.type != "back" else "",
            **({"value": t.value} if t.type == "type" else {}),
        }
        for t in trace
        if t.type in ("tap", "type", "back") and t.result == "ok"
    ]


def findings_from_result(
    res: ExploreResult,
    scan_id: str,
    device_info: dict[str, str],
    assertion_results: list[dict[str, Any]] | None = None,
    scenario_steps: dict[str, list[dict]] | None = None,
) -> list[Finding]:
    """Crashes / JS errors / ANRs and failed assertions as common-schema findings (validation_status stays `unvalidated`: A5 decides)."""
    out: list[Finding] = []
    env = {
        "platform": "android",
        "device": {k: device_info.get(k, "") for k in ("model", "android_version", "kind")},
        "package": res.package,
    }
    seen: set[str] = set()
    has_crash = any(e.kind in ("fatal_exception", "native_crash") for e in res.events)
    for e in res.events:
        if e.kind == "process_died" and has_crash:
            continue  # the same crash, reported twice by logcat
        key = f"{e.kind}:{e.summary[:80]}"
        if key in seen:
            continue
        seen.add(key)
        sev = (
            Severity.HIGH
            if e.kind in ("fatal_exception", "native_crash", "anr", "process_died")
            else Severity.MEDIUM
        )
        last_tap = next((t for t in reversed(res.trace) if t.type == "tap" and t.result == "ok"), None)
        out.append(
            Finding(
                scan_id=scan_id,
                title=f"{e.kind.replace('_', ' ').title()}: {e.summary[:90]}",
                description=f"Logcat reported {e.kind} for {res.package}.",
                category=FindingCategory.RUNTIME_ERROR,
                source_agent=AgentId.A1_FUNCTIONAL,
                severity=sev,
                confidence=0.7,
                affected_resource=res.package,
                evidence_ids=[res.logcat_evidence],
                reproduction=ReproductionInfo(
                    steps=[f"{t.type} {t.target}" for t in res.trace[:15]],
                    expected="no crash or unhandled error",
                    actual=e.summary[:200],
                    environment={
                        **env,
                        "kind": "js_exception",
                        "signature": {
                            "kind": "js_exception",
                            "message": e.summary[:200],
                            "event": e.kind,
                            "page_url": last_tap.screen if last_tap else "",
                            "trigger": {"testid": last_tap.target} if last_tap else None,
                            "replay": replay_steps(res.trace),
                        },
                    },
                ),
            )
        )
    for a in assertion_results or []:
        if a["passed"]:
            continue
        sid = a.get("scenario", "")
        out.append(
            Finding(
                scan_id=scan_id,
                title=f"Assertion failed: {a['assertion']} {a['target']} (scenario {sid})",
                description=f"Expected {a['expected']}, observed {a['observed']}.",
                category=FindingCategory.FUNCTIONAL,
                source_agent=AgentId.A1_FUNCTIONAL,
                severity=Severity.MEDIUM,
                confidence=0.6,
                affected_resource=f"{res.package}:{a['target']}",
                evidence_ids=res.evidence_ids[:3],
                reproduction=ReproductionInfo(
                    steps=[str(st) for st in (scenario_steps or {}).get(sid, [])],
                    expected=str(a["expected"]),
                    actual=str(a["observed"]),
                    environment={
                        **env,
                        "kind": "assertion_failed",
                        "signature": {
                            "kind": "assertion_failed",
                            "scenario": sid,
                            "assertion": a["assertion"],
                            "target": a["target"],
                            "expected": a["expected"],
                            "observed": a["observed"],
                            "page_url": "",
                            "trigger": None,
                            "replay": (scenario_steps or {}).get(sid, [])[: a["step"]],
                        },
                    },
                ),
            )
        )
    return out
