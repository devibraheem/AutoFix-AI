"""Logcat parsing (`adb logcat -d -v threadtime`) and detection of application crashes / ANRs / JS errors for ONE package."""

from __future__ import annotations

import re
from dataclasses import dataclass

LINE_RE = re.compile(r"^(\d\d-\d\d)\s+(\d\d:\d\d:\d\d\.\d+)\s+(\d+)\s+(\d+)\s+([VDIWEF])\s+(.+?)\s*:\s?(.*)$")


@dataclass
class LogLine:
    time: str
    pid: int
    tid: int
    level: str
    tag: str
    msg: str
    raw: str


@dataclass
class LogEvent:
    kind: str  # fatal_exception | anr | native_crash | js_error | process_died
    summary: str
    lines: list[str]
    pid: int | None = None

    def to_dict(self) -> dict:
        return {"kind": self.kind, "summary": self.summary, "lines": self.lines[:25], "pid": self.pid}


def parse_logcat(text: str) -> list[LogLine]:
    out: list[LogLine] = []
    for raw in text.splitlines():
        m = LINE_RE.match(raw)
        if m:
            out.append(LogLine(f"{m[1]} {m[2]}", int(m[3]), int(m[4]), m[5], m[6].strip(), m[7], raw))
    return out


def detect_events(lines: list[LogLine], package: str) -> list[LogEvent]:
    """Events that concern `package` only (other apps' crashes are ignored)."""
    events: list[LogEvent] = []
    i = 0
    while i < len(lines):
        ln = lines[i]
        if ln.tag == "AndroidRuntime" and "FATAL EXCEPTION" in ln.msg:
            block = [ln.raw]
            j = i + 1
            while j < len(lines) and lines[j].tag == "AndroidRuntime" and lines[j].pid == ln.pid:
                block.append(lines[j].raw)
                j += 1
            joined = "\n".join(block)
            if re.search(rf"Process: {re.escape(package)}\b", joined):
                cause = next(
                    (
                        b.split(": ", 1)[-1]
                        for b in (x.split("AndroidRuntime:", 1)[-1].strip() for x in block[1:])
                        if re.match(r"[\w.$]+(Exception|Error)", b)
                    ),
                    "FATAL EXCEPTION",
                )
                events.append(LogEvent("fatal_exception", cause[:200], block, ln.pid))
            i = j
            continue
        if ln.tag == "ActivityManager" and re.search(rf"ANR in {re.escape(package)}\b", ln.msg):
            events.append(LogEvent("anr", ln.msg[:200], [ln.raw], None))
        elif ln.tag == "ActivityManager" and re.search(
            rf"Process {re.escape(package)} \(pid (\d+)\) has died", ln.msg
        ):
            events.append(
                LogEvent(
                    "process_died",
                    ln.msg[:200],
                    [ln.raw],
                    int(re.search(r"pid (\d+)", ln.msg).group(1)),  # type: ignore[union-attr]
                )
            )
        elif ln.tag == "DEBUG" and "Fatal signal" in ln.msg and package in ln.msg:
            events.append(LogEvent("native_crash", ln.msg[:200], [ln.raw], ln.pid))
        elif ln.tag == "ReactNativeJS" and ln.level == "E":
            events.append(LogEvent("js_error", ln.msg[:200], [ln.raw], ln.pid))
        i += 1
    return events


def filter_package_pids(lines: list[LogLine], pids: set[int]) -> list[LogLine]:
    return [ln for ln in lines if ln.pid in pids]
