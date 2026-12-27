"""A4 for Android: startup time, memory, frame statistics and CPU from adb on the physical device, repeated runs with variability.

Lab measurement on ONE device: not field data, not comparable across devices. Every metric that could not be read is reported unavailable with the reason.
Thresholds are the Android vitals "bad behavior" limits (cold start >= 5 s, warm start >= 2 s) and are applied only as indicators.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from app.android.device import Device
from app.perf.android import AndroidPerformanceResult, MetricValue
from app.perf.stats import stability, summarize
from app.schemas import AgentId, Finding, FindingCategory, ReproductionInfo, Severity

COLD_BAD_MS, WARM_BAD_MS = 5000.0, 2000.0
UNAVAILABLE = "unavailable"


def parse_meminfo(text: str) -> float | None:
    """TOTAL PSS in MB from `dumpsys meminfo <package>` (new format `TOTAL PSS:` or the older table row `TOTAL  <pss> ...`)."""
    m = re.search(r"TOTAL PSS:\s*(\d+)", text) or re.search(r"^\s*TOTAL\s+(\d+)\s", text, re.M)
    return round(int(m.group(1)) / 1024.0, 2) if m else None


def parse_gfxinfo(text: str) -> dict[str, float] | None:
    t = re.search(r"Total frames rendered:\s*(\d+)", text)
    j = re.search(r"Janky frames:\s*(\d+)\s*\(([\d.]+)%\)", text)
    if not t or not j or int(t.group(1)) == 0:
        return None
    out = {"frames": float(t.group(1)), "janky_frames": float(j.group(1)), "janky_percent": float(j.group(2))}
    for k, pat in (
        ("p50_ms", r"50th percentile:\s*(\d+)ms"),
        ("p90_ms", r"90th percentile:\s*(\d+)ms"),
        ("p99_ms", r"99th percentile:\s*(\d+)ms"),
    ):
        m = re.search(pat, text)
        if m:
            out[k] = float(m.group(1))
    return out


def parse_cpuinfo(text: str, package: str) -> float | None:
    for line in text.splitlines():
        if f"/{package}:" in line or f"/{package} " in line:
            m = re.match(r"\s*([\d.]+)%", line)
            if m:
                return float(m.group(1))
    return None


def _mv(values: list[float], unit: str, reason: str) -> MetricValue:
    if not values:
        return MetricValue(available=False, reason=reason)
    return MetricValue(available=True, value=summarize(values)["median"], unit=unit)


def measure(
    device: Device,
    package: str,
    *,
    apk_size_bytes: int = 0,
    runs: int = 3,
    is_cancelled: Callable[[], bool] = lambda: False,
    sleep: Callable[[float], None] = time.sleep,
    settle: float = 3.0,
) -> AndroidPerformanceResult:
    info = device.info()
    cold: list[float] = []
    warm: list[float] = []
    pss: list[float] = []
    jank: list[float] = []
    slow: list[float] = []
    cpu: list[float] = []
    notes: list[str] = []
    for _ in range(runs):
        if is_cancelled():
            notes.append("cancelled before all runs were done")
            break
        device.force_stop(package)
        sleep(1.0)
        device.reset_gfxinfo(package)
        r = device.launch(package)
        key = (
            "TotalTime" if "TotalTime" in r else "WaitTime"
        )  # some vendor builds report LaunchState UNKNOWN and only WaitTime (whole `am start -W` wait)
        if r.get("error") or key not in r:
            notes.append(f"cold start run failed: {str(r.get('error', r))[:120]}")
            continue
        if key == "WaitTime" and not any("WaitTime" in n for n in notes):
            notes.append(
                "this device does not report TotalTime for `am start -W` (LaunchState UNKNOWN): launch times are the WaitTime value, which includes process start and is not directly comparable with TotalTime from other devices"
            )
        cold.append(float(r[key]))
        sleep(settle)
        m = parse_meminfo(device.dumpsys("meminfo", package))
        if m is not None:
            pss.append(m)
        g = parse_gfxinfo(device.dumpsys("gfxinfo", package))
        if g:
            jank.append(g["janky_percent"])
            slow.append(g["janky_percent"])
        c = parse_cpuinfo(device.dumpsys("cpuinfo"), package)
        if c is not None:
            cpu.append(c)
        device.home()
        sleep(1.0)
        w = device.launch(package)
        wkey = "TotalTime" if "TotalTime" in w else "WaitTime"
        if w.get("error") or wkey not in w:
            notes.append("warm start run failed")
        else:
            warm.append(float(w[wkey]))
    var: dict[str, dict[str, Any]] = {}
    for name, vals, good in (
        ("cold_start_ms", cold, COLD_BAD_MS),
        ("warm_start_ms", warm, WARM_BAD_MS),
        ("peak_memory_pss_mb", pss, None),
        ("frame_jank_percent", jank, None),
        ("avg_cpu_percent", cpu, None),
    ):
        if vals:
            s = summarize(vals)
            var[name] = {**s, "stability": stability(name, s, good)}
    ok = bool(cold)
    return AndroidPerformanceResult(
        package=package,
        device={k: str(v) for k, v in info.items()},
        measured_at=datetime.now(UTC).isoformat(),
        runs=len(cold),
        status="completed" if ok else "failed",
        cold_start_ms=_mv(cold, "ms", "no successful cold start"),
        warm_start_ms=_mv(warm, "ms", "no successful warm start"),
        frame_jank_percent=_mv(
            jank, "%", "gfxinfo returned no frames (the app did not render a frame inside the sampled window)"
        ),
        slow_frames_percent=_mv(slow, "%", "gfxinfo returned no frames"),
        peak_memory_pss_mb=_mv(pss, "MB", "meminfo not parsable"),
        avg_cpu_percent=_mv(
            cpu,
            "%",
            "the package did not appear in dumpsys cpuinfo (its window is a short sample, not a sustained average)",
        ),
        apk_size_mb=MetricValue(
            available=bool(apk_size_bytes),
            value=round(apk_size_bytes / 1e6, 2) if apk_size_bytes else None,
            unit="MB",
            reason="" if apk_size_bytes else "APK size unknown",
        ),
        reason="; ".join(notes),
        variability=var,
        configuration={
            "method": "adb am start -W (cold: force-stop first; warm: app in background), dumpsys meminfo/gfxinfo/cpuinfo",
            "runs_requested": str(runs),
            "settle_seconds_before_sampling": str(settle),
            "state": "app data was cleared once before the scan; later runs reuse the installed app",
        },
        limitations=[
            "one physical device and one OS build: not representative of other devices",
            "frame statistics cover the start-up window only, not a scripted interaction",
            "memory is one sample per run (PSS at a single moment), not a peak over time despite the field name's convention: it is the PSS 3 s after launch",
            "CPU is a snapshot from dumpsys cpuinfo (recent window), not sustained load",
            "background activity of other apps on the phone is not controlled",
        ],
    )


def to_findings(res: AndroidPerformanceResult, scan_id: str) -> list[Finding]:
    out: list[Finding] = []
    env = {
        "platform": "android",
        "device": res.device,
        "performance": {
            "configuration": res.configuration,
            "variability": res.variability,
            "limitations": res.limitations,
        },
    }
    for name, bad, label in (
        ("cold_start_ms", COLD_BAD_MS, "Cold start"),
        ("warm_start_ms", WARM_BAD_MS, "Warm start"),
    ):
        mv: MetricValue = getattr(res, name)
        v = res.variability.get(name, {})
        if mv.available and mv.value is not None and mv.value >= bad:
            conf = 0.8 if v.get("n", 0) >= 3 and v.get("stability") == "stable" else 0.5
            out.append(
                Finding(
                    scan_id=scan_id,
                    title=f"{label} is {mv.value:.0f} ms (indicator limit {bad:.0f} ms)",
                    description=f"Median of {v.get('n', 0)} runs on {res.device.get('model', 'the device')}; lab measurement on one device.",
                    category=FindingCategory.PERFORMANCE,
                    source_agent=AgentId.A4_PERFORMANCE,
                    severity=Severity.MEDIUM,
                    confidence=conf,
                    affected_resource=res.package,
                    reproduction=ReproductionInfo(
                        steps=[f"adb shell am start -W {res.package}"],
                        expected=f"{label.lower()} below {bad:.0f} ms",
                        actual=f"{mv.value:.0f} ms",
                        environment={**env, "metric": name},
                    ),
                )
            )
    return out
