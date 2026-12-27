"""Android performance adapter INTERFACE for Phase 7.

Phase 6C defines the platform-specific contract (what will be measured, with which Android tooling, and the shape of the result) and an adapter that reports itself
UNAVAILABLE. It performs no measurement and returns no numbers: nothing here pretends that Android performance was measured. The `planned_tooling` entries describe
how Phase 7 intends to obtain each metric; they have NOT been exercised on a device or emulator in this phase.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field


class MobilePerformanceUnavailable(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class MetricValue(BaseModel):
    model_config = ConfigDict(extra="forbid")
    available: bool
    value: float | None = None
    unit: str = ""
    reason: str = ""  # why it is unavailable (never a made-up value)


class AndroidPerformanceResult(BaseModel):
    """One measurement session of one app on one device profile. Lab (device/emulator) data only."""

    model_config = ConfigDict(extra="forbid")
    package: str
    device: dict[str, str] = Field(
        default_factory=dict
    )  # model, android version, emulator or physical, cpu abi
    measured_at: str = ""
    runs: int = 0
    status: Literal["completed", "failed", "unavailable"]
    cold_start_ms: MetricValue
    warm_start_ms: MetricValue
    frame_jank_percent: MetricValue  # share of janky frames (responsiveness)
    slow_frames_percent: MetricValue
    peak_memory_pss_mb: MetricValue  # resource usage
    avg_cpu_percent: MetricValue
    apk_size_mb: MetricValue
    reason: str = ""
    variability: dict[str, dict] = Field(
        default_factory=dict
    )  # per metric: n, values, median, min, max, cv, stability (filled by the Phase 7B adapter)
    limitations: list[str] = Field(default_factory=list)
    configuration: dict[str, str] = Field(
        default_factory=dict
    )  # how it was measured (method, runs, state of the app between runs)


PLANNED_TOOLING = {
    "cold_start_ms": "adb shell am start -W -S <package>/<activity> (TotalTime / WaitTime), several runs, process killed between runs",
    "warm_start_ms": "adb shell am start -W with the process alive and the task in the background",
    "frame_jank_percent": "adb shell dumpsys gfxinfo <package> framestats during a scripted interaction (janky frames / total frames)",
    "slow_frames_percent": "adb shell dumpsys gfxinfo <package> (frames over the 16.67 ms deadline)",
    "peak_memory_pss_mb": "adb shell dumpsys meminfo <package> sampled during the session (TOTAL PSS)",
    "avg_cpu_percent": "adb shell top -n 1 -b / dumpsys cpuinfo sampled during the session",
    "apk_size_mb": "size of the uploaded APK file",
}


@runtime_checkable
class MobilePerformanceAdapter(Protocol):
    name: str

    def availability(self) -> tuple[bool, str]: ...

    async def measure(
        self, package: str, *, runs: int = 3, is_cancelled: Callable[[], bool] = ...
    ) -> AndroidPerformanceResult: ...


class AdbPerformanceAdapter:
    name = "adb"

    def availability(self) -> tuple[bool, str]:
        return (
            False,
            "Android performance measurement (startup time, responsiveness, resource usage) is not integrated yet: it is planned for Phase 7 (this phase only defines the adapter interface)",
        )

    async def measure(
        self, package: str, *, runs: int = 3, is_cancelled: Callable[[], bool] = lambda: False
    ) -> AndroidPerformanceResult:
        raise MobilePerformanceUnavailable(self.availability()[1])


def get_android_adapter() -> AdbPerformanceAdapter:
    return AdbPerformanceAdapter()
