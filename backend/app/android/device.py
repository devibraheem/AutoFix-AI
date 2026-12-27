"""Device abstraction used by the Android agents. `AdbDevice` drives a real phone through adb (+ optional Appium for interaction)."""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Protocol

from app.android.adb import Adb, AdbError, check_package
from app.android.hierarchy import UiNode, parse_hierarchy


class Device(Protocol):
    serial: str

    def info(self) -> dict[str, str]: ...
    def density(self) -> int: ...
    def install(self, apk: Path) -> None: ...
    def uninstall(self, package: str) -> bool: ...
    def clear_data(self, package: str) -> None: ...
    def launch(self, package: str, activity: str = "") -> dict[str, float | str]: ...
    def force_stop(self, package: str) -> None: ...
    def is_foreground(self, package: str) -> bool: ...
    def is_running(self, package: str) -> bool: ...
    def hierarchy_xml(self) -> str: ...
    def nodes(self) -> list[UiNode]: ...
    def screenshot(self) -> bytes: ...
    def tap(self, node: UiNode) -> None: ...
    def type_text(self, node: UiNode, text: str) -> None: ...
    def back(self) -> None: ...
    def home(self) -> None: ...
    def rotate(self, landscape: bool) -> None: ...
    def logcat_clear(self) -> None: ...
    def logcat_text(self) -> str: ...
    def pids(self, package: str) -> set[int]: ...
    def dumpsys(self, service: str, package: str = "") -> str: ...
    def reset_gfxinfo(self, package: str) -> None: ...
    def health(self) -> dict[str, str]: ...
    def cleanup(self, package: str) -> None: ...


def parse_am_start_w(text: str) -> dict[str, float | str]:
    """`am start -W` output -> {ThisTime, TotalTime, WaitTime (ms), Status, LaunchState}."""
    out: dict[str, float | str] = {}
    for key in ("ThisTime", "TotalTime", "WaitTime"):
        m = re.search(rf"{key}:\s*(\d+)", text)
        if m:
            out[key] = float(m.group(1))
    for key in ("Status", "LaunchState", "Activity"):
        m = re.search(rf"{key}:\s*(\S+)", text)
        if m:
            out[key] = m.group(1)
    return out


class AdbDevice:
    def __init__(self, adb: Adb) -> None:
        self.adb = adb
        self.serial = adb.serial
        self._density: int | None = None

    # -- identity -------------------------------------------------------------------------
    def info(self) -> dict[str, str]:
        g = self.adb.getprop
        qemu = g("ro.kernel.qemu") == "1" or any(x in g("ro.hardware") for x in ("goldfish", "ranchu"))
        return {
            "serial": self.serial,
            "model": g("ro.product.model"),
            "manufacturer": g("ro.product.manufacturer"),
            "android_version": g("ro.build.version.release"),
            "sdk": g("ro.build.version.sdk"),
            "cpu_abi": g("ro.product.cpu.abi"),
            "kind": "emulator" if qemu else "physical",
            "density_dpi": str(self.density()),
        }

    def density(self) -> int:
        if self._density is None:
            m = re.search(
                r"(\d+)",
                self.adb.shell(["wm", "density"], check=False).splitlines()[-1]
                if self.adb.shell(["wm", "density"], check=False).strip()
                else "",
            )
            self._density = int(m.group(1)) if m else 160
        return self._density

    # -- app lifecycle --------------------------------------------------------------------
    def install(self, apk: Path) -> None:
        self.adb.install(apk)

    def uninstall(self, package: str) -> bool:
        return self.adb.uninstall(package)

    def clear_data(self, package: str) -> None:
        self.adb.shell(["pm", "clear", check_package(package)])

    def _resolve_activity(self, package: str) -> str:
        out = self.adb.shell(
            [
                "cmd",
                "package",
                "resolve-activity",
                "--brief",
                "-c",
                "android.intent.category.LAUNCHER",
                check_package(package),
            ],
            check=False,
        )
        lines = [
            ln.strip()
            for ln in out.splitlines()
            if "/" in ln and not ln.startswith(("priority", "No activity"))
        ]
        if not lines:
            raise AdbError(f"no launchable activity for {package}")
        return lines[-1]

    def launch(self, package: str, activity: str = "") -> dict[str, float | str]:
        comp = f"{package}/{activity}" if activity else self._resolve_activity(package)
        out = self.adb.shell(["am", "start", "-W", "-n", comp], timeout=60)
        res = parse_am_start_w(out)
        res["component"] = comp
        if "Error" in out or res.get("Status") not in (None, "ok"):
            res["error"] = out.strip()[:300]
        return res

    def force_stop(self, package: str) -> None:
        self.adb.shell(["am", "force-stop", check_package(package)])

    def pids(self, package: str) -> set[int]:
        out = self.adb.shell(["pidof", check_package(package)], check=False).strip()
        return {int(p) for p in out.split() if p.isdigit()}

    def is_running(self, package: str) -> bool:
        return bool(self.pids(package))

    def wake(self) -> None:
        """Wakes the screen, dismisses a non-secure keyguard and keeps the screen on while on USB. A phone left idle (e.g. during a long static scan) locks itself, and an app
        launched behind the keyguard never starts (`am start -W` then reports LaunchState UNKNOWN): that must fail loudly, not look like an app crash."""
        self.adb.shell(["input", "keyevent", "KEYCODE_WAKEUP"], check=False)
        self.adb.shell(["wm", "dismiss-keyguard"], check=False)
        self.adb.shell(["svc", "power", "stayon", "usb"], check=False)
        time.sleep(0.6)
        out = self.adb.shell(["dumpsys", "window"], check=False)
        if re.search(r"isKeyguardShowing=true|mShowingLockscreen=true", out):
            raise AdbError(
                "the phone is locked (keyguard showing): unlock it and set Screen lock to None / a long screen timeout for testing"
            )

    def is_foreground(self, package: str) -> bool:
        out = self.adb.shell(["dumpsys", "activity", "activities"], check=False)
        m = re.search(r"(?:topResumedActivity|mResumedActivity)[^\n]*\s([\w.]+)/", out)
        return bool(m and m.group(1) == package)

    # -- observation ----------------------------------------------------------------------
    def hierarchy_xml(self) -> str:
        return self.adb.ui_dump()

    def nodes(self) -> list[UiNode]:
        return parse_hierarchy(self.hierarchy_xml())

    def screenshot(self) -> bytes:
        return self.adb.screenshot()

    # -- interaction ----------------------------------------------------------------------
    def tap(self, node: UiNode) -> None:
        self.adb.tap(*node.center)

    def type_text(self, node: UiNode, text: str) -> None:
        self.adb.tap(*node.center)
        time.sleep(0.3)
        self.adb.key("KEYCODE_MOVE_END")
        for _ in range(min(len(node.text), 100)):
            self.adb.key("KEYCODE_DEL")
        self.adb.text(text)

    def back(self) -> None:
        self.adb.key("KEYCODE_BACK")

    def home(self) -> None:
        self.adb.key("KEYCODE_HOME")

    def rotate(self, landscape: bool) -> None:
        self.adb.shell(["settings", "put", "system", "accelerometer_rotation", "0"])
        self.adb.shell(["settings", "put", "system", "user_rotation", "1" if landscape else "0"])
        time.sleep(1.0)

    # -- evidence -------------------------------------------------------------------------
    def logcat_clear(self) -> None:
        self.adb.run("logcat", "-b", "all", "-c")

    def logcat_text(self) -> str:
        return str(self.adb.run("logcat", "-d", "-v", "threadtime", timeout=60))

    def dumpsys(self, service: str, package: str = "") -> str:
        cmd = ["dumpsys", service] + ([check_package(package)] if package else [])
        return self.adb.shell(cmd, timeout=60, check=False)

    def reset_gfxinfo(self, package: str) -> None:
        self.adb.shell(["dumpsys", "gfxinfo", check_package(package), "reset"], check=False)

    def health(self) -> dict[str, str]:
        state = str(self.adb.run("get-state", check=False)).strip()
        batt = self.adb.shell(["dumpsys", "battery"], check=False)
        level = re.search(r"level:\s*(\d+)", batt)
        df = self.adb.shell(["df", "/data"], check=False).splitlines()
        return {
            "state": state,
            "battery_level": level.group(1) if level else "",
            "df_data": df[-1].strip() if df else "",
        }

    def cleanup(self, package: str) -> None:
        """Leaves the phone as found: stop the app, remove it (and its data), clear port forwards, return to the home screen, restore rotation."""
        for fn in (
            lambda: self.force_stop(package),
            lambda: self.uninstall(package),
            lambda: self.adb.stop_server_for_cleanup(),
            lambda: self.rotate(False),
            self.home,
        ):
            try:
                fn()
            except AdbError:
                pass
