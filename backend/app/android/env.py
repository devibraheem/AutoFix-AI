"""Toolchain discovery and environment verification (JAVA_HOME, ANDROID_HOME, adb, aapt2, Appium, UiAutomator2, attached devices)."""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.config.settings import Settings

REPO = Path(__file__).resolve().parents[3]
WIN = os.name == "nt"
EXE = ".exe" if WIN else ""
BAT = ".bat" if WIN else ""
CMD = ".cmd" if WIN else ""

# Versions this phase was built and verified with (pinned by scripts/install_android_tools.py).
PINNED = {
    "appium": "3.4.0",
    "uiautomator2_driver": "7.0.0",
    "jdk": "17",
    "platform": "android-35",
    "build_tools": "35.0.0",
}


@dataclass
class Toolchain:
    java_home: Path | None
    android_home: Path | None
    appium_dir: Path | None

    @property
    def adb(self) -> Path | None:
        return self._exists(self.android_home, "platform-tools", "adb" + EXE)

    @property
    def aapt2(self) -> Path | None:
        if not self.android_home or not (self.android_home / "build-tools").is_dir():
            return None
        for v in sorted((self.android_home / "build-tools").iterdir(), reverse=True):
            if (v / ("aapt2" + EXE)).exists():
                return v / ("aapt2" + EXE)
        return None

    @property
    def apksigner(self) -> Path | None:
        a = self.aapt2
        return a.parent / ("apksigner" + BAT) if a and (a.parent / ("apksigner" + BAT)).exists() else None

    @property
    def appium(self) -> Path | None:
        return self._exists(self.appium_dir, "node_modules", ".bin", "appium" + CMD)

    @property
    def appium_home(self) -> Path | None:
        return self.appium_dir / "home" if self.appium_dir else None

    @staticmethod
    def _exists(base: Path | None, *parts: str) -> Path | None:
        if not base:
            return None
        p = base.joinpath(*parts)
        return p if p.exists() else None

    def child_env(self) -> dict[str, str]:
        """Minimal environment for the Android tools (no inherited secrets)."""
        keep = {
            k: v
            for k, v in os.environ.items()
            if k.upper()
            in {
                "SYSTEMROOT",
                "TEMP",
                "TMP",
                "USERPROFILE",
                "APPDATA",
                "LOCALAPPDATA",
                "PATHEXT",
                "COMSPEC",
                "HOME",
                "WINDIR",
            }
        }
        paths = [
            str(p)
            for p in (
                self.java_home / "bin" if self.java_home else None,
                self.android_home / "platform-tools" if self.android_home else None,
            )
            if p
        ]
        paths.append(os.environ.get("PATH", ""))
        env = {**keep, "PATH": os.pathsep.join(paths)}
        if self.java_home:
            env["JAVA_HOME"] = str(self.java_home)
        if self.android_home:
            env["ANDROID_HOME"] = env["ANDROID_SDK_ROOT"] = str(self.android_home)
        if self.appium_home:
            env["APPIUM_HOME"] = str(self.appium_home)
        return env


def _pick(setting: str, env_var: str, default: Path) -> Path | None:
    for cand in (setting, os.environ.get(env_var, ""), str(default)):
        if cand and Path(cand).exists():
            return Path(cand)
    return None


def locate(settings: Settings | None = None) -> Toolchain:
    s = settings or Settings()
    return Toolchain(
        _pick(s.java_home, "JAVA_HOME", REPO / "tools" / "jdk"),
        _pick(s.android_home, "ANDROID_HOME", REPO / "tools" / "android-sdk"),
        _pick(s.appium_dir, "APPIUM_DIR", REPO / "tools" / "appium"),
    )


def parse_adb_devices(text: str) -> list[dict[str, str]]:
    """`adb devices -l` -> [{serial, state, model, product, transport_id}]. Skips the header and daemon chatter."""
    out: list[dict[str, str]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("List of devices", "*")):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        d = {"serial": parts[0], "state": parts[1]}
        for p in parts[2:]:
            if ":" in p:
                k, v = p.split(":", 1)
                d[k] = v
        out.append(d)
    return out


def classify_device(d: dict[str, str]) -> str:
    """physical | emulator (an emulator is never reported as a physical device)."""
    return (
        "emulator"
        if d["serial"].startswith("emulator-") or d.get("product", "").startswith(("sdk_", "gphone"))
        else "physical"
    )


def _run(
    cmd: list[str], env: dict[str, str], timeout: int = 60, stdout_only: bool = False
) -> tuple[int, str]:
    try:
        r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout, shell=False)  # noqa: S603
        return r.returncode, (r.stdout or "") if stdout_only else (r.stdout or "") + (r.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, f"{type(exc).__name__}: {exc}"


def verify_environment(settings: Settings | None = None) -> dict[str, Any]:
    """Real checks of every prerequisite. Each item: ok / detail. `ready_for_device_testing` needs a physical device in state `device`."""
    tc = locate(settings)
    env = tc.child_env()
    items: dict[str, dict[str, Any]] = {}

    def add(name: str, ok: bool, detail: str, required: bool = True) -> None:
        items[name] = {"ok": ok, "detail": detail, "required": required}

    java = tc.java_home / "bin" / ("java" + EXE) if tc.java_home else None
    if java and java.exists():
        rc, out = _run([str(java), "-version"], env)
        m = re.search(r'version "([^"]+)"', out)
        add("java", rc == 0, f"JAVA_HOME={tc.java_home} java {m.group(1) if m else out[:80]}")
    else:
        add("java", False, "JAVA_HOME not found (install: scripts/install_android_tools.py)")
    add(
        "android_home",
        bool(tc.android_home),
        f"ANDROID_HOME={tc.android_home}" if tc.android_home else "ANDROID_HOME not found",
    )
    if tc.adb:
        rc, out = _run([str(tc.adb), "version"], env)
        add("adb", rc == 0, out.splitlines()[0] if out else "")
    else:
        add("adb", False, "adb (platform-tools) not found")
    add(
        "build_tools_aapt2",
        bool(tc.aapt2),
        str(tc.aapt2)
        if tc.aapt2
        else "build-tools not installed (needs the Android SDK licence: install_android_tools.py --accept-licenses)",
    )
    add(
        "apksigner",
        bool(tc.apksigner),
        str(tc.apksigner) if tc.apksigner else "apksigner not found",
        required=False,
    )
    if tc.appium:
        rc, out = _run([str(tc.appium), "--version"], env, stdout_only=True)
        ver = next(
            (
                ln.strip()
                for ln in reversed(out.splitlines())
                if re.fullmatch(r"\d+\.\d+\.\d+\S*", ln.strip())
            ),
            "",
        )
        add("appium", rc == 0 and bool(ver), f"appium {ver} (pinned {PINNED['appium']})")
        rc, out = _run(
            [str(tc.appium), "driver", "list", "--installed", "--json"], env, timeout=90, stdout_only=True
        )
        drivers: dict[str, Any] = {}
        try:
            drivers = json.loads(out[out.index("{") : out.rindex("}") + 1])
        except (ValueError, json.JSONDecodeError):
            pass
        u = drivers.get("uiautomator2", {})
        add(
            "uiautomator2_driver",
            bool(u),
            f"uiautomator2 {u.get('version', '')}"
            if u
            else "driver not installed (appium driver install uiautomator2)",
        )
    else:
        add("appium", False, "appium not found")
        add("uiautomator2_driver", False, "appium not found")

    devices: list[dict[str, str]] = []
    if tc.adb:
        _run([str(tc.adb), "start-server"], env)
        _, out = _run([str(tc.adb), "devices", "-l"], env)
        devices = parse_adb_devices(out)
        for d in devices:
            d["kind"] = classify_device(d)
    ready_dev = [d for d in devices if d["state"] == "device" and d["kind"] == "physical"]
    unauthorized = [d["serial"] for d in devices if d["state"] == "unauthorized"]
    add(
        "physical_device",
        bool(ready_dev),
        (f"{len(ready_dev)} physical device(s) ready: " + ", ".join(d["serial"] for d in ready_dev))
        if ready_dev
        else (
            "device attached but UNAUTHORIZED: accept the 'Allow USB debugging' prompt on the phone"
            if unauthorized
            else "no device attached (enable Developer options + USB debugging, connect by USB)"
        ),
    )
    required_ok = all(v["ok"] for v in items.values() if v["required"])
    return {
        "pinned_versions": PINNED,
        "checks": items,
        "devices": devices,
        "tools_ready": required_ok
        or all(v["ok"] for k, v in items.items() if k != "physical_device" and v["required"]),
        "ready_for_device_testing": required_ok,
        "note": "Appium's own `driver doctor` also asks for an emulator binary: not needed for a physical device.",
    }
