"""A6/A7 for Android.

A6: project detection, suggested solutions for every Android finding, and a deliberately LIMITED automatic repair: configuration-level patches of an Expo
project's app.json (e.g. `android.allowBackup`), only for developer-approved, A5-confirmed (or static configuration) findings of an authorized, supported
project. Unsupported projects (native Android, bare React Native with native changes needed) get suggestions only. Production apps are never modified.
A7: `AndroidVerifier` rebuilds a STANDALONE APK from the patched project, installs it temporarily on the device, re-runs the original failing check and
the regression scenarios, then removes it. Expo Go is never used for verification: it is a different runtime and package.
"""

from __future__ import annotations

import difflib
import json
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.android.device import Device
from app.android.env import Toolchain
from app.schemas import Finding, ValidationStatus


class RepairNotAllowed(Exception):
    pass


@dataclass
class ProjectInfo:
    kind: str  # expo_managed | react_native_bare | native_android | unknown
    supported: bool
    reason: str


def detect_project(repo: Path) -> ProjectInfo:
    pkg = repo / "package.json"
    if pkg.exists():
        try:
            deps = {
                **json.loads(pkg.read_text(encoding="utf-8-sig")).get("dependencies", {}),
                **json.loads(pkg.read_text(encoding="utf-8-sig")).get("devDependencies", {}),
            }
        except (OSError, ValueError):
            return ProjectInfo("unknown", False, "package.json is not readable")
        if "expo" in deps and not (repo / "android").is_dir():
            return ProjectInfo(
                "expo_managed",
                True,
                "Expo managed project (no native android/ directory): configuration and JS/TS source repairs are possible",
            )
        if "react-native" in deps:
            return ProjectInfo(
                "react_native_bare",
                False,
                "React Native project with native code: only JS/TS suggestions, no automatic repair in this phase",
            )
    if (
        (repo / "build.gradle").exists()
        or (repo / "build.gradle.kts").exists()
        or (repo / "app" / "build.gradle").exists()
    ):
        return ProjectInfo(
            "native_android",
            False,
            "native Android project: unsupported for automatic repair, suggestions only",
        )
    return ProjectInfo("unknown", False, "not a recognised React Native / Expo / Android project")


# wtype / rule id -> (suggestion, auto-patchable)
SUGGESTIONS: dict[str, tuple[str, bool]] = {
    "manifest.allow_backup": (
        'Set android:allowBackup="false" (Expo: `expo.android.allowBackup: false` in app.json) unless backups are required and the data is not sensitive.',
        True,
    ),
    "manifest.debuggable": (
        "Release builds must not be debuggable: build with the release variant (EAS profile without developmentClient).",
        False,
    ),
    "manifest.cleartext": (
        "Use HTTPS only; remove usesCleartextTraffic or restrict cleartext to development hosts with a network security config.",
        False,
    ),
    "touch_target_small": (
        "Give the control a minimum 48 x 48 dp hit area (minHeight/minWidth 48 or hitSlop), keeping the visual size if needed.",
        False,
    ),
    "missing_label": (
        "Add accessibilityLabel (React Native) / content description so screen readers can announce the control.",
        False,
    ),
    "inconsistent_field_height": ("Use one shared style/constant for single-line input height.", False),
    "low_contrast_text": (
        "Use a text colour with at least 4.5:1 contrast on its background (3:1 for large text).",
        False,
    ),
    "clipped_offscreen": (
        "Wrap content in a ScrollView or adjust layout so it stays inside the display in every orientation.",
        False,
    ),
    "cold_start_ms": (
        "Defer work on the start-up path (lazy-load screens, avoid synchronous JS on mount, enable Hermes bytecode which Expo does by default, trim bundled assets).",
        False,
    ),
    "js_exception": (
        "Read the stack in the stored logcat evidence, guard the failing code path and add a regression test.",
        False,
    ),
    "assertion_failed": (
        "Compare the stored observed value with the expected behaviour of the scenario and fix the screen/state logic that produced it.",
        False,
    ),
}


def suggest(finding: Finding) -> dict[str, Any]:
    env = finding.reproduction.environment
    key = (
        (env.get("security") or {}).get("rule")
        or (env.get("hci") or {}).get("wtype")
        or env.get("metric")
        or env.get("kind")
        or ""
    )
    text, auto = SUGGESTIONS.get(
        str(key), ("No catalogued suggestion: inspect the evidence of this finding.", False)
    )
    return {
        "finding_id": finding.finding_id,
        "rule": key,
        "suggestion": text,
        "automatic_repair_possible": auto,
        "note": "suggestion only: not applied, not verified",
    }


def patch_app_json(repo: Path, finding: Finding, *, developer_approved: bool) -> dict[str, Any]:
    """Configuration-level automatic repair (currently: allowBackup). Returns the unified diff; raises RepairNotAllowed when a guard fails."""
    if not developer_approved:
        raise RepairNotAllowed("developer approval is required")
    proj = detect_project(repo)
    if not proj.supported:
        raise RepairNotAllowed(proj.reason)
    rule = (finding.reproduction.environment.get("security") or {}).get("rule")
    if rule != "manifest.allow_backup":
        raise RepairNotAllowed(f"no automatic patch for {rule or 'this finding'}: suggestions only")
    if finding.source_agent.value != "a3_security" or finding.validation_status not in (
        ValidationStatus.UNVALIDATED,
        ValidationStatus.CONFIRMED_BUG,
    ):
        raise RepairNotAllowed("finding is not eligible")
    p = repo / "app.json"
    before = p.read_text(encoding="utf-8")
    data = json.loads(before)
    data.setdefault("expo", {}).setdefault("android", {})["allowBackup"] = False
    after = json.dumps(data, indent=2) + "\n"
    diff = "".join(
        difflib.unified_diff(before.splitlines(True), after.splitlines(True), "a/app.json", "b/app.json")
    )
    p.write_text(after, encoding="utf-8")
    return {"file": "app.json", "diff": diff, "kind": "configuration"}


@dataclass
class VerificationReport:
    package: str
    built: bool
    installed: bool
    original_failure_gone: bool | None
    regressions: list[dict[str, Any]] = field(default_factory=list)
    status: str = (
        "unverified"  # verified_fixed | not_fixed | regression | build_failed | install_failed | unavailable
    )
    notes: list[str] = field(default_factory=list)


class LocalGradleBuilder:
    """Standalone release APK from an Expo project: `expo prebuild` + `gradlew assembleRelease` (JDK + SDK from the toolchain). Slow (minutes)."""

    def __init__(self, tc: Toolchain, timeout: int = 2400) -> None:
        self.tc, self.timeout = tc, timeout

    def build(self, project: Path) -> Path:
        env = self.tc.child_env()
        env.update({"CI": "1", "EXPO_NO_TELEMETRY": "1"})
        npx = "npx.cmd" if Path("C:/Windows").exists() else "npx"
        subprocess.run(
            [npx, "expo", "prebuild", "--platform", "android", "--no-install", "--clean"],
            cwd=project,
            env=env,
            check=True,
            capture_output=True,
            timeout=600,
            shell=False,
        )  # noqa: S603
        gradlew = project / "android" / ("gradlew.bat" if Path("C:/Windows").exists() else "gradlew")
        subprocess.run(
            [str(gradlew), "assembleRelease", "--no-daemon", "-PreactNativeArchitectures=arm64-v8a"],
            cwd=project / "android",
            env=env,
            check=True,
            capture_output=True,
            timeout=self.timeout,
            shell=False,
        )  # noqa: S603
        apks = sorted((project / "android" / "app" / "build" / "outputs" / "apk" / "release").glob("*.apk"))
        if not apks:
            raise RuntimeError("gradle finished without an APK")
        return apks[0]


class AndroidVerifier:
    def __init__(
        self,
        device: Device,
        build: Callable[[Path], Path],
        check_original: Callable[[], bool],
        regression: Callable[[], list[dict[str, Any]]],
        package: str,
        install: Callable[[Path], None] | None = None,
    ) -> None:
        self.dev, self.build, self.check_original, self.regression, self.package = (
            device,
            build,
            check_original,
            regression,
            package,
        )
        self.install = install or device.install

    def verify(self, project: Path, *, expo_go: bool = False) -> VerificationReport:
        if expo_go:
            raise RepairNotAllowed("Expo Go preview is not a replacement for verifying a standalone APK")
        rep = VerificationReport(self.package, False, False, None)
        try:
            apk = self.build(project)
            rep.built = True
        except Exception as exc:  # noqa: BLE001
            rep.status, rep.notes = "build_failed", [f"{type(exc).__name__}: {str(exc)[:200]}"]
            return rep
        try:
            self.dev.uninstall(self.package)
            self.install(apk)
            rep.installed = True
            rep.original_failure_gone = not self.check_original()
            rep.regressions = [r for r in self.regression() if not r.get("passed", False)]
            rep.status = (
                "regression"
                if rep.regressions
                else ("verified_fixed" if rep.original_failure_gone else "not_fixed")
            )
        except Exception as exc:  # noqa: BLE001
            rep.status, rep.notes = (
                ("install_failed" if not rep.installed else "unavailable"),
                [f"{type(exc).__name__}: {str(exc)[:200]}"],
            )
        finally:
            try:
                self.dev.cleanup(self.package)
            except Exception:  # noqa: BLE001, S110
                pass
        return rep
