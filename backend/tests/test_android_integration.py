"""Phase 7B integration tests with the REAL toolchain (JDK, adb, aapt2, Appium + UiAutomator2) and, when available, a real APK and a real phone.

Tests that need a physical phone are SKIPPED with a "BLOCKED" reason when none is attached: they never pass on a simulation.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path

import pytest

import app.repair  # noqa: F401
from app.android.apk import ApkRejected, ApkStore, authorize_apk, validate_apk
from app.android.appium_client import AppiumServer
from app.android.engine import AndroidJob, AndroidScanEngine, DeviceUnavailable, select_device
from app.android.env import locate, verify_environment
from app.android.security import scan_manifest, to_findings
from app.config.settings import Settings

ROOT = Path(__file__).resolve().parents[2]
TC = locate(Settings())
needs_sdk = pytest.mark.skipif(
    not (TC.adb and TC.aapt2 and TC.java_home),
    reason="BLOCKED: Android toolchain not installed (scripts/install_android_tools.py)",
)
needs_appium = pytest.mark.skipif(not TC.appium, reason="BLOCKED: Appium not installed")


def _real_apk() -> Path | None:
    cands = sorted((ROOT / "benchmark" / "android-apks").glob("*.apk")) + sorted(
        (ROOT / "benchmark" / "expo-apps" / "variants").glob("**/outputs/apk/release/*.apk")
    )
    return cands[0] if cands else None


def _physical_device():  # noqa: ANN202
    try:
        return select_device(TC)
    except DeviceUnavailable as exc:
        pytest.skip(f"BLOCKED: {exc}")


@needs_sdk
def test_environment_verification_reports_every_prerequisite() -> None:
    env = verify_environment(Settings())
    c = env["checks"]
    assert (
        c["java"]["ok"]
        and "17." in c["java"]["detail"]
        and c["adb"]["ok"]
        and c["build_tools_aapt2"]["ok"]
        and c["android_home"]["ok"]
    )
    if TC.appium:
        assert c["appium"]["ok"] and "3.4.0" in c["appium"]["detail"] and c["uiautomator2_driver"]["ok"]
    assert "physical_device" in c and isinstance(env["devices"], list)
    assert env["ready_for_device_testing"] == all(v["ok"] for v in c.values() if v["required"])
    # an emulator would never be reported as a physical device
    assert all(d["kind"] in ("physical", "emulator") for d in env["devices"])


@needs_appium
def test_appium_server_starts_on_loopback_and_stops_cleanly(tmp_path: Path) -> None:
    srv = AppiumServer(TC, str(tmp_path / "appium.log"))
    with srv:
        st = srv.status()
        assert st["ready"] is True and srv.url.startswith("http://127.0.0.1:")
        proc = srv.proc
        assert proc is not None and proc.poll() is None
    assert proc.poll() is not None  # process tree killed


@needs_sdk
def test_worker_check_command_runs_and_is_honest_about_the_device() -> None:
    r = subprocess.run(
        [sys.executable, str(ROOT / "android-worker" / "worker.py"), "--check"],
        capture_output=True,
        text=True,
        timeout=180,
        cwd=ROOT / "backend",
    )
    assert r.returncode == 0, r.stderr[-500:]
    assert '"ready_for_device_testing"' in r.stdout and ("device:" in r.stdout)
    assert (
        not (ROOT / "android-worker" / "worker.py").read_text(encoding="utf-8").count("uvicorn")
    )  # the worker never serves anything


@needs_sdk
def test_real_apk_validation_authorization_and_static_analysis(tmp_path: Path) -> None:
    apk = _real_apk()
    if apk is None:
        pytest.skip(
            "BLOCKED: no built APK available (EAS build errored on Expo's side; local Gradle build not finished)"
        )
    s = Settings(android_data_dir=str(tmp_path / "android"))
    info = validate_apk(apk, TC, s)
    assert (
        info.package.startswith("com.autofix.bench.")
        and info.sha256
        and info.launch_activity
        and "android.permission.INTERNET" in info.permissions
    )
    assert authorize_apk(info, attestation=True, settings=s)
    ApkStore(Path(s.android_data_dir)).put(apk, info)
    res = scan_manifest(apk, info, TC)
    assert res.status == "completed" and res.findings
    fs = to_findings([res], "scan", info.package)
    assert all(f.reproduction.environment["security"]["classification"] == "potential_weakness" for f in fs)
    ids = {f.original_id for f in res.findings}
    assert (
        "manifest.allow_backup" in ids
    )  # Expo's default manifest allows backups: a real configuration observation
    (tmp_path / "evil.apk").write_bytes(b"MZ not an apk")
    with pytest.raises(ApkRejected):
        validate_apk(tmp_path / "evil.apk", TC, s)


@needs_sdk
def test_engine_on_a_real_apk_without_a_phone_runs_static_analysis_and_reports_the_rest_as_skipped(
    tmp_path: Path,
) -> None:
    apk = _real_apk()
    if apk is None:
        pytest.skip("BLOCKED: no built APK available")
    try:
        select_device(TC)
    except DeviceUnavailable:
        pass
    else:
        pytest.skip("a phone is attached: this test is for the no-device path")
    s = Settings(android_data_dir=str(tmp_path / "android"), evidence_dir=str(tmp_path / "ev"))
    st = ApkStore(Path(s.android_data_dir))
    info = validate_apk(apk, TC, s)
    st.put(apk, info)
    rep = asyncio.run(
        AndroidScanEngine(s, apk_store=st).run(AndroidJob(apk_sha256=info.sha256, attestation=True))
    )
    assert (
        rep["status"] == "device_unavailable"
        and rep["agents"]["a3_manifest"]["status"] == "completed"
        and rep["agents"]["a1"]["status"] == "skipped"
    )
    assert rep["summary"]["by_agent"].get("a3_security", 0) >= 1
    json.dumps(rep)


# ------------------------------------------------------------------------------------------------ real phone
@needs_sdk
def test_real_phone_full_scan_of_the_login_benchmark(tmp_path: Path) -> None:
    dev, info = _physical_device()
    apk = _real_apk()
    if apk is None:
        pytest.skip("BLOCKED: no built APK available")
    assert info["kind"] == "physical"
    s = Settings(android_data_dir=str(tmp_path / "android"), evidence_dir=str(tmp_path / "ev"))
    st = ApkStore(Path(s.android_data_dir))
    ai = validate_apk(apk, TC, s)
    st.put(apk, ai)
    job = AndroidJob(
        apk_sha256=ai.sha256,
        attestation=True,
        test_data={"login-email": "demo@autofix.test", "login-password": "Correct#123"},
        explore_steps=15,
        perf_runs=3,
    )
    rep = asyncio.run(AndroidScanEngine(s, apk_store=st).run(job))
    assert (
        rep["status"] == "completed"
        and rep["agents"]["a1"]["screens"] >= 1
        and rep["agents"]["a4"]["status"] == "completed"
    )
    assert not dev.adb.installed(ai.package), "the device must be clean after the scan"
