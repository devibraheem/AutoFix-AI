"""Phase 7B unit tests. Everything here runs WITHOUT a phone: parsers use realistic text fixtures, device-dependent logic uses the simulated
`FakeLoginDevice` (a test double: these results are not device results). Real-tool tests are in test_android_integration.py."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest

import app.repair  # noqa: F401  (import order)
from app.android import hci as hci_mod
from app.android import perf as perf_mod
from app.android import security as sec_mod
from app.android.adb import SAFE_TEXT_RE, AdbError, check_package
from app.android.apk import (
    ApkInfo,
    ApkNotAuthorized,
    ApkRejected,
    ApkStore,
    _structure_check,
    authorize_apk,
    parse_badging,
    sha256_file,
)
from app.android.engine import AndroidJob, AndroidScanEngine, DeviceUnavailable
from app.android.env import Toolchain, classify_device, parse_adb_devices
from app.android.explorer import DeviceSession, ExploreConfig, Explorer, findings_from_result, run_scenario
from app.android.hierarchy import parse_hierarchy, px_to_dp, screen_signature
from app.android.logcat import detect_events, parse_logcat
from app.android.repair import AndroidVerifier, RepairNotAllowed, detect_project, patch_app_json, suggest
from app.config.settings import Settings
from app.evidence.store import EvidenceStore
from app.schemas import AgentId, Finding, FindingCategory, ReproductionInfo, Severity
from app.workers.android_jobs import AndroidJobQueue

from .android_support import CRASH_LOG, DENSITY, PKG, FakeLoginDevice, make_apk_zip

LOGIN_OK = {"login-email": "demo@autofix.test", "login-password": "Correct#123"}
NOSLEEP = lambda s: None  # noqa: E731


# ----------------------------------------------------------------------------------------------- env / adb
def test_parse_adb_devices_and_kinds() -> None:
    txt = "* daemon started successfully\nList of devices attached\nR58M123ABC          device usb:1-1 product:b0qxeea model:SM_S906B device:b0q transport_id:2\nemulator-5554   device product:sdk_gphone64 model:sdk_gphone64 device:emu64\nXYZ unauthorized usb:1-2 transport_id:3\n\n"
    d = parse_adb_devices(txt)
    assert [x["serial"] for x in d] == ["R58M123ABC", "emulator-5554", "XYZ"]
    assert d[0]["model"] == "SM_S906B" and d[2]["state"] == "unauthorized"
    assert classify_device(d[0]) == "physical" and classify_device(d[1]) == "emulator"


def test_adb_argument_guards() -> None:
    assert check_package("com.autofix.bench.login.ref")
    for bad in ("", "com", "com.x; rm -rf /", "../x", "com.x y"):
        with pytest.raises(AdbError):
            check_package(bad)
    assert (
        SAFE_TEXT_RE.match("tester@example.test")
        and not SAFE_TEXT_RE.match("a;b")
        and not SAFE_TEXT_RE.match("$(id)")
    )


# ----------------------------------------------------------------------------------------------- apk
BADGING = """package: name='com.autofix.bench.login.ref' versionCode='1' versionName='1.0.0' platformBuildVersionName='15' compileSdkVersion='35'
sdkVersion:'24'
targetSdkVersion:'35'
uses-permission: name='android.permission.INTERNET'
uses-permission: name='android.permission.CAMERA'
application-label:'Bench Login [REF]'
application-debuggable
launchable-activity: name='com.autofix.bench.login.ref.MainActivity'  label='' icon=''
native-code: 'arm64-v8a' 'x86_64'
"""


def test_parse_badging() -> None:
    b = parse_badging(BADGING)
    assert (
        b["package"] == "com.autofix.bench.login.ref"
        and b["version_name"] == "1.0.0"
        and b["min_sdk"] == "24"
        and b["target_sdk"] == "35"
    )
    assert (
        b["permissions"] == ["android.permission.INTERNET", "android.permission.CAMERA"]
        and b["debuggable"] is True
    )
    assert b["launch_activity"].endswith("MainActivity") and b["native_abis"] == ["arm64-v8a", "x86_64"]


def test_structure_check_rejects_bad_files(tmp_path: Path) -> None:
    ok = make_apk_zip(tmp_path / "ok.apk")
    _structure_check(ok, 10_000_000)
    with pytest.raises(ApkRejected, match="limit"):
        _structure_check(ok, 10)
    (tmp_path / "txt.apk").write_text("not a zip")
    with pytest.raises(ApkRejected, match="magic"):
        _structure_check(tmp_path / "txt.apk", 10_000_000)
    (tmp_path / "empty.apk").write_bytes(b"")
    with pytest.raises(ApkRejected, match="empty"):
        _structure_check(tmp_path / "empty.apk", 10_000_000)
    with pytest.raises(ApkRejected, match="AndroidManifest"):
        _structure_check(make_apk_zip(tmp_path / "nm.apk", manifest=False), 10_000_000)
    with pytest.raises(ApkRejected, match="classes.dex"):
        _structure_check(make_apk_zip(tmp_path / "nd.apk", dex=False), 10_000_000)
    with pytest.raises(ApkRejected, match="unsafe entry"):
        _structure_check(make_apk_zip(tmp_path / "zs.apk", extra={"../evil.txt": b"x"}), 10_000_000)
    with pytest.raises(ApkRejected, match="zip bomb"):
        _structure_check(
            make_apk_zip(tmp_path / "zb.apk", extra={"big.bin": b"\x00" * 60_000_000}), 100_000_000
        )


def _info(pkg: str = "com.autofix.bench.login.ref", sha: str = "a" * 64) -> ApkInfo:
    return ApkInfo(sha256=sha, size_bytes=1, package=pkg)


def test_authorization_rules() -> None:
    s = Settings(android_trusted_package_prefixes="com.autofix.bench.", android_trusted_apk_sha256="")
    assert "trusted prefix" in authorize_apk(_info(), attestation=True, settings=s)
    with pytest.raises(ApkNotAuthorized, match="attest"):
        authorize_apk(_info(), attestation=False, settings=s)
    with pytest.raises(ApkNotAuthorized, match="unknown APK"):
        authorize_apk(_info("com.random.app"), attestation=True, settings=s)
    s2 = Settings(android_trusted_package_prefixes="", android_trusted_apk_sha256="b" * 64)
    assert "allow-list" in authorize_apk(_info("com.random.app", "b" * 64), attestation=True, settings=s2)
    assert Settings().android_allow_public_uploads is False  # unknown public uploads disabled by default


def test_apk_store_is_private_and_hash_addressed(tmp_path: Path) -> None:
    st = ApkStore(tmp_path)
    apk = make_apk_zip(tmp_path / "a.apk")
    info = _info(sha=sha256_file(apk))
    st.put(apk, info)
    p, meta = st.get(info.sha256)  # type: ignore[misc]
    assert p.name == f"{info.sha256}.apk" and meta.package == info.package
    assert st.get("../../etc/passwd") is None and st.get("0" * 64) is None
    ws = st.workspace("job-1")
    assert ws.parent == tmp_path / "work" and ws.exists()
    st.cleanup(ws)
    assert not ws.exists()


# ----------------------------------------------------------------------------------------------- hierarchy / logcat
def test_hierarchy_parse_and_signature() -> None:
    dev = FakeLoginDevice()
    dev.launch(PKG)
    nodes = parse_hierarchy(dev.hierarchy_xml())
    ids = {n.testid for n in nodes}
    assert {"login-email", "login-submit", "login-forgot-link"} <= ids
    btn = next(n for n in nodes if n.testid == "login-submit")
    assert btn.clickable and btn.height == int(48 * DENSITY / 160)
    assert px_to_dp(btn.height, DENSITY) == pytest.approx(48, abs=0.5)
    sig1 = screen_signature(nodes)
    dev.email = "typed"  # typing must not change the screen identity
    assert screen_signature(parse_hierarchy(dev.hierarchy_xml())) == sig1


def test_logcat_crash_detection_is_package_scoped() -> None:
    lines = parse_logcat(
        CRASH_LOG
        + "12-05 10:00:02.000  99  99 E AndroidRuntime: FATAL EXCEPTION: main\n12-05 10:00:02.000  99  99 E AndroidRuntime: Process: com.other.app, PID: 99\n12-05 10:00:02.000  99  99 E AndroidRuntime: java.lang.RuntimeException: other\n"
    )
    ev = detect_events(lines, PKG)
    kinds = [e.kind for e in ev]
    assert kinds.count("fatal_exception") == 1 and "process_died" in kinds
    assert "Forgot screen exploded" in next(e.summary for e in ev if e.kind == "fatal_exception")
    anr = detect_events(
        parse_logcat(
            f"12-05 10:01:00.000   500   520 E ActivityManager: ANR in {PKG} (x/.Main)\n12-05 10:01:01.000  7  7 E ReactNativeJS: TypeError: undefined is not a function\n"
        ),
        PKG,
    )
    assert {e.kind for e in anr} == {"anr", "js_error"}


# ----------------------------------------------------------------------------------------------- A2
def test_hci_measures_touch_target_and_stays_objective() -> None:
    dev = FakeLoginDevice(small_button=True)
    dev.launch(PKG)
    issues = hci_mod.analyze_screen(
        parse_hierarchy(dev.hierarchy_xml()), DENSITY, "s1", package=PKG, screenshot=dev.screenshot()
    )
    small = [i for i in issues if i.wtype == "touch_target_small"]
    assert (
        len(small) == 1
        and small[0].classification == "measurable_defect"
        and small[0].measured["height_dp"] == pytest.approx(24, abs=1)
    )
    ok = FakeLoginDevice()
    ok.launch(PKG)
    clean = hci_mod.analyze_screen(
        parse_hierarchy(ok.hierarchy_xml()), DENSITY, "s1", package=PKG, screenshot=ok.screenshot()
    )
    assert not [i for i in clean if i.classification == "measurable_defect"]


def test_hci_contrast_measured_from_pixels() -> None:
    import io

    from PIL import Image, ImageDraw

    im = Image.new("RGB", (400, 100), (255, 255, 255))
    ImageDraw.Draw(im).rectangle((20, 40, 380, 60), fill=(255, 158, 158))  # pale red "text" block
    buf = io.BytesIO()
    im.save(buf, "PNG")
    c = hci_mod.region_contrast(buf.getvalue(), (10, 30, 390, 70))
    assert c is not None and 1.5 < c < 2.5
    assert hci_mod.contrast_ratio((0, 0, 0), (255, 255, 255)) == pytest.approx(21.0)


def test_hci_findings_separate_measurable_from_recommendations() -> None:
    issues = [
        hci_mod.HciIssue(
            "touch_target_small", "measurable_defect", Severity.MEDIUM, "t", "d", "x", "s", {}, "g"
        ),
        hci_mod.HciIssue(
            "dense_screen", "heuristic_recommendation", Severity.INFO, "t2", "d", "", "s", {}, "g"
        ),
        hci_mod.HciIssue("contrast_not_measured", "uncertain", Severity.INFO, "t3", "d", "", "s", {}, ""),
    ]
    fs = hci_mod.to_findings(issues, "scan", PKG, {"model": "m"}, {})
    assert len(fs) == 2 and fs[0].confidence > fs[1].confidence and fs[1].severity == Severity.INFO
    assert all(f.source_agent == AgentId.A2_HCI and f.category == FindingCategory.UX for f in fs)


# ----------------------------------------------------------------------------------------------- A4
def test_performance_parsers_and_measurement() -> None:
    assert perf_mod.parse_meminfo("   TOTAL PSS:   153600   TOTAL RSS: 2") == 150.0
    assert perf_mod.parse_meminfo("  TOTAL   204800   1   2   3\n") == 200.0
    assert (
        perf_mod.parse_gfxinfo("Total frames rendered: 120\nJanky frames: 6 (5.00%)\n50th percentile: 8ms\n")[
            "janky_percent"
        ]
        == 5.0
    )
    assert perf_mod.parse_gfxinfo("Total frames rendered: 0\nJanky frames: 0 (0.00%)") is None
    assert perf_mod.parse_cpuinfo(f"  12% 1234/{PKG}: 8.1% user + 3.9% kernel", PKG) == 12.0
    dev = FakeLoginDevice()
    dev.installed = True
    res = perf_mod.measure(dev, PKG, apk_size_bytes=5_000_000, runs=3, sleep=NOSLEEP)
    assert (
        res.status == "completed"
        and res.cold_start_ms.value == 700.0
        and res.runs == 3
        and res.peak_memory_pss_mb.value == 150.0
    )
    assert (
        res.variability["cold_start_ms"]["n"] == 3
        and res.device["model"] == "Simulated Phone"
        and res.limitations
    )
    assert perf_mod.to_findings(res, "scan") == []  # 700 ms is under the indicator limit


def test_performance_unavailable_metrics_are_never_faked() -> None:
    dev = FakeLoginDevice()
    dev.installed = False  # launch fails
    res = perf_mod.measure(dev, PKG, runs=2, sleep=NOSLEEP)
    assert (
        res.status == "failed"
        and not res.cold_start_ms.available
        and res.cold_start_ms.value is None
        and res.reason
    )


# ----------------------------------------------------------------------------------------------- A3
XMLTREE = """N: android=http://schemas.android.com/apk/res/android (line=2)
  E: manifest (line=2)
    A: android:versionCode(0x0101021b)=(type 0x10)0x1
    A: package="com.autofix.bench.login.ref" (Raw: "com.autofix.bench.login.ref")
    E: uses-permission (line=5)
      A: android:name(0x01010003)="android.permission.CAMERA" (Raw: "android.permission.CAMERA")
    E: application (line=7)
      A: android:debuggable(0x0101000f)=(type 0x12)0xffffffff
      A: android:allowBackup(0x01010280)=(type 0x12)0xffffffff
      A: android:usesCleartextTraffic(0x010104ec)=(type 0x12)0xffffffff
      E: activity (line=12)
        A: android:name(0x01010003)="com.x.MainActivity" (Raw: "com.x.MainActivity")
        A: android:exported(0x01010010)=(type 0x12)0xffffffff
        E: intent-filter (line=14)
          E: category (line=15)
            A: android:name(0x01010003)="android.intent.category.LAUNCHER" (Raw: "android.intent.category.LAUNCHER")
      E: receiver (line=20)
        A: android:name(0x01010003)="com.x.Receiver" (Raw: "com.x.Receiver")
        A: android:exported(0x01010010)=(type 0x12)0xffffffff
"""


def test_manifest_findings_are_potential_weaknesses() -> None:
    info = _info()
    info.permissions, info.target_sdk, info.signed = ["android.permission.CAMERA"], "30", True
    info.signature_schemes = ["v1"]
    fs = sec_mod.manifest_findings(sec_mod.parse_xmltree(XMLTREE), info)
    ids = {f.original_id for f in fs}
    assert {
        "manifest.debuggable",
        "manifest.allow_backup",
        "manifest.cleartext",
        "manifest.exported_receiver",
        "permission.dangerous",
        "manifest.old_target_sdk",
        "signature.v1_only",
    } <= ids
    assert "manifest.exported_activity" not in ids  # the launcher activity is exported by design
    assert all(f.classification == "potential_weakness" for f in fs)
    findings = sec_mod.to_findings(
        [sec_mod.MobileScanResult(scanner="autofix-manifest", status="completed", findings=fs)], "scan", PKG
    )
    assert all(
        f.source_agent == AgentId.A3_SECURITY
        and "not a confirmed exploit" in f.reproduction.environment["security"]["note"]
        for f in findings
    )


def test_mobsf_client_against_a_fake_server_and_normalisation() -> None:
    """The client follows MobSF's documented REST API; this uses a FAKE server (httpx MockTransport), not a real MobSF."""
    seen: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req.url.path)
        assert req.headers["Authorization"] == "key123"
        if req.url.path == "/api/v1/upload":
            return httpx.Response(200, json={"hash": "abc"})
        if req.url.path == "/api/v1/report_json":
            return httpx.Response(
                200,
                json={
                    "version": "4.x",
                    "manifest_analysis": {
                        "manifest_findings": [
                            {
                                "rule": "android_allow_backup",
                                "title": "Backup",
                                "severity": "warning",
                                "description": "d",
                                "name": "app",
                            },
                            {"rule": "ok", "title": "fine", "severity": "secure", "description": ""},
                        ]
                    },
                    "code_analysis": {
                        "findings": {
                            "android_logging": {
                                "metadata": {"description": "logs", "severity": "info", "cwe": "CWE-532"},
                                "files": {"a.java": "1"},
                            }
                        }
                    },
                },
            )
        return httpx.Response(200, json={})

    apk = Path(__file__)  # any file: the fake server does not read it
    res = sec_mod.MobsfClient("http://mobsf.local", "key123", transport=httpx.MockTransport(handler)).scan(
        apk
    )
    assert (
        seen[:3] == ["/api/v1/upload", "/api/v1/scan", "/api/v1/report_json"]
        and seen[-1] == "/api/v1/delete_scan"
    )
    assert (
        [f.original_id for f in res.findings] == ["android_allow_backup", "android_logging"]
        and res.findings[0].original_severity == "warning"
        and res.findings[1].cwe == "CWE-532"
    )


# ----------------------------------------------------------------------------------------------- A1
def _session(dev: FakeLoginDevice, tmp_path: Path, scan: str = "s") -> tuple[DeviceSession, EvidenceStore]:
    store = EvidenceStore(tmp_path / "ev")

    def rec(kind: str, data, meta) -> str:  # noqa: ANN001
        return store.add(scan, "dom" if kind == "ui_hierarchy" else kind, data, meta).evidence_id

    return DeviceSession(
        dev, PKG, rec, ExploreConfig(settle_seconds=0, max_steps=15, test_data=dict(LOGIN_OK)), NOSLEEP
    ), store


def test_explorer_navigates_collects_evidence_and_refuses_destructive_controls(tmp_path: Path) -> None:
    dev = FakeLoginDevice()
    dev.installed = True
    s, store = _session(dev, tmp_path)
    res = Explorer(s).run()
    assert len(res.screens) >= 2 and "login-forgot-link" in {t.target for t in res.trace if t.type == "tap"}
    assert any(t.type == "tap" and t.target == "login-submit" for t in res.trace)
    refused = [t for t in res.trace if t.result == "refused"]
    assert not any("home-logout" == t.target and t.result == "ok" for t in res.trace) and (
        refused or "home-logout" not in {t.target for t in res.trace if t.type == "tap"}
    )
    kinds = {e.kind for e in store.list("s")}
    assert {"dom", "screenshot", "log"} <= kinds and res.events == []


def test_explorer_detects_a_crash_from_logcat(tmp_path: Path) -> None:
    dev = FakeLoginDevice(crash_on_forgot=True)
    dev.installed = True
    s, _ = _session(dev, tmp_path)
    res = Explorer(s).run()
    assert res.stopped_because == "app_not_running" and any(e.kind == "fatal_exception" for e in res.events)
    fs = findings_from_result(res, "s", dev.info())
    crash = next(f for f in fs if "fatal exception" in f.title.lower())
    sig = crash.reproduction.environment["signature"]
    assert (
        sig["kind"] == "js_exception"
        and "Forgot screen exploded" in sig["message"]
        and sig["replay"][-1] == {"action": "tap", "target": "login-forgot-link"}
    )
    assert crash.validation_status.value == "unvalidated" and crash.source_agent == AgentId.A1_FUNCTIONAL


SCEN_OK = [
    {"action": "type", "target": "login-email", "value": "demo@autofix.test"},
    {"action": "type", "target": "login-password", "value": "Correct#123"},
    {"action": "tap", "target": "login-submit"},
    {"action": "expect_visible", "target": "home-title"},
]


def test_scenario_assertions_pass_and_fail(tmp_path: Path) -> None:
    ok = FakeLoginDevice()
    ok.installed = True
    s, _ = _session(ok, tmp_path)
    assert all(r["passed"] for r in run_scenario(s, SCEN_OK, scenario_id="S1"))
    bad = FakeLoginDevice(n01=True)
    bad.installed = True
    s2, _ = _session(bad, tmp_path, "s2")
    r = run_scenario(s2, SCEN_OK, scenario_id="S1")
    assert r[-1]["passed"] is False and r[-1]["observed"] == "absent"
    fs = findings_from_result(
        __import__("app.android.explorer", fromlist=["ExploreResult"]).ExploreResult(
            PKG, s2.trace, s2.screens, [], s2.evidence_ids, ""
        ),
        "s2",
        bad.info(),
        r,
        {"S1": SCEN_OK},
    )
    assert (
        fs[0].reproduction.environment["signature"]["kind"] == "assertion_failed"
        and fs[0].reproduction.environment["signature"]["replay"] == SCEN_OK
    )


# ----------------------------------------------------------------------------------------------- engine (+ A5 over the simulated device)
def _engine(
    tmp_path: Path, dev: FakeLoginDevice | None, settings: Settings | None = None
) -> tuple[AndroidScanEngine, str]:
    s = settings or Settings(
        android_data_dir=str(tmp_path / "android"),
        evidence_dir=str(tmp_path / "ev"),
        mobsf_url="",
        mobsf_api_key="",
    )  # hermetic: a MobSF configured in .env must not change these tests
    st = ApkStore(Path(s.android_data_dir))
    apk = make_apk_zip(tmp_path / "x.apk")
    info = _info(sha=sha256_file(apk))
    st.put(apk, info)

    def factory(allow_emulator: bool):  # noqa: ANN202
        if dev is None:
            raise DeviceUnavailable("no physical device attached (simulated)")
        return dev, dev.info()

    eng = AndroidScanEngine(
        s,
        apk_store=st,
        evidence=EvidenceStore(tmp_path / "ev"),
        tc=Toolchain(None, None, None),
        device_factory=factory,
        sleep=NOSLEEP,
    )
    return eng, info.sha256


def test_engine_without_a_device_runs_only_static_analysis_and_says_so(tmp_path: Path) -> None:
    eng, sha = _engine(tmp_path, None)
    rep = asyncio.run(eng.run(AndroidJob(apk_sha256=sha, attestation=True)))
    assert rep["status"] == "device_unavailable"
    assert (
        rep["agents"]["a1"]["status"] == "skipped"
        and rep["agents"]["a2"]["status"] == "skipped"
        and rep["agents"]["a5"]["status"] == "skipped"
    )
    assert rep["agents"]["a3_mobsf"]["status"] == "unavailable" and "device" not in rep


def test_engine_rejects_unauthorized_and_unknown_apks(tmp_path: Path) -> None:
    eng, sha = _engine(tmp_path, FakeLoginDevice())
    assert asyncio.run(eng.run(AndroidJob(apk_sha256=sha, attestation=False)))["status"] == "rejected"
    assert asyncio.run(eng.run(AndroidJob(apk_sha256="f" * 64, attestation=True)))["status"] == "rejected"


@pytest.mark.parametrize("fault", ["none", "n01", "crash"])
def test_engine_full_flow_on_the_simulated_device_with_aibv(tmp_path: Path, fault: str) -> None:
    """SIMULATED device: checks the wiring A1/A2/A4/A5 -> common schemas -> AIBV -> cleanup, not real-device behaviour."""
    dev = FakeLoginDevice(n01=fault == "n01", crash_on_forgot=fault == "crash", small_button=True)
    eng, sha = _engine(tmp_path, dev)
    job = AndroidJob(
        apk_sha256=sha,
        attestation=True,
        agents=["a1", "a2", "a4", "a5"],
        scenarios=[{"id": "LOGIN-S01", "steps": SCEN_OK}],
        test_data=dict(LOGIN_OK),
        explore_steps=12,
        perf_runs=2,
    )
    rep = asyncio.run(eng.run(job))
    assert rep["status"] == "completed" and rep["device"]["kind"] == "physical"
    assert rep["agents"]["a2"]["measurable_defects"] >= 1 and rep["agents"]["a4"]["status"] == "completed"
    by_agent = rep["summary"]["by_agent"]
    assert by_agent.get("a2_hci", 0) >= 1
    assert dev.cleaned and "uninstalled" in rep["cleanup"]
    if fault == "none":
        assert by_agent.get("a1_functional", 0) == 0 and rep["agents"]["a5"]["status"] == "skipped"
    else:
        a1 = [f for f in rep["findings"] if f["source_agent"] == "a1_functional"]
        assert a1, rep["agents"]["a1"]
        assert all(f["validation_status"] == "confirmed_bug" for f in a1), [
            (f["title"], f["validation_status"]) for f in a1
        ]
        assert rep["agents"]["a5"]["confirmed"] == len(a1) and {
            t for v in rep["validation"] for t in v["tests"]
        } >= {"independent_replay"}
    assert all(
        f["validation_status"] == "unvalidated"
        for f in rep["findings"]
        if f["source_agent"] in ("a2_hci", "a3_security", "a4_performance")
    )
    json.dumps(rep)  # the report is JSON-serialisable


# ----------------------------------------------------------------------------------------------- A5 tools: negative paths
def test_aibv_does_not_confirm_a_claim_that_does_not_reproduce(tmp_path: Path) -> None:
    from app.android.aibv_tools import AndroidRuntime, validate_android

    dev = FakeLoginDevice()  # the app is fine
    dev.installed = True
    store = EvidenceStore(tmp_path / "ev")
    claim = Finding(
        scan_id="s",
        title="Assertion failed (made-up agent mistake)",
        category=FindingCategory.FUNCTIONAL,
        source_agent=AgentId.A1_FUNCTIONAL,
        severity=Severity.MEDIUM,
        confidence=0.6,
        affected_resource="x",
        reproduction=ReproductionInfo(
            environment={
                "kind": "assertion_failed",
                "signature": {
                    "kind": "assertion_failed",
                    "scenario": "S1",
                    "assertion": "expect_visible",
                    "target": "home-title",
                    "replay": SCEN_OK,
                },
            }
        ),
    )
    rt = AndroidRuntime(
        dev,
        PKG,
        Path("x.apk"),
        lambda k, d, m: store.add("s", "log" if k == "log" else "dom", d, m).evidence_id,
        [],
        NOSLEEP,
        0,
    )
    out, results = asyncio.run(
        validate_android(
            [claim],
            {
                "action_history": [
                    {"type": "tap", "target": "login-submit", "result": "ok", "screen": "a", "page_url": "a"}
                ]
            },
            rt,
            store,
        )
    )
    assert out[0].validation_status.value != "confirmed_bug" and not out[0].repair_eligible
    assert results[0].decision.value in ("agent_mistake", "uncertain", "environment_failure")


# ----------------------------------------------------------------------------------------------- queue / API
def test_job_queue_one_job_at_a_time_cancel_and_expiry() -> None:
    now = {"t": 1000.0}
    q = AndroidJobQueue(clock=lambda: now["t"])
    a, b = q.submit({"x": 1}), q.submit({"x": 2})
    j = q.lease("w1")
    assert j and j.job_id == a.job_id and q.lease("w1") is None  # the single device is busy
    assert q.event(a.job_id, "other", {"phase": "x"}) is None  # only the lease holder may report
    assert q.event(a.job_id, "w1", {"phase": "install"}) is not None
    q.cancel(a.job_id)
    assert q.event(a.job_id, "w1", {"phase": "x"}).cancel_requested is True  # type: ignore[union-attr]
    assert q.complete(a.job_id, "w1", {"status": "cancelled"}) and q.get(a.job_id).status == "cancelled"  # type: ignore[union-attr]
    assert q.lease("w1").job_id == b.job_id  # type: ignore[union-attr]
    now["t"] += 120  # no heartbeat
    assert q.get(b.job_id).status == "timed_out"  # type: ignore[union-attr]
    c = q.submit({"x": 3})
    q.cancel(c.job_id)
    assert q.get(c.job_id).status == "cancelled" and q.lease("w1") is None  # type: ignore[union-attr]


def test_worker_endpoints_require_the_token_and_serve_only_the_lease_holder(tmp_path: Path) -> None:
    from fastapi.testclient import TestClient

    import app.workers.android_jobs as aj
    from app.config.settings import get_settings
    from app.main import create_app

    app_ = create_app()
    s = Settings(android_worker_token="tok", android_data_dir=str(tmp_path / "android"), api_key="")
    app_.dependency_overrides[get_settings] = lambda: s
    aj._queue = AndroidJobQueue()
    c = TestClient(app_)
    body = {"worker_id": "w1", "environment": {}, "device": {}}
    assert c.post("/api/android-worker/lease", json=body).status_code == 401
    assert (
        c.post("/api/android-worker/lease", json=body, headers={"Authorization": "Bearer nope"}).status_code
        == 401
    )
    h = {"Authorization": "Bearer tok"}
    assert c.post("/api/android-worker/lease", json=body, headers=h).status_code == 204
    st = ApkStore(Path(s.android_data_dir))
    apk = make_apk_zip(tmp_path / "a.apk")
    info = _info(sha=sha256_file(apk))
    st.put(apk, info)
    rec = aj.get_queue().submit({"apk_sha256": info.sha256, "attestation": True, "agents": ["a3"]})
    leased = c.post("/api/android-worker/lease", json=body, headers=h)
    assert leased.status_code == 200 and leased.json()["job"]["job_id"] == rec.job_id
    assert (
        c.get(
            f"/api/android-worker/jobs/{rec.job_id}/apk", params={"worker_id": "intruder"}, headers=h
        ).status_code
        == 403
    )
    dl = c.get(f"/api/android-worker/jobs/{rec.job_id}/apk", params={"worker_id": "w1"}, headers=h)
    assert dl.status_code == 200 and dl.content == apk.read_bytes()
    assert c.post(
        f"/api/android-worker/jobs/{rec.job_id}/events",
        json={"worker_id": "w1", "phase": "install"},
        headers=h,
    ).json() == {"cancel": False}
    assert (
        c.post(
            f"/api/android-worker/jobs/{rec.job_id}/result",
            json={"worker_id": "w1", "report": {"status": "completed"}},
            headers=h,
        ).status_code
        == 200
    )
    assert (
        c.post(
            f"/api/android-worker/jobs/{rec.job_id}/events", json={"worker_id": "w1", "phase": "x"}, headers=h
        ).status_code
        == 409
    )
    s.android_worker_token = ""
    assert c.post("/api/android-worker/lease", json=body, headers=h).status_code == 503


def test_user_api_validates_and_rejects_unknown_apks(tmp_path: Path) -> None:
    from fastapi.testclient import TestClient

    import app.workers.android_jobs as aj
    from app.config.settings import get_settings
    from app.main import create_app

    app_ = create_app()
    s = Settings(android_worker_token="tok", android_data_dir=str(tmp_path / "android"), api_key="")
    app_.dependency_overrides[get_settings] = lambda: s
    aj._queue = AndroidJobQueue()
    c = TestClient(app_)
    assert c.post("/api/android/scans", json={"apk_sha256": "1" * 64, "attestation": True}).status_code == 404
    assert c.post("/api/android/scans", json={"apk_sha256": "zz", "attestation": True}).status_code == 400
    assert (
        c.post(
            "/api/android/scans", json={"apk_sha256": "1" * 64, "attestation": True, "agents": ["a9"]}
        ).status_code
        == 400
    )
    r = c.post(
        "/api/android/apks",
        files={"file": ("x.apk", b"not an apk", "application/octet-stream")},
        data={"attestation": "true"},
    )
    assert r.status_code in (
        422,
        503,
    )  # rejected by validation (or no validation tool on this host); never stored
    assert not list((Path(s.android_data_dir) / "apks").glob("*.apk"))
    assert c.get("/api/android/status").json()["public_uploads_enabled"] is False
    bad_step = {
        "apk_sha256": "1" * 64,
        "attestation": True,
        "scenarios": [{"id": "S1", "steps": [{"action": "shell", "target": "rm -rf /"}]}],
    }
    assert c.post("/api/android/scans", json=bad_step).status_code == 422


# ----------------------------------------------------------------------------------------------- A6 / A7
def _expo_project(tmp_path: Path) -> Path:
    (tmp_path / "package.json").write_text(
        '{"dependencies": {"expo": "58.1.1", "react-native": "0.88.1"}}', encoding="utf-8"
    )
    (tmp_path / "app.json").write_text(
        '{"expo": {"name": "x", "android": {"package": "com.autofix.bench.login.ref"}}}', encoding="utf-8"
    )
    return tmp_path


def _sec_finding(rule: str, status: str = "unvalidated") -> Finding:
    return Finding(
        scan_id="s",
        title="t",
        category=FindingCategory.SECURITY,
        source_agent=AgentId.A3_SECURITY,
        severity=Severity.MEDIUM,
        confidence=0.9,
        affected_resource="x",
        reproduction=ReproductionInfo(environment={"security": {"rule": rule}}),
        validation_status=status,
    )  # type: ignore[arg-type]


def test_project_detection_and_limited_automatic_repair(tmp_path: Path) -> None:
    (tmp_path / "expo").mkdir()
    repo = _expo_project(tmp_path / "expo")
    assert detect_project(repo).kind == "expo_managed"
    (tmp_path / "native").mkdir()
    (tmp_path / "native" / "build.gradle").write_text("// gradle", encoding="utf-8")
    assert (
        not detect_project(tmp_path / "native").supported
        and detect_project(tmp_path / "native").kind == "native_android"
    )
    (tmp_path / "bare" / "android").mkdir(parents=True)
    (tmp_path / "bare" / "package.json").write_text(
        '{"dependencies": {"react-native": "0.88.1"}}', encoding="utf-8"
    )
    assert (
        detect_project(tmp_path / "bare").kind == "react_native_bare"
        and not detect_project(tmp_path / "bare").supported
    )


def test_app_json_patch_requires_approval_support_and_eligibility(tmp_path: Path) -> None:
    repo = tmp_path / "expo"
    repo.mkdir()
    _expo_project(repo)
    f = _sec_finding("manifest.allow_backup")
    with pytest.raises(RepairNotAllowed, match="approval"):
        patch_app_json(repo, f, developer_approved=False)
    with pytest.raises(RepairNotAllowed, match="no automatic patch"):
        patch_app_json(repo, _sec_finding("manifest.cleartext"), developer_approved=True)
    native = tmp_path / "n"
    native.mkdir()
    (native / "build.gradle").write_text("x", encoding="utf-8")
    with pytest.raises(RepairNotAllowed, match="native"):
        patch_app_json(native, f, developer_approved=True)
    out = patch_app_json(repo, f, developer_approved=True)
    assert (
        '+      "allowBackup": false' in out["diff"]
        and json.loads((repo / "app.json").read_text())["expo"]["android"]["allowBackup"] is False
    )
    assert suggest(f)["automatic_repair_possible"] is True and "allowBackup" in suggest(f)["suggestion"]


def test_verifier_rebuilds_installs_checks_and_cleans_but_refuses_expo_go(tmp_path: Path) -> None:
    dev = FakeLoginDevice()
    apk = make_apk_zip(tmp_path / "rebuilt.apk")
    built: list[Path] = []

    def build(p: Path) -> Path:
        built.append(p)
        return apk

    v = AndroidVerifier(
        dev,
        build,
        check_original=lambda: False,
        regression=lambda: [{"id": "R1", "passed": True}],
        package=PKG,
    )
    rep = v.verify(tmp_path)
    assert (
        rep.status == "verified_fixed"
        and rep.built
        and rep.installed
        and dev.install_count == 1
        and dev.cleaned
    )
    still = AndroidVerifier(
        FakeLoginDevice(), build, check_original=lambda: True, regression=lambda: [], package=PKG
    ).verify(tmp_path)
    assert still.status == "not_fixed"
    reg = AndroidVerifier(
        FakeLoginDevice(),
        build,
        check_original=lambda: False,
        regression=lambda: [{"id": "R1", "passed": False}],
        package=PKG,
    ).verify(tmp_path)
    assert reg.status == "regression" and reg.regressions
    assert (
        AndroidVerifier(
            FakeLoginDevice(),
            lambda p: (_ for _ in ()).throw(RuntimeError("gradle failed")),
            lambda: False,
            lambda: [],
            PKG,
        )
        .verify(tmp_path)
        .status
        == "build_failed"
    )
    with pytest.raises(RepairNotAllowed, match="Expo Go"):
        v.verify(tmp_path, expo_go=True)


# ----------------------------------------------------------------------------------------------- vendor quirks found on a real phone (OPPO ColorOS 13)
def test_ui_dump_falls_back_to_a_file_when_dev_tty_does_not_stream_the_xml() -> None:
    from app.android.adb import Adb

    xml = "<?xml version='1.0'?><hierarchy rotation=\"0\"><node/></hierarchy>"
    calls: list[list[str]] = []

    class FakeAdb(Adb):
        def __init__(self) -> None:  # noqa: D107
            pass

        def shell(self, command, timeout=30, check=True):  # noqa: ANN001, ANN201
            calls.append(command)
            if command[:3] == ["uiautomator", "dump", "/dev/tty"]:
                return "UI hierchary dumped to: /dev/tty"
            return xml if command[0] == "cat" else ""

    assert FakeAdb().ui_dump() == xml
    assert any(c[0] == "cat" for c in calls) and any(c[0] == "rm" for c in calls)


def test_performance_uses_waittime_when_the_device_reports_no_totaltime() -> None:
    from app.android import perf

    class Dev(FakeLoginDevice):
        def launch(self, package: str, activity: str = "") -> dict:  # type: ignore[override]  # noqa: ANN201
            return {"Status": "ok", "LaunchState": "UNKNOWN", "WaitTime": 3000.0}

    res = perf.measure(Dev(), PKG, runs=2, sleep=NOSLEEP, settle=0)
    assert "WaitTime" in res.reason
    assert "cold start run failed" not in res.reason


def test_hci_reports_landscape_as_not_tested_when_the_device_refuses_rotation(tmp_path: Path) -> None:
    from app.android.adb import AdbError

    class Dev(FakeLoginDevice):
        def rotate(self, landscape: bool) -> None:
            raise AdbError(
                "SecurityException: com.android.shell was not granted this permission: android.permission.WRITE_SETTINGS"
            )

    eng, sha = _engine(tmp_path, Dev())
    rep = asyncio.run(eng.run(AndroidJob(apk_sha256=sha, attestation=True, agents=["a2"])))
    assert rep["agents"]["a2"]["status"] == "completed"
    assert any("landscape not tested" in n for n in rep["agents"]["a2"]["not_tested"])


def test_wake_fails_loudly_when_the_phone_is_locked_and_passes_when_it_is_not() -> None:
    from app.android.adb import Adb, AdbError
    from app.android.device import AdbDevice

    state = {"locked": True}

    class FakeAdb(Adb):
        def __init__(self) -> None:  # noqa: D107
            self.serial = "fake"

        def shell(self, command, timeout=30, check=True):  # noqa: ANN001, ANN201
            if command[:2] == ["dumpsys", "window"]:
                return "isKeyguardShowing=true" if state["locked"] else "isKeyguardShowing=false"
            return ""

    dev = AdbDevice(FakeAdb())
    with pytest.raises(AdbError, match="locked"):
        dev.wake()
    state["locked"] = False
    dev.wake()
