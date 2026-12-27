"""Android scan engine: runs A3 (static), then, with a device, A1 / A2 / A4 on the installed APK and A5 over A1's findings; always cleans the device.

One physical device, one scan at a time (the worker enforces it). Without an attached, authorized device only the static analysis runs and every other
agent is reported as skipped with the reason: nothing is simulated here.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.android import hci as hci_mod
from app.android import perf as perf_mod
from app.android import security as sec_mod
from app.android.adb import Adb, AdbError
from app.android.aibv_tools import AndroidRuntime, validate_android
from app.android.apk import ApkNotAuthorized, ApkStore, authorize_apk
from app.android.device import AdbDevice, Device
from app.android.env import Toolchain, classify_device, locate, parse_adb_devices
from app.android.explorer import DeviceSession, ExploreConfig, Explorer, findings_from_result, run_scenario
from app.android.hierarchy import parse_hierarchy
from app.android.repair import suggest
from app.config.settings import Settings
from app.evidence.store import EvidenceStore
from app.schemas import Finding
from app.schemas.models import new_id

LIMITATIONS = [
    "one physical device and one Android build: findings are about that device",
    "exploration is bounded and safe (destructive-looking controls are refused): it does not cover every screen",
    "HCI results are objective measurements against published guidelines plus separate heuristic recommendations: no real-user data",
    "static security findings are potential weaknesses, not confirmed exploits",
    "A5 costs are uniform (Android test costs were never calibrated); AIBV formula and decision rules are unchanged",
]


class DeviceUnavailable(Exception):
    pass


@dataclass
class AndroidJob:
    apk_sha256: str
    attestation: bool
    job_id: str = field(default_factory=new_id)
    agents: list[str] = field(default_factory=lambda: ["a1", "a2", "a3", "a4", "a5"])
    scenarios: list[dict[str, Any]] = field(
        default_factory=list
    )  # [{"id": "LOGIN-S01", "steps": [{"action": "tap", "target": "..."}]}]
    test_data: dict[str, str] = field(default_factory=dict)
    explore_steps: int = 25
    explore_seconds: float = 180.0
    perf_runs: int = 3
    allow_emulator: bool = False  # development only; an emulator is always labelled as such in the report
    timeout_seconds: int = 900


def select_device(
    tc: Toolchain, serial: str = "", allow_emulator: bool = False
) -> tuple[Device, dict[str, str]]:
    import subprocess

    if not tc.adb:
        raise DeviceUnavailable("adb not installed")
    out = subprocess.run(
        [str(tc.adb), "devices", "-l"],
        env=tc.child_env(),
        capture_output=True,
        text=True,
        timeout=30,
        shell=False,
    ).stdout  # noqa: S603
    devs = parse_adb_devices(out)
    ready = [d for d in devs if d["state"] == "device"]
    if serial:
        ready = [d for d in ready if d["serial"] == serial]
    if any(d["state"] == "unauthorized" for d in devs) and not ready:
        raise DeviceUnavailable(
            "device is UNAUTHORIZED: accept the 'Allow USB debugging' prompt on the phone"
        )
    if not allow_emulator:
        ready = [d for d in ready if classify_device(d) == "physical"]
    if not ready:
        raise DeviceUnavailable(
            "no physical device attached (enable Developer options + USB debugging and connect by USB)"
        )
    if len(ready) > 1 and not serial:
        raise DeviceUnavailable(
            f"{len(ready)} devices attached: set ANDROID_DEVICE_SERIAL (one scan runs on one device at a time)"
        )
    dev = AdbDevice(Adb(tc, ready[0]["serial"]))
    return dev, dev.info()


class AndroidScanEngine:
    def __init__(
        self,
        settings: Settings | None = None,
        *,
        apk_store: ApkStore | None = None,
        evidence: EvidenceStore | None = None,
        tc: Toolchain | None = None,
        device_factory: Callable[[bool], tuple[Device, dict[str, str]]] | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.s = settings or Settings()
        self.tc = tc or locate(self.s)
        self.apks = apk_store or ApkStore(Path(self.s.android_data_dir))
        self.evidence = evidence or EvidenceStore(Path(self.s.evidence_dir))
        self.device_factory = device_factory or (
            lambda allow: select_device(self.tc, self.s.android_device_serial, allow)
        )
        self.sleep = sleep

    async def run(
        self,
        job: AndroidJob,
        is_cancelled: Callable[[], bool] = lambda: False,
        on_progress: Callable[[str, str, dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        t0 = time.monotonic()

        def prog(agent: str, state: str, **kw: Any) -> None:
            if on_progress is not None:
                try:
                    on_progress(agent, state, kw)
                except Exception:  # noqa: BLE001, S110 - progress reporting never breaks a scan
                    pass

        scan_id = job.job_id
        rep: dict[str, Any] = {
            "scan_id": scan_id,
            "platform": "android",
            "status": "running",
            "agents": {},
            "findings": [],
            "limitations": LIMITATIONS,
            "evidence_ids": [],
        }
        stored = self.apks.get(job.apk_sha256)
        if stored is None:
            return {**rep, "status": "rejected", "error": "unknown APK (upload and validate it first)"}
        apk_path, info = stored
        try:
            rep["authorization"] = authorize_apk(info, attestation=job.attestation, settings=self.s)
        except ApkNotAuthorized as exc:
            return {**rep, "status": "rejected", "error": exc.reason}
        rep["apk"] = info.to_dict()

        def record(kind: str, data: Any, meta: dict[str, Any]) -> str:
            ev = self.evidence.add(
                scan_id, "dom" if kind == "ui_hierarchy" else kind, data, {**meta, "label": kind}
            )
            rep["evidence_ids"].append(ev.evidence_id)
            return ev.evidence_id

        findings: list[Finding] = []
        dev: Device | None = None
        try:
            # ---- A3 static (needs no device)
            if "a3" in job.agents:
                prog("a3_security", "start")
                results = [sec_mod.scan_manifest(apk_path, info, self.tc)]
                if self.s.mobsf_url and self.s.mobsf_api_key:
                    try:
                        results.append(
                            sec_mod.MobsfClient(self.s.mobsf_url, self.s.mobsf_api_key).scan(apk_path)
                        )
                    except Exception as exc:  # noqa: BLE001
                        rep["agents"]["a3_mobsf"] = {
                            "status": "failed",
                            "reason": f"{type(exc).__name__}: {str(exc)[:160]}",
                        }
                else:
                    rep["agents"]["a3_mobsf"] = {
                        "status": "unavailable",
                        "reason": "MOBSF_URL / MOBSF_API_KEY not configured",
                    }
                sec = sec_mod.to_findings(
                    [r for r in results if r.status == "completed"], scan_id, info.package
                )
                findings += sec
                rep["agents"]["a3_manifest"] = {
                    "status": results[0].status,
                    "findings": len(sec),
                    "reason": results[0].reason,
                }
                prog("a3_security", "done", findings=len(sec))
            # ---- device
            try:
                dev, dinfo = self.device_factory(job.allow_emulator)
            except DeviceUnavailable as exc:
                for a in ("a1", "a2", "a4", "a5"):
                    if a in job.agents:
                        rep["agents"][a] = {"status": "skipped", "reason": str(exc)}
                return self._finish(rep, findings, "device_unavailable", t0, error=str(exc))
            rep["device"] = dinfo
            prog("device", "selected", model=dinfo.get("model", ""), android=dinfo.get("android_version", ""))
            if is_cancelled():
                return self._finish(rep, findings, "cancelled", t0)
            if getattr(dev, "wake", None) is not None:
                dev.wake()  # type: ignore[attr-defined]
            dev.uninstall(info.package)  # start from a known state
            dev.install(apk_path)
            cfg = ExploreConfig(
                max_steps=job.explore_steps, max_seconds=job.explore_seconds, test_data=job.test_data
            )
            session = DeviceSession(dev, info.package, record, cfg, self.sleep)
            explore = None
            a1_findings: list[Finding] = []
            if "a1" in job.agents:
                prog("a1_functional", "start")
                explore = Explorer(session, is_cancelled).run()
                assertions: list[dict[str, Any]] = []
                steps_by_id = {sc["id"]: sc["steps"] for sc in job.scenarios}
                for sc in job.scenarios:
                    if is_cancelled():
                        break
                    s2 = DeviceSession(dev, info.package, record, cfg, self.sleep)
                    assertions += run_scenario(s2, sc["steps"], scenario_id=sc["id"], clean=True)
                explore.assertions = assertions
                a1_findings = findings_from_result(explore, scan_id, dinfo, assertions, steps_by_id)
                findings += a1_findings
                rep["agents"]["a1"] = {
                    "status": "completed",
                    "screens": len(explore.screens),
                    "actions": len(explore.trace),
                    "stopped_because": explore.stopped_because,
                    "log_events": len(explore.events),
                    "assertions": len(assertions),
                    "assertions_failed": sum(1 for a in assertions if not a["passed"]),
                    "findings": len(a1_findings),
                }
                rep["action_history"] = [t.to_dict() for t in explore.trace]
                prog("a1_functional", "done", findings=len(a1_findings))
            if "a2" in job.agents and not is_cancelled():
                prog("a2_hci", "start")
                rep["agents"]["a2"] = self._hci(dev, info.package, scan_id, dinfo, session, record, findings)
                prog("a2_hci", "done", findings=rep["agents"]["a2"].get("findings", 0))
            if "a4" in job.agents and not is_cancelled():
                prog("a4_performance", "start")
                pres = perf_mod.measure(
                    dev,
                    info.package,
                    apk_size_bytes=info.size_bytes,
                    runs=job.perf_runs,
                    is_cancelled=is_cancelled,
                    sleep=self.sleep,
                )
                pf = perf_mod.to_findings(pres, scan_id)
                findings += pf
                rep["performance"] = pres.model_dump()
                rep["agents"]["a4"] = {"status": pres.status, "findings": len(pf), "reason": pres.reason}
                prog("a4_performance", "done", findings=len(pf))
            if "a5" in job.agents and a1_findings and explore is not None and not is_cancelled():
                prog("a5_validation", "start")
                runtime = AndroidRuntime(
                    dev,
                    info.package,
                    apk_path,
                    record,
                    [e.to_dict() for e in explore.events],
                    self.sleep,
                    cfg.settle_seconds,
                )
                validated, results5 = await validate_android(
                    a1_findings,
                    {**explore.report(), "action_history": [t.to_dict() for t in explore.trace]},
                    runtime,
                    self.evidence,
                )
                byid = {f.finding_id: f for f in validated}
                findings = [byid.get(f.finding_id, f) for f in findings]
                rep["validation"] = [
                    {
                        "finding_id": a.finding_id,
                        "decision": r.decision.value,
                        "evidence_level": r.evidence_level,
                        "stop_reason": r.stop_reason,
                        "tests": [s.selected for s in r.trace],
                    }
                    for a, r in zip(a1_findings, results5, strict=True)
                ]
                rep["agents"]["a5"] = {
                    "status": "completed",
                    "validated": len(validated),
                    "confirmed": sum(1 for r in results5 if r.decision.value == "confirmed_defect"),
                }
                prog("a5_validation", "done", findings=len(validated))
            elif "a5" in job.agents:
                rep["agents"]["a5"] = {
                    "status": "skipped",
                    "reason": "no A1 findings to validate"
                    if a1_findings == [] and explore is not None
                    else "A1 did not run",
                }
            return self._finish(rep, findings, "cancelled" if is_cancelled() else "completed", t0)
        except AdbError as exc:
            return self._finish(rep, findings, "failed", t0, error=f"adb/device error: {str(exc)[:300]}")
        finally:
            if dev is not None:
                try:
                    dev.cleanup(info.package)
                    rep["cleanup"] = "app stopped and uninstalled, port forwards removed, rotation restored"
                except Exception as exc:  # noqa: BLE001
                    rep["cleanup"] = f"cleanup incomplete: {type(exc).__name__}: {str(exc)[:120]}"

    # ------------------------------------------------------------------------------------------
    def _hci(
        self,
        dev: Device,
        package: str,
        scan_id: str,
        dinfo: dict[str, str],
        session: DeviceSession,
        record: Callable,
        findings: list[Finding],
    ) -> dict[str, Any]:
        density = dev.density()
        issues: list[hci_mod.HciIssue] = []
        evidence: dict[str, list[str]] = {}
        not_tested: list[str] = []
        try:
            session.launch(clean=False)
            for landscape in (False, True):
                try:
                    dev.rotate(landscape)
                except AdbError as exc:  # e.g. an OPPO/ColorOS phone refuses `settings put system` to the shell: that orientation is reported as not tested
                    if landscape:
                        not_tested.append(
                            f"landscape not tested: the device refused the rotation change ({str(exc)[:120]})"
                        )
                        continue
                    not_tested.append(
                        f"rotation control denied: portrait analysed in the device's current orientation ({str(exc)[:120]})"
                    )
                self.sleep(1.0)
                xml = dev.hierarchy_xml()
                nodes = parse_hierarchy(xml)
                png = None
                try:
                    png = dev.screenshot()
                except AdbError:
                    pass
                sig = session.observe(capture=False) and session.current_screen
                ids = [record("ui_hierarchy", xml, {"orientation": "landscape" if landscape else "portrait"})]
                if png:
                    ids.append(
                        record("screenshot", png, {"orientation": "landscape" if landscape else "portrait"})
                    )
                evidence[str(sig)] = ids
                issues += hci_mod.analyze_screen(
                    nodes, density, str(sig), package=package, screenshot=png, landscape=landscape
                )
            if not not_tested:
                dev.rotate(False)
        except AdbError as exc:
            return {"status": "failed", "reason": str(exc)[:200]}
        for (
            sid,
            sc,
        ) in session.screens.items():  # screens seen by the explorer: analyse their stored hierarchy as well
            try:
                xml_path = self.evidence.path_for(scan_id, sc["evidence"][0])
                if xml_path:
                    issues += hci_mod.analyze_screen(
                        parse_hierarchy(xml_path.read_text(encoding="utf-8")), density, sid, package=package
                    )
                    evidence.setdefault(sid, sc["evidence"])
            except (OSError, ValueError):
                pass
        issues = hci_mod.dedupe(issues)
        fs = hci_mod.to_findings(issues, scan_id, package, dinfo, evidence)
        findings += fs
        return {
            "status": "completed",
            "measurable_defects": sum(1 for i in issues if i.classification == "measurable_defect"),
            "heuristic_recommendations": sum(
                1 for i in issues if i.classification == "heuristic_recommendation"
            ),
            "uncertain": sum(1 for i in issues if i.classification == "uncertain"),
            "findings": len(fs),
            **({"not_tested": not_tested} if not_tested else {}),
        }

    def _finish(
        self, rep: dict[str, Any], findings: list[Finding], status: str, t0: float, error: str = ""
    ) -> dict[str, Any]:
        rep["status"] = status
        if error:
            rep["error"] = error
        rep["findings"] = [f.model_dump(mode="json") for f in findings]
        rep["repair_suggestions"] = [suggest(f) for f in findings]
        rep["summary"] = {
            "findings": len(findings),
            "by_agent": {
                a: sum(1 for f in findings if f.source_agent.value == a)
                for a in sorted({f.source_agent.value for f in findings})
            },
            "confirmed_by_aibv": sum(1 for f in findings if f.validation_status.value == "confirmed_bug"),
            "seconds": round(time.monotonic() - t0, 1),
        }
        return rep
