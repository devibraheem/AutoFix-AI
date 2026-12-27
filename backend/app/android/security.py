"""A3 for Android: static APK analysis.

Two sources, both reported with their own names and kept apart:
* `autofix-manifest`: deterministic checks on the APK's binary manifest (read with aapt2 from the SDK build-tools). Every result is a *configuration observation*
  (`potential_weakness`): whether it is exploitable depends on the app and its environment. Nothing here is a confirmed exploit.
* `mobsf`: the MobSF REST API (v1), when `MOBSF_URL` + `MOBSF_API_KEY` are configured. Original rule ids, severities and descriptions are preserved.
  The client follows MobSF's documented API; it has been exercised only against a local fake server unless a real MobSF was available (see docs/android-worker.md).
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from app.android.apk import ApkInfo
from app.android.env import Toolchain
from app.appsec.mobsf import MobileFinding, MobileScanResult
from app.schemas import AgentId, Finding, FindingCategory, ReproductionInfo, Severity

DANGEROUS = {
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.READ_CONTACTS",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_CALL_LOG",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
}


@dataclass
class ManifestNode:
    tag: str
    attrs: dict[str, str] = field(default_factory=dict)
    children: list[ManifestNode] = field(default_factory=list)


def parse_xmltree(text: str) -> ManifestNode:
    """Parses `aapt2 dump xmltree --file AndroidManifest.xml` into a tree (attribute names without the `android:` prefix)."""
    root = ManifestNode("root")
    stack: list[tuple[int, ManifestNode]] = [(-1, root)]
    for line in text.splitlines():
        m = re.match(r"^(\s*)([EA]): (.*)$", line)
        if not m:
            continue
        indent, kind, rest = len(m[1]), m[2], m[3]
        if kind == "E":
            node = ManifestNode(rest.split(" ")[0])
            while stack and stack[-1][0] >= indent:
                stack.pop()
            stack[-1][1].children.append(node)
            stack.append((indent, node))
        else:
            am = re.match(r"(?:android:)?([\w.:-]+)(?:\(0x[0-9a-f]+\))?=(.*)$", rest)
            if am and stack:
                val = am[2]
                if val.startswith("(type 0x12)"):
                    val = "true" if val.endswith("0xffffffff") else "false"
                elif val.startswith("(type 0x10)"):
                    val = val.split(")", 1)[1]
                else:
                    sm = re.match(r'"([^"]*)"', val)
                    val = sm.group(1) if sm else val
                stack[-1][1].attrs[am[1]] = val
    return root


def _find(n: ManifestNode, tag: str) -> list[ManifestNode]:
    out = [c for c in n.children if c.tag == tag]
    for c in n.children:
        out += _find(c, tag)
    return out


def manifest_findings(tree: ManifestNode, info: ApkInfo) -> list[MobileFinding]:
    out: list[MobileFinding] = []

    def add(
        rid: str,
        title: str,
        sev: str,
        severity: Severity,
        comp: str,
        ev: str,
        cwe: str | None = None,
        conf: float = 0.9,
    ) -> None:
        out.append(
            MobileFinding(
                scanner="autofix-manifest",
                original_id=rid,
                title=title,
                original_severity=sev,
                severity=severity,
                confidence=conf,
                affected_component=comp,
                evidence=ev,
                cwe=cwe,
            )
        )

    apps = _find(tree, "application")
    app = apps[0] if apps else ManifestNode("application")
    if info.debuggable or app.attrs.get("debuggable") == "true":
        add(
            "manifest.debuggable",
            "Application is debuggable",
            "high",
            Severity.HIGH,
            "application",
            "android:debuggable=true",
            "CWE-489",
        )
    if app.attrs.get("allowBackup", "true") == "true":
        add(
            "manifest.allow_backup",
            "Application data can be backed up with adb (allowBackup)",
            "medium",
            Severity.MEDIUM,
            "application",
            "android:allowBackup="
            + app.attrs.get("allowBackup", "true (default when the attribute is absent)"),
            "CWE-921",
        )
    if app.attrs.get("usesCleartextTraffic") == "true":
        add(
            "manifest.cleartext",
            "Cleartext HTTP traffic is allowed",
            "medium",
            Severity.MEDIUM,
            "application",
            "android:usesCleartextTraffic=true",
            "CWE-319",
        )
    for tag in ("activity", "service", "receiver", "provider"):
        for c in _find(app, tag):
            filt = any(ch.tag == "intent-filter" for ch in c.children)
            exported = c.attrs.get("exported")
            if exported == "true" and not c.attrs.get("permission"):
                is_launcher = any(
                    any(
                        a.attrs.get("name") == "android.intent.category.LAUNCHER"
                        for a in _find(ch, "category")
                    )
                    for ch in c.children
                    if ch.tag == "intent-filter"
                )
                if not is_launcher:
                    add(
                        f"manifest.exported_{tag}",
                        f"Exported {tag} without a permission: {c.attrs.get('name', '?')}",
                        "medium",
                        Severity.MEDIUM,
                        c.attrs.get("name", tag),
                        f"android:exported=true, no android:permission ({'has intent-filter' if filt else 'no intent-filter'})",
                        "CWE-926",
                        0.7,
                    )
    for p in info.permissions:
        if p in DANGEROUS:
            add(
                "permission.dangerous",
                f"Requests a dangerous permission: {p.split('.')[-1]}",
                "info",
                Severity.INFO,
                p,
                p,
                None,
                0.9,
            )
    try:
        if info.target_sdk and int(info.target_sdk) < 33:
            add(
                "manifest.old_target_sdk",
                f"targetSdkVersion {info.target_sdk} is below 33",
                "low",
                Severity.LOW,
                "manifest",
                f"targetSdkVersion={info.target_sdk}",
                "CWE-1104",
                0.8,
            )
    except ValueError:
        pass
    if info.signed is False:
        add(
            "signature.invalid",
            "APK signature does not verify",
            "high",
            Severity.HIGH,
            "APK",
            "apksigner verify failed",
            "CWE-347",
        )
    if "CN=Android Debug" in info.signer_dn:
        add(
            "signature.debug_certificate",
            "APK is signed with the Android debug certificate",
            "medium",
            Severity.MEDIUM,
            "APK",
            f"signer: {info.signer_dn}",
            "CWE-321",
            0.9,
        )
    if info.signature_schemes and not any(s in info.signature_schemes for s in ("v2", "v3", "v4")):
        add(
            "signature.v1_only",
            "APK is signed with the legacy v1 scheme only",
            "medium",
            Severity.MEDIUM,
            "APK",
            f"schemes: {info.signature_schemes}",
            "CWE-347",
            0.8,
        )
    return out


def scan_manifest(apk: Path, info: ApkInfo, tc: Toolchain) -> MobileScanResult:
    if not tc.aapt2:
        return MobileScanResult(
            scanner="autofix-manifest", status="unavailable", reason="aapt2 (SDK build-tools) not installed"
        )
    r = subprocess.run(
        [str(tc.aapt2), "dump", "xmltree", "--file", "AndroidManifest.xml", str(apk)],
        capture_output=True,
        text=True,
        timeout=60,
        env=tc.child_env(),
        shell=False,
    )  # noqa: S603
    if r.returncode != 0:
        return MobileScanResult(
            scanner="autofix-manifest", status="failed", reason=(r.stderr or r.stdout)[:200]
        )
    return MobileScanResult(
        scanner="autofix-manifest",
        scanner_version="aapt2 build-tools",
        status="completed",
        findings=manifest_findings(parse_xmltree(r.stdout), info),
    )


# ------------------------------------------------------------------------------------------------ MobSF
_SEV = {
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
    "warning": Severity.MEDIUM,
    "medium": Severity.MEDIUM,
    "info": Severity.INFO,
    "good": Severity.INFO,
    "secure": Severity.INFO,
    "low": Severity.LOW,
}


def normalize_mobsf(report: dict[str, Any]) -> list[MobileFinding]:
    """MobSF report_json -> MobileFinding. Rule ids, severities and descriptions are preserved; 'secure/good/info' entries are skipped."""
    out: list[MobileFinding] = []
    for f in (report.get("manifest_analysis") or {}).get("manifest_findings", []) or []:
        sev = str(f.get("severity", "info")).lower()
        if sev in ("secure", "good"):
            continue
        out.append(
            MobileFinding(
                scanner="mobsf",
                original_id=str(f.get("rule", "manifest")),
                title=str(f.get("title") or f.get("rule"))[:200],
                original_severity=sev,
                severity=_SEV.get(sev, Severity.INFO),
                confidence=0.6,
                affected_component=str(f.get("name") or f.get("component") or "manifest")[:200],
                evidence=str(f.get("description", ""))[:400],
            )
        )
    code = (report.get("code_analysis") or {}).get("findings") or (report.get("code_analysis") or {})
    if isinstance(code, dict):
        for rid, v in code.items():
            if not isinstance(v, dict) or "metadata" not in v:
                continue
            md = v["metadata"]
            sev = str(md.get("severity", "info")).lower()
            if sev in ("secure", "good"):
                continue
            files = list((v.get("files") or {}).keys())[:3]
            out.append(
                MobileFinding(
                    scanner="mobsf",
                    original_id=str(rid),
                    title=str(md.get("description") or rid)[:200],
                    original_severity=sev,
                    severity=_SEV.get(sev, Severity.INFO),
                    confidence=0.5,
                    affected_component=", ".join(files) or "code",
                    evidence=str(md.get("description", ""))[:400],
                    cwe=str(md.get("cwe") or "") or None,
                )
            )
    return out


class MobsfClient:
    """MobSF REST API v1 (documented): upload -> scan -> report_json -> delete_scan."""

    def __init__(self, base_url: str, api_key: str, transport: httpx.BaseTransport | None = None) -> None:
        self.base = base_url.rstrip("/")
        self.h = {"Authorization": api_key}
        self.client = httpx.Client(
            timeout=1500, transport=transport
        )  # a first MobSF scan of a React Native app (jadx + Hermes decompile) takes ~6 minutes

    def scan(self, apk: Path) -> MobileScanResult:
        with apk.open("rb") as fh:
            up = self.client.post(
                f"{self.base}/api/v1/upload",
                headers=self.h,
                files={"file": (apk.name, fh, "application/octet-stream")},
            )
        up.raise_for_status()
        h = up.json()["hash"]
        self.client.post(f"{self.base}/api/v1/scan", headers=self.h, data={"hash": h}).raise_for_status()
        rep = self.client.post(f"{self.base}/api/v1/report_json", headers=self.h, data={"hash": h})
        rep.raise_for_status()
        try:
            self.client.post(f"{self.base}/api/v1/delete_scan", headers=self.h, data={"hash": h})
        except httpx.HTTPError:
            pass
        report = rep.json()
        return MobileScanResult(
            scanner="mobsf",
            scanner_version=str(report.get("version") or ""),
            status="completed",
            findings=normalize_mobsf(report),
        )


def to_findings(
    results: list[MobileScanResult], scan_id: str, package: str, device: dict[str, str] | None = None
) -> list[Finding]:
    out: list[Finding] = []
    for res in results:
        for f in res.findings:
            if f.severity == Severity.INFO and f.original_id == "permission.dangerous":
                sev, conf = Severity.INFO, f.confidence
            else:
                sev, conf = f.severity, f.confidence
            out.append(
                Finding(
                    scan_id=scan_id,
                    title=f.title,
                    description=f"{f.scanner} rule {f.original_id}: {f.evidence}"[:600],
                    category=FindingCategory.SECURITY,
                    source_agent=AgentId.A3_SECURITY,
                    severity=sev,
                    confidence=conf,
                    affected_resource=f"{package}:{f.affected_component}",
                    reproduction=ReproductionInfo(
                        steps=[f"Static analysis of the APK ({f.scanner})"],
                        expected="no potential weakness in the configuration",
                        actual=f.evidence[:200],
                        environment={
                            "platform": "android",
                            "security": {
                                "scanner": f.scanner,
                                "rule": f.original_id,
                                "original_severity": f.original_severity,
                                "classification": f.classification,
                                "cwe": f.cwe,
                                "note": "static observation: a potential weakness, not a confirmed exploit",
                            },
                        },
                    ),
                )
            )
    return out
