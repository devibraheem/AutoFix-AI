"""APK validation, authorization and private storage.

Validation (structure, size, identity) never executes the APK. Authorization decides whether the APK may run on the dedicated test phone:
only trusted package prefixes or explicitly allow-listed SHA-256 digests, plus the caller's attestation of testing authorization.
Unknown public uploads stay disabled (`android_allow_public_uploads` is False and this phase provides no isolation that would justify enabling it).
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import tempfile
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

from app.android.adb import PACKAGE_RE
from app.android.env import Toolchain
from app.config.settings import Settings

MAX_ENTRIES = 20000
MAX_UNCOMPRESSED_MB = 1500
MAX_RATIO = 200  # uncompressed/compressed total; real APKs are far below this


class ApkRejected(Exception):
    """The file is not a usable APK (kind: format | size | identity | tool)."""

    def __init__(self, reason: str, kind: str = "format") -> None:
        super().__init__(reason)
        self.reason, self.kind = reason, kind


class ApkNotAuthorized(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class ApkInfo:
    sha256: str
    size_bytes: int
    package: str
    version_name: str = ""
    version_code: str = ""
    min_sdk: str = ""
    target_sdk: str = ""
    label: str = ""
    launch_activity: str = ""
    permissions: list[str] = field(default_factory=list)
    debuggable: bool = False
    native_abis: list[str] = field(default_factory=list)
    signed: bool | None = None
    signer_sha256: str = ""
    signer_dn: str = ""
    signature_schemes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for c in iter(lambda: fh.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def parse_badging(text: str) -> dict:
    """Parses `aapt2 dump badging` output."""
    out: dict = {"permissions": [], "native_abis": [], "debuggable": False}
    for line in text.splitlines():
        if line.startswith("package:"):
            for k, key in (
                ("name", "package"),
                ("versionCode", "version_code"),
                ("versionName", "version_name"),
            ):
                m = re.search(rf"{k}='([^']*)'", line)
                if m:
                    out[key] = m.group(1)
        elif line.startswith(("sdkVersion:", "minSdkVersion:")):
            out["min_sdk"] = line.split("'")[1]
        elif line.startswith("targetSdkVersion:"):
            out["target_sdk"] = line.split("'")[1]
        elif line.startswith("uses-permission:") or line.startswith("uses-permission-sdk-23:"):
            m = re.search(r"name='([^']+)'", line)
            if m and m.group(1) not in out["permissions"]:
                out["permissions"].append(m.group(1))
        elif line.startswith("application-label:") and "label" not in out:
            out["label"] = line.split("'")[1] if "'" in line else ""
        elif line.startswith("launchable-activity:") and "launch_activity" not in out:
            m = re.search(r"name='([^']+)'", line)
            if m:
                out["launch_activity"] = m.group(1)
        elif line.startswith("native-code:"):
            out["native_abis"] = re.findall(r"'([^']+)'", line)
        elif "application-debuggable" in line:
            out["debuggable"] = True
    return out


def _structure_check(path: Path, max_bytes: int) -> None:
    size = path.stat().st_size
    if size == 0:
        raise ApkRejected("empty file", "size")
    if size > max_bytes:
        raise ApkRejected(f"file is {size / 1e6:.1f} MB, the limit is {max_bytes / 1e6:.0f} MB", "size")
    with path.open("rb") as fh:
        if fh.read(4) != b"PK\x03\x04":
            raise ApkRejected("not a ZIP/APK file (bad magic bytes)")
    try:
        with zipfile.ZipFile(path) as z:
            infos = z.infolist()
            names = {i.filename for i in infos}
            if len(infos) > MAX_ENTRIES:
                raise ApkRejected(f"too many entries ({len(infos)})")
            for n in names:
                if n.startswith(("/", "\\")) or ".." in Path(n).parts or ":" in n.split("/")[0]:
                    raise ApkRejected(f"unsafe entry name: {n[:80]!r}")
            total = sum(i.file_size for i in infos)
            comp = sum(i.compress_size for i in infos) or 1
            if total > MAX_UNCOMPRESSED_MB * 1024 * 1024 or total / comp > MAX_RATIO:
                raise ApkRejected("uncompressed size / compression ratio looks like a zip bomb", "size")
            if "AndroidManifest.xml" not in names:
                raise ApkRejected("AndroidManifest.xml missing: not an APK")
            if not any(re.fullmatch(r"classes\d*\.dex", n) for n in names):
                raise ApkRejected("no classes.dex: not an installable APK")
            if z.testzip() is not None:
                raise ApkRejected("corrupt ZIP entry (CRC mismatch)")
    except zipfile.BadZipFile as exc:
        raise ApkRejected(f"corrupt ZIP: {exc}") from exc


def validate_apk(path: Path, tc: Toolchain, settings: Settings | None = None) -> ApkInfo:
    """Validates format/size/identity without executing anything. Needs aapt2 (build-tools) for the identity."""
    s = settings or Settings()
    _structure_check(path, s.android_max_apk_mb * 1024 * 1024)
    if not tc.aapt2:
        raise ApkRejected("aapt2 (SDK build-tools) not installed: APK identity cannot be read", "tool")
    r = subprocess.run(
        [str(tc.aapt2), "dump", "badging", str(path)],
        capture_output=True,
        text=True,
        timeout=60,
        env=tc.child_env(),
        shell=False,
    )  # noqa: S603
    if r.returncode != 0 or "package:" not in r.stdout:
        raise ApkRejected(f"aapt2 could not read the manifest: {(r.stderr or r.stdout)[:200]}", "identity")
    b = parse_badging(r.stdout)
    pkg = b.get("package", "")
    if not PACKAGE_RE.match(pkg):
        raise ApkRejected(f"invalid package name {pkg!r}", "identity")
    info = ApkInfo(
        sha256=sha256_file(path),
        size_bytes=path.stat().st_size,
        **{k: v for k, v in b.items() if k in ApkInfo.__dataclass_fields__},
    )
    if tc.apksigner:
        v = subprocess.run(
            [str(tc.apksigner), "verify", "--print-certs", "-v", str(path)],
            capture_output=True,
            text=True,
            timeout=90,
            env=tc.child_env(),
            shell=False,
        )  # noqa: S603
        info.signed = v.returncode == 0
        m = re.search(r"(?:Signer #1|V\d Signer): certificate SHA-256 digest: ([0-9a-f]+)", v.stdout)
        info.signer_sha256 = m.group(1) if m else ""
        d = re.search(r"(?:Signer #1|V\d Signer): certificate DN: (.+)", v.stdout)
        info.signer_dn = d.group(1).strip() if d else ""
        info.signature_schemes = [
            f"v{n}" for n in re.findall(r"Verified using v(\d)(?:\.\d)? scheme[^\n]*: true", v.stdout)
        ]
    return info


def authorize_apk(info: ApkInfo, *, attestation: bool, settings: Settings | None = None) -> str:
    """Returns the reason the APK may run. Raises ApkNotAuthorized otherwise."""
    s = settings or Settings()
    if not attestation:
        raise ApkNotAuthorized("the caller must attest that they are authorized to test this application")
    if info.sha256 in s.android_trusted_hashes:
        return "SHA-256 is on the operator allow-list"
    if any(info.package.startswith(p) for p in s.android_trusted_prefixes):
        return f"package matches the trusted prefix list ({info.package})"
    if s.android_allow_public_uploads:  # pragma: no cover - never enabled by default
        return "public uploads enabled by the operator"
    raise ApkNotAuthorized(
        "unknown APK: public/unknown uploads are disabled (add its package prefix or SHA-256 to the operator allow-list for an APK you own)"
    )


class ApkStore:
    """Private storage: <root>/apks/<sha256>.apk (+ .json), per-job temporary workspaces under <root>/work/<job>."""

    def __init__(self, root: Path | str) -> None:
        self.root = Path(root)
        (self.root / "apks").mkdir(parents=True, exist_ok=True)
        (self.root / "work").mkdir(parents=True, exist_ok=True)

    def put(self, src: Path, info: ApkInfo) -> Path:
        dst = self.root / "apks" / f"{info.sha256}.apk"
        if not dst.exists():
            shutil.copyfile(src, dst)
        (self.root / "apks" / f"{info.sha256}.json").write_text(
            json.dumps(info.to_dict(), indent=2), encoding="utf-8"
        )
        return dst

    def get(self, sha256: str) -> tuple[Path, ApkInfo] | None:
        if not re.fullmatch(r"[0-9a-f]{64}", sha256):
            return None
        p, meta = self.root / "apks" / f"{sha256}.apk", self.root / "apks" / f"{sha256}.json"
        if not p.exists() or not meta.exists():
            return None
        return p, ApkInfo(**json.loads(meta.read_text(encoding="utf-8")))

    def workspace(self, job_id: str) -> Path:
        d = Path(
            tempfile.mkdtemp(
                prefix=f"job-{re.sub(r'[^A-Za-z0-9]', '', job_id)[:16]}-", dir=self.root / "work"
            )
        )
        return d

    @staticmethod
    def cleanup(ws: Path) -> None:
        shutil.rmtree(ws, ignore_errors=True)
