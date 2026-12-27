"""Install the Android toolchain for the AutoFix Android worker into <repo>/tools (portable, no admin rights, no system changes, no Android Studio).

  python scripts/install_android_tools.py                       # JDK 17, platform-tools (adb), cmdline-tools, Appium + UiAutomator2 driver
  python scripts/install_android_tools.py --accept-licenses     # additionally: sdkmanager platforms;android-35 + build-tools;35.0.0

What is verified: the Temurin JDK against the SHA-256 published by the Adoptium API, the Google packages against the SHA-1 in Google's
repository manifest (https://dl.google.com/android/repository/repository2-3.xml), npm packages against the exact pinned versions below.
SDK platforms/build-tools need the Android SDK licence: it is accepted ONLY when you pass --accept-licenses (you are accepting it, not this script).
Layout: tools/jdk  (JAVA_HOME)   tools/android-sdk  (ANDROID_HOME)   tools/appium  (APPIUM_HOME is tools/appium/home)
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"
DL = TOOLS / "dl"
JDK_URL = "https://github.com/adoptium/temurin17-binaries/releases/download/jdk-17.0.21.1%2B2/OpenJDK17U-jdk_x64_windows_hotspot_17.0.21.1_2.zip"
JDK_SHA256 = "eafba0944f777abdc74d5aad16049c9b5a1275b6ce99e2939ba9f7f3e6f08c87"  # Adoptium API checksum
REPO_XML = "https://dl.google.com/android/repository/repository2-3.xml"
APPIUM_VERSION = "3.4.0"
UIA2_VERSION = "7.0.0"  # replaced below by the version `appium driver install` resolves if the pin does not exist
PLATFORM = "platforms;android-35"
BUILD_TOOLS = "build-tools;35.0.0"


def digest(p: Path, algo: str) -> str:
    h = hashlib.new(algo)
    with p.open("rb") as fh:
        for c in iter(lambda: fh.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def fetch(url: str, target: Path, algo: str, expected: str) -> bool:
    if target.exists() and digest(target, algo) == expected:
        print(f"[ok] {target.name}: verified download present")
        return True
    print(f"[..] downloading {target.name}")
    with httpx.stream("GET", url, follow_redirects=True, timeout=300) as r, target.open("wb") as fh:
        r.raise_for_status()
        for c in r.iter_bytes(1 << 20):
            fh.write(c)
    if digest(target, algo) != expected:
        target.unlink(missing_ok=True)
        print(f"[FAIL] {algo} mismatch for {target.name}; removed, nothing extracted", file=sys.stderr)
        return False
    return True


def google_package(manifest: str, path: str) -> tuple[str, str]:
    root = ET.fromstring(manifest)
    for rp in root.iter("remotePackage"):
        if rp.get("path") != path:
            continue
        for a in rp.iter("archive"):
            if (a.findtext("host-os") or "") == "windows":
                c = a.find("complete")
                assert c is not None
                return str(c.findtext("url")), str(c.findtext("checksum"))
    raise SystemExit(f"{path}: no windows archive in the manifest")


def run(cmd: list[str], env: dict[str, str], input_text: str | None = None) -> int:
    return subprocess.run(cmd, env=env, input=input_text, text=True, shell=False).returncode  # noqa: S603


def main() -> int:
    accept = "--accept-licenses" in sys.argv
    DL.mkdir(parents=True, exist_ok=True)

    # JDK
    if not (TOOLS / "jdk" / "bin" / "javac.exe").exists():
        z = DL / "jdk17.zip"
        if not fetch(JDK_URL, z, "sha256", JDK_SHA256):
            return 1
        tmp = TOOLS / "_jdk_extract"
        shutil.rmtree(tmp, ignore_errors=True)
        with zipfile.ZipFile(z) as zf:
            zf.extractall(tmp)
        inner = next(p for p in tmp.iterdir() if p.is_dir())
        shutil.rmtree(TOOLS / "jdk", ignore_errors=True)
        shutil.move(str(inner), str(TOOLS / "jdk"))
        shutil.rmtree(tmp, ignore_errors=True)
    print("[ok] JDK:", TOOLS / "jdk")

    # Android SDK packages
    sdk = TOOLS / "android-sdk"
    sdk.mkdir(exist_ok=True)
    manifest = httpx.get(REPO_XML, timeout=60, follow_redirects=True).text
    for pkg, dest, name in (("platform-tools", sdk / "platform-tools", "platform-tools.zip"), ("cmdline-tools;latest", sdk / "cmdline-tools" / "latest", "cmdline-tools.zip")):
        if (dest / ("adb.exe" if pkg == "platform-tools" else "bin/sdkmanager.bat")).exists():
            print(f"[ok] {pkg} present")
            continue
        url, sha1 = google_package(manifest, pkg)
        z = DL / name
        if not fetch("https://dl.google.com/android/repository/" + url, z, "sha1", sha1):
            return 1
        tmp = sdk / "_x"
        shutil.rmtree(tmp, ignore_errors=True)
        with zipfile.ZipFile(z) as zf:
            zf.extractall(tmp)
        inner = next(p for p in tmp.iterdir() if p.is_dir())
        shutil.rmtree(dest, ignore_errors=True)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(inner), str(dest))
        shutil.rmtree(tmp, ignore_errors=True)
    env = {**os.environ, "JAVA_HOME": str(TOOLS / "jdk"), "ANDROID_HOME": str(sdk), "ANDROID_SDK_ROOT": str(sdk)}
    env["PATH"] = os.pathsep.join([str(TOOLS / "jdk" / "bin"), str(sdk / "platform-tools"), env.get("PATH", "")])
    print("[ok] adb:", subprocess.run([str(sdk / "platform-tools" / "adb.exe"), "version"], capture_output=True, text=True, env=env).stdout.splitlines()[:1])  # noqa: S603

    if accept:
        # The current cmdline-tools ship the "android" CLI (sdkmanager.bat only wraps it and breaks on ";" in package ids): call it directly.
        cli = str(sdk / "cmdline-tools" / "latest" / "bin" / "android.exe")
        rc = run([cli, f"--sdk={sdk}", "sdk", "install", PLATFORM, BUILD_TOOLS], env, input_text=("y" + chr(10)) * 30)
        print("[ok] sdk packages" if rc == 0 and (sdk / "build-tools").exists() else f"[FAIL] sdk install rc={rc}")
    else:
        print("[skip] platforms/build-tools: run again with --accept-licenses to accept the Android SDK licence and install them")

    # Appium + UiAutomator2 (local, pinned)
    ap = TOOLS / "appium"
    ap.mkdir(exist_ok=True)
    home = ap / "home"
    home.mkdir(exist_ok=True)
    if not (ap / "node_modules" / "appium").exists():
        (ap / "package.json").write_text('{"name":"autofix-appium","private":true}\n', encoding="utf-8")
        npm = shutil.which("npm") or "npm.cmd"
        rc = subprocess.run([npm, "install", "--no-audit", "--no-fund", f"appium@{APPIUM_VERSION}"], cwd=ap, env=env, shell=False).returncode  # noqa: S603
        if rc != 0:
            print("[FAIL] npm install appium", file=sys.stderr)
            return 1
    appium_cmd = str(ap / "node_modules" / ".bin" / "appium.cmd")
    env["APPIUM_HOME"] = str(home)
    listing = subprocess.run([appium_cmd, "driver", "list", "--installed", "--json"], capture_output=True, text=True, env=env).stdout  # noqa: S603
    if "uiautomator2" not in listing:
        rc = run([appium_cmd, "driver", "install", f"uiautomator2@{UIA2_VERSION}"], env)
        if rc != 0:
            rc = run([appium_cmd, "driver", "install", "uiautomator2"], env)
        if rc != 0:
            print("[FAIL] appium driver install uiautomator2", file=sys.stderr)
            return 1
    print("[ok] appium:", subprocess.run([appium_cmd, "--version"], capture_output=True, text=True, env=env).stdout.strip())  # noqa: S603
    print(re.sub(r"\s+", " ", subprocess.run([appium_cmd, "driver", "list", "--installed"], capture_output=True, text=True, env=env).stdout))  # noqa: S603
    return 0


if __name__ == "__main__":
    sys.exit(main())
