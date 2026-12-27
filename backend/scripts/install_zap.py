"""Install OWASP ZAP and a Java 17 JRE into <repo>/tools (portable, no system changes, no admin rights).

  python scripts/install_zap.py

Downloads are verified against SHA-256 values published by the vendors (Eclipse Temurin / the ZAP GitHub release page). If a file's hash does
not match, it is NOT extracted. Existing, verified downloads are reused. The `tools/` directory is git-ignored.
Linux/macOS: use the matching Temurin archive and set ZAP_JAVA/ZAP_HOME instead (see docs/security-agent.md); this script targets Windows x64.
"""

from __future__ import annotations

import hashlib
import sys
import zipfile
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"
ASSETS = [
    {
        "name": "Temurin 17 JRE (Windows x64)",
        "url": "https://github.com/adoptium/temurin17-binaries/releases/download/jdk-17.0.21.1%2B2/OpenJDK17U-jre_x64_windows_hotspot_17.0.21.1_2.zip",
        "sha256": "739d8f2fd286dc2736d55cc8c9260980baefd275ad48cda242335bb0f08e0795",  # Adoptium API checksum
        "file": "jre17.zip", "dest": "jre",
    },
    {
        "name": "OWASP ZAP 2.17.1 (cross-platform)",
        "url": "https://github.com/zaproxy/zaproxy/releases/download/v2.17.1/ZAP_2.17.1_Crossplatform.zip",
        "sha256": "128968bed4afebc7bc4d6170d34d31927f69e2b52913b164450c8567eef7100e",  # digest shown on the GitHub release page
        "file": "zap.zip", "dest": "zap",
    },
]


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    dl = TOOLS / "dl"
    dl.mkdir(parents=True, exist_ok=True)
    for a in ASSETS:
        target = dl / a["file"]
        if target.exists() and sha256(target) == a["sha256"]:
            print(f"[ok] {a['name']}: verified download present")
        else:
            print(f"[..] downloading {a['name']} ...")
            with httpx.stream("GET", a["url"], follow_redirects=True, timeout=120) as r, target.open("wb") as fh:
                r.raise_for_status()
                for chunk in r.iter_bytes(1 << 20):
                    fh.write(chunk)
            if sha256(target) != a["sha256"]:
                target.unlink(missing_ok=True)
                print(f"[FAIL] checksum mismatch for {a['name']}; file removed, nothing extracted", file=sys.stderr)
                return 1
            print(f"[ok] {a['name']}: checksum verified")
        dest = TOOLS / a["dest"]
        if any(dest.glob("*")):
            print(f"[ok] {dest} already extracted")
            continue
        dest.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(target) as z:
            for m in z.infolist():  # refuse path traversal in the archive
                out = (dest / m.filename).resolve()
                if dest.resolve() not in out.parents and out != dest.resolve():
                    print(f"[FAIL] unsafe path in archive: {m.filename}", file=sys.stderr)
                    return 1
            z.extractall(dest)
        print(f"[ok] extracted to {dest}")
    print("done. Check with: GET /api/security/scanners or `python scripts/run_security_demo.py --profile secure`")
    return 0


if __name__ == "__main__":
    sys.exit(main())
