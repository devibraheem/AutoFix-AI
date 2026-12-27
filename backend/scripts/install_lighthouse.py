"""Install Google Lighthouse (pinned) into <repo>/tools/lighthouse (local npm install, lifecycle scripts disabled, nothing global).

  python scripts/install_lighthouse.py

Needs Node.js >= 22.19 and npm. Chrome is NOT downloaded here: Lighthouse uses the Playwright Chromium that the other agents already use
(`python -m playwright install chromium`), or CHROME_PATH / CHROME_PATH setting. npm verifies package integrity against the registry's SHA-512 values;
the version is pinned exactly. The `tools/` directory is git-ignored.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

VERSION = "13.7.0"
ROOT = Path(__file__).resolve().parents[2]
DEST = ROOT / "tools" / "lighthouse"


def main() -> int:
    node, npm = shutil.which("node"), shutil.which("npm")
    if not node or not npm:
        print("[FAIL] Node.js and npm are required", file=sys.stderr)
        return 1
    ver = subprocess.run([node, "--version"], capture_output=True, text=True, check=False).stdout.strip()
    print(f"node {ver}")
    DEST.mkdir(parents=True, exist_ok=True)
    pkg = DEST / "package.json"
    if not pkg.exists():
        pkg.write_text(json.dumps({"name": "autofix-lighthouse-tool", "private": True, "version": "1.0.0"}), encoding="utf-8")
    cli = DEST / "node_modules" / "lighthouse" / "cli" / "index.js"
    if cli.exists() and json.loads((cli.parents[1] / "package.json").read_text(encoding="utf-8")).get("version") == VERSION:
        print(f"[ok] Lighthouse {VERSION} already installed")
    else:
        r = subprocess.run([npm, "install", f"lighthouse@{VERSION}", "--save-exact", "--ignore-scripts", "--no-audit", "--no-fund"], cwd=DEST, check=False)
        if r.returncode != 0:
            print("[FAIL] npm install failed", file=sys.stderr)
            return 1
    out = subprocess.run([node, str(cli), "--version"], capture_output=True, text=True, check=False).stdout.strip()
    print(f"[ok] lighthouse {out}")
    print("Chrome: install Playwright's Chromium (`python -m playwright install chromium`) or set CHROME_PATH. Check: GET /api/performance/tools")
    return 0


if __name__ == "__main__":
    sys.exit(main())
