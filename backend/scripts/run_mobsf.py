"""Start the local MobSF (static analysis for the Android agent A3) on 127.0.0.1:8010. MobSF itself is installed under tools/ (git-ignored):
  tools/mobsf          MobSF v4.6.9 source (git clone --branch v4.6.9)
  tools/mobsf-venv     Python 3.12 virtualenv with its dependencies (poetry install --only main)
  tools/mobsf-api-key.txt   the REST API key this script passes to MobSF (the same value is MOBSF_API_KEY in the root .env)
Bound to loopback only; its default web login (mobsf/mobsf) must never be exposed. A first scan of a React Native APK takes ~6 minutes.
  python scripts/run_mobsf.py
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"


def main() -> int:
    mobsf, venv, keyfile = TOOLS / "mobsf", TOOLS / "mobsf-venv", TOOLS / "mobsf-api-key.txt"
    if not (mobsf.exists() and venv.exists() and keyfile.exists()):
        print("MobSF is not installed under tools/ (see the docstring of this script / docs/android-worker.md)")
        return 2
    env = {**os.environ, "MOBSF_API_KEY": keyfile.read_text().strip(), "JAVA_HOME": str(TOOLS / "jdk"), "VIRTUAL_ENV": str(venv)}
    env["PATH"] = os.pathsep.join([str(TOOLS / "jdk" / "bin"), str(venv / "Scripts"), env.get("PATH", "")])
    port = os.environ.get("MOBSF_PORT", "8010")
    print(f"MobSF on http://127.0.0.1:{port} (loopback only). Ctrl+C stops it.")
    cmd = [str(venv / "Scripts" / "python.exe"), "-m", "poetry", "run", "waitress-serve", f"--listen=127.0.0.1:{port}", "--threads=10", "--channel-timeout=3600", "mobsf.MobSF.wsgi:application"]
    return subprocess.call(cmd, cwd=str(mobsf), env=env)  # noqa: S603


if __name__ == "__main__":
    sys.exit(main())
