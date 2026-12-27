"""Restricted Lighthouse worker.

One real Lighthouse CLI run (Node) per call, in its own child process tree with:
* a private throw-away Chrome profile (deleted afterwards), headless Chrome, no extensions;
* ALL browser traffic forced through the caller's scope-restricted egress proxy (`--proxy-server` + `<-loopback>` so even loopback targets use it):
  the audit can only reach the approved origin and the SSRF rules still apply;
* a hard wall-clock timeout and cancellation that kill the whole process tree (node + Chrome);
* a minimal environment (no secrets are passed to the child).
Lighthouse's own simulated throttling (Lantern, default Moto G Power mobile profile / desktop preset) is used; the actual profile is READ BACK from the
report (`configSettings`), never assumed. Chrome comes from CHROME_PATH / settings / the Playwright Chromium already used by the other agents.
"""

from __future__ import annotations

import asyncio
import contextlib
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.config.settings import Settings

REPO_ROOT = Path(__file__).resolve().parents[3]
# audits that are huge (screenshots, treemaps, traces) and not needed as evidence
HEAVY_AUDITS = {
    "screenshot-thumbnails",
    "final-screenshot",
    "full-page-screenshot",
    "script-treemap-data",
    "main-thread-tasks",
    "diagnostics",
    "metrics",
    "network-rtt",
    "network-server-latency",
    "largest-contentful-paint-element",
    "layout-shifts",
}


class LighthouseUnavailable(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class LighthouseRunError(Exception):
    """The run did not produce usable metrics (timeout, crash, Lighthouse runtime error). `code` is Lighthouse's own error code when known."""

    def __init__(self, reason: str, code: str = "RUN_FAILED") -> None:
        super().__init__(reason)
        self.reason, self.code = reason, code


@dataclass(frozen=True)
class LighthouseTool:
    node: str
    cli: str
    chrome: str
    version: str


def _find_chrome(settings: Settings) -> str | None:
    for cand in (settings.chrome_path, os.environ.get("CHROME_PATH", "")):
        if cand and Path(cand).exists():
            return cand
    roots = [
        os.environ.get("PLAYWRIGHT_BROWSERS_PATH", ""),
        str(Path.home() / "AppData" / "Local" / "ms-playwright"),
        str(Path.home() / ".cache" / "ms-playwright"),
        str(Path.home() / "Library" / "Caches" / "ms-playwright"),
    ]
    for root in roots:
        if not root:
            continue
        for pattern in (
            "chromium-*/chrome-win64/chrome.exe",
            "chromium-*/chrome-win/chrome.exe",
            "chromium-*/chrome-linux/chrome",
            "chromium-*/chrome-mac/Chromium.app/Contents/MacOS/Chromium",
        ):
            found = sorted(glob.glob(str(Path(root) / pattern)), reverse=True)
            if found:
                return found[0]
    return shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chrome")


def locate(settings: Settings) -> LighthouseTool:
    base = Path(settings.lighthouse_dir) if settings.lighthouse_dir else REPO_ROOT / "tools" / "lighthouse"
    cli = base / "node_modules" / "lighthouse" / "cli" / "index.js"
    if not cli.exists():
        raise LighthouseUnavailable(
            "Lighthouse is not installed (run scripts/install_lighthouse.py or set LIGHTHOUSE_DIR; see docs/performance-agent.md)"
        )
    node = settings.node_path or shutil.which("node") or ""
    if not node:
        raise LighthouseUnavailable("Node.js is required to run Lighthouse and was not found (set NODE_PATH)")
    chrome = _find_chrome(settings)
    if not chrome:
        raise LighthouseUnavailable(
            "no Chrome/Chromium found for Lighthouse (set CHROME_PATH or run `playwright install chromium`)"
        )
    try:
        version = json.loads((cli.parents[1] / "package.json").read_text(encoding="utf-8")).get("version", "")
    except (OSError, ValueError):
        version = ""
    return LighthouseTool(node=node, cli=str(cli), chrome=chrome, version=version)


def _kill_tree(proc: subprocess.Popen) -> None:
    with contextlib.suppress(Exception):
        if sys.platform == "win32":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, timeout=15, check=False
            )
        else:
            import signal

            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    with contextlib.suppress(Exception):
        proc.wait(timeout=10)


def _kill_stragglers(marker: str) -> None:
    """Belt and braces after an abnormal exit: any process still carrying this run's private profile directory in its command line (e.g. Chrome helpers
    that outlived the tree kill) is terminated. Never matches other runs (the marker is unique per run) or this process."""
    with contextlib.suppress(Exception):
        if sys.platform == "win32":
            script = (
                f"$m = '{marker}'; Get-CimInstance Win32_Process | Where-Object {{ $_.CommandLine -like ('*' + $m + '*') -and $_.ProcessId -ne $PID }} | "
                "ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
            )
            subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True,
                timeout=20,
                check=False,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        else:
            subprocess.run(["pkill", "-9", "-f", marker], capture_output=True, timeout=10, check=False)


def reduce_report(raw: dict[str, Any]) -> dict[str, Any]:
    """Drop screenshots/traces/translations: the numbers and audit details stay, the evidence file stays small."""
    out = {
        k: v
        for k, v in raw.items()
        if k not in ("fullPageScreenshot", "i18n", "categoryGroups", "stackPacks", "entities")
    }
    out["audits"] = {k: v for k, v in raw.get("audits", {}).items() if k not in HEAVY_AUDITS}
    return out


async def run_lighthouse(
    tool: LighthouseTool,
    url: str,
    *,
    form_factor: str,
    proxy_port: int,
    timeout: float,
    is_cancelled: Callable[[], bool] = lambda: False,
) -> dict[str, Any]:
    """One real Lighthouse run. Returns the parsed JSON report or raises LighthouseRunError."""
    tmp = Path(tempfile.mkdtemp(prefix="autofix-lh-"))
    out = tmp / "report.json"
    flags = [
        "--headless=new",
        f"--proxy-server=http://127.0.0.1:{proxy_port}",
        "--proxy-bypass-list=<-loopback>",
        f"--user-data-dir={tmp / 'profile'}",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-extensions",
        "--disable-background-networking",
        "--disable-sync",
        "--metrics-recording-only",
        "--disable-component-update",
        "--disable-domain-reliability",
        "--no-pings",
        "--disable-features=OptimizationHints,MediaRouter,Translate",
    ]
    cmd = [
        tool.node,
        tool.cli,
        url,
        "--output=json",
        f"--output-path={out}",
        "--only-categories=performance",
        "--throttling-method=simulate",
        "--quiet",
        "--max-wait-for-load=45000",
        f"--chrome-flags={' '.join(flags)}",
    ]
    if form_factor == "desktop":
        cmd.append("--preset=desktop")
    else:
        cmd.append("--form-factor=mobile")
    env = {
        k: v
        for k, v in os.environ.items()
        if k.upper()
        in {"SYSTEMROOT", "TEMP", "TMP", "PATH", "USERPROFILE", "HOME", "LANG", "LOCALAPPDATA", "APPDATA"}
    }
    env["CHROME_PATH"] = tool.chrome
    kw: dict[str, Any] = {}
    if sys.platform == "win32":
        kw["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
    else:
        kw["start_new_session"] = True
    log = tmp / "lighthouse.log"
    started = time.monotonic()
    try:
        with open(log, "wb") as lf:
            proc = subprocess.Popen(
                cmd, stdout=lf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env, **kw
            )
            reason: str | None = None
            while proc.poll() is None:
                if is_cancelled():
                    reason = "cancelled"
                elif time.monotonic() - started > timeout:
                    reason = "timeout"
                if reason:
                    _kill_tree(proc)
                    break
                await asyncio.sleep(0.25)
        if reason:
            _kill_stragglers(tmp.name)
        if reason == "timeout":
            raise LighthouseRunError(
                f"Lighthouse run exceeded {int(timeout)}s and was killed (process tree terminated)", "TIMEOUT"
            )
        if reason == "cancelled":
            raise LighthouseRunError("cancelled", "CANCELLED")
        # chrome-launcher may leave Chrome behind if node exited abnormally: make sure nothing survives
        if proc.returncode != 0:
            _kill_tree(proc)
            _kill_stragglers(tmp.name)
        tail = log.read_bytes()[-500:].decode("utf-8", "replace").strip() if log.exists() else ""
        if not out.exists():
            raise LighthouseRunError(f"Lighthouse produced no report (exit {proc.returncode}): {tail}"[:400])
        try:
            data = json.loads(out.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise LighthouseRunError(f"Lighthouse report is not valid JSON: {exc}") from exc
        rt = data.get("runtimeError")
        if rt and rt.get("code") not in (None, "NO_ERROR"):
            raise LighthouseRunError(
                f"Lighthouse runtime error {rt.get('code')}: {str(rt.get('message', ''))[:200]}",
                str(rt.get("code")),
            )
        data["_wall_seconds"] = round(time.monotonic() - started, 1)
        return data
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
