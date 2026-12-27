"""OWASP ZAP integration (passive scanning only).

Isolation model
* ZAP runs as a child process in daemon mode, bound to 127.0.0.1 on a random port, protected by a random per-run API key
  (sent in a header, never in a URL), with a private throw-away home directory that is deleted afterwards. The ZAP API is never
  exposed on another interface and this module never forwards it.
* ZAP is silenced (`-silent`, no telemetry, no update/marketplace calls) and its only outgoing connection path is the
  ScopedEgressProxy (outgoing proxy), so even a ZAP-originated request can only reach approved scan-scope hosts.
* `ZapClient` exposes an ALLOWLIST of passive-safe API calls. Active scan, spider, fuzzer, script and session-hijacking APIs are not
  reachable through it, so no code path in A3 can start an attack.
* Resource limits: JVM heap cap (-Xmx), below-normal process priority, hard wall-clock timeout owned by the engine, kill of the whole
  process tree on stop/cancel. (No cgroup/CPU quota: documented limitation of a plain child process.)
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx

from app.config.settings import Settings

REPO_ROOT = Path(__file__).resolve().parents[3]

# (component, kind, name): the ONLY ZAP API calls A3 can make
ALLOWED_API: frozenset[tuple[str, str, str]] = frozenset(
    {
        ("core", "view", "version"),
        ("core", "view", "alerts"),
        ("core", "view", "numberOfMessages"),
        ("core", "action", "newSession"),
        ("core", "action", "shutdown"),
        ("pscan", "view", "recordsToScan"),
        ("pscan", "view", "scanners"),
        ("pscan", "action", "enableAllScanners"),
        ("pscan", "action", "disableScanners"),
        ("pscan", "action", "setScanOnlyInScope"),
        ("context", "action", "newContext"),
        ("context", "action", "includeInContext"),
        ("context", "action", "setContextInScope"),
        ("network", "action", "setHttpProxy"),
        ("network", "action", "setHttpProxyEnabled"),
        ("network", "view", "getHttpProxy"),
        ("network", "view", "isHttpProxyEnabled"),
        ("network", "view", "getConnectionTimeout"),
    }
)
# passive rules that are not about the target's configuration or that make A3 look outward: disabled in the daemon
DISABLED_PSCAN_RULES = "10116"  # "ZAP is out of date" (talks about ZAP, not the target)


class ZapUnavailable(Exception):
    """ZAP/Java is not installed or could not be started. `reason` is safe to show."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class ZapApiForbidden(Exception):
    pass


def locate_zap(settings: Settings) -> tuple[Path, Path]:
    """Return (zap jar, java executable) or raise ZapUnavailable."""
    jar: Path | None = None
    home = Path(settings.zap_home) if settings.zap_home else None
    candidates = [home] if home else sorted((REPO_ROOT / "tools" / "zap").glob("ZAP_*"), reverse=True)
    for c in candidates:
        if c and c.is_dir():
            found = sorted(c.glob("zap-*.jar"))
            if found:
                jar = found[0]
                break
    if jar is None:
        raise ZapUnavailable(
            "OWASP ZAP is not installed (set ZAP_HOME or place ZAP under tools/zap; see docs/security-agent.md)"
        )
    java: Path | None = Path(settings.zap_java) if settings.zap_java else None
    if java is None:
        exe = "java.exe" if os.name == "nt" else "java"
        local = sorted((REPO_ROOT / "tools" / "jre").glob(f"*/bin/{exe}"), reverse=True)
        java = local[0] if local else (Path(p) if (p := shutil.which("java")) else None)
    if java is None or not java.exists():
        raise ZapUnavailable(
            "Java 17+ is required to run ZAP and was not found (set ZAP_JAVA or place a JRE under tools/jre)"
        )
    return jar, java


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class ZapClient:
    def __init__(self, port: int, key: str) -> None:
        self.base = f"http://127.0.0.1:{port}"
        self._http = httpx.AsyncClient(trust_env=False, timeout=30.0, headers={"X-ZAP-API-Key": key})

    async def call(self, component: str, kind: str, name: str, **params: Any) -> dict[str, Any]:
        if (component, kind, name) not in ALLOWED_API:
            raise ZapApiForbidden(
                f"ZAP API call {component}/{kind}/{name} is not allowed (passive scanning only)"
            )
        r = await self._http.get(
            f"{self.base}/JSON/{component}/{kind}/{name}/", params={k: str(v) for k, v in params.items()}
        )
        r.raise_for_status()
        data = r.json()
        if isinstance(data, dict) and "code" in data and "message" in data:
            raise RuntimeError(f"ZAP API error {data['code']}: {data['message']}"[:200])
        return data

    async def aclose(self) -> None:
        await self._http.aclose()


class ZapInstance:
    """Async context manager owning one ZAP daemon for one scan."""

    def __init__(
        self,
        settings: Settings,
        *,
        egress_port: int,
        scope_regex: str,
        is_cancelled: Callable[[], bool] = lambda: False,
    ) -> None:
        self.s, self.egress_port, self.scope_regex, self.is_cancelled = (
            settings,
            egress_port,
            scope_regex,
            is_cancelled,
        )
        self.port = 0
        self.key = secrets.token_urlsafe(24)
        self.client: ZapClient | None = None
        self.version = ""
        self._proc: subprocess.Popen | None = None
        self._home: Path | None = None
        self._log: Path | None = None
        self.ready_seconds = 0.0

    async def __aenter__(self) -> ZapInstance:
        await self.start()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.stop()

    @property
    def proxy_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def start(self) -> None:
        jar, java = locate_zap(self.s)
        self.port = _free_port()
        self._home = Path(tempfile.mkdtemp(prefix="autofix-zap-"))
        self._log = self._home / "zap-stdout.log"
        cmd = [
            str(java),
            f"-Xmx{int(self.s.zap_max_heap_mb)}m",
            "-jar",
            str(jar),
            "-daemon",
            "-host",
            "127.0.0.1",
            "-port",
            str(self.port),
            "-dir",
            str(self._home / "home"),
            "-silent",
            "-notel",
            "-nostdout",
            "-config",
            f"api.key={self.key}",
            "-config",
            "api.addrs.addr(0).name=127.0.0.1",
            "-config",
            "api.addrs.addr(0).regex=false",
            "-config",
            "api.disablekey=false",
            "-config",
            "database.recoverylog=false",
        ]
        flags = 0
        kwargs: dict[str, Any] = {}
        if os.name == "nt":
            flags = (
                subprocess.CREATE_NEW_PROCESS_GROUP
                | subprocess.CREATE_NO_WINDOW
                | subprocess.BELOW_NORMAL_PRIORITY_CLASS
            )
        else:
            kwargs["start_new_session"] = True
        env = {
            k: v
            for k, v in os.environ.items()
            if k.upper() in {"SYSTEMROOT", "TEMP", "TMP", "PATH", "USERPROFILE", "HOME", "LANG"}
        }
        with open(self._log, "wb") as logf:
            self._proc = subprocess.Popen(
                cmd,
                stdout=logf,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                env=env,
                creationflags=flags,
                **kwargs,
            )
        self.client = ZapClient(self.port, self.key)
        t0 = time.monotonic()
        deadline = t0 + self.s.zap_startup_timeout_seconds
        while True:
            if self._proc.poll() is not None:
                raise ZapUnavailable(
                    f"ZAP exited during start (exit {self._proc.returncode}): {self._log_tail()}"
                )
            if self.is_cancelled():
                raise ZapUnavailable("cancelled while ZAP was starting")
            try:
                self.version = str((await self.client.call("core", "view", "version")).get("version", ""))
                break
            except (httpx.HTTPError, RuntimeError):
                pass
            if time.monotonic() > deadline:
                raise ZapUnavailable(f"ZAP did not become ready within {self.s.zap_startup_timeout_seconds}s")
            await asyncio.sleep(1.0)
        self.ready_seconds = round(time.monotonic() - t0, 1)
        await self._configure()

    async def _configure(self) -> None:
        c = self.client
        assert c is not None
        await c.call("core", "action", "newSession", overwrite="true")
        # every connection ZAP makes goes through the scope-restricted egress proxy
        await c.call("network", "action", "setHttpProxy", host="127.0.0.1", port=self.egress_port)
        await c.call("network", "action", "setHttpProxyEnabled", enabled="true")
        enabled = str(
            (await c.call("network", "view", "isHttpProxyEnabled")).get("isHttpProxyEnabled", "")
        ).lower()
        if enabled != "true":
            raise ZapUnavailable("could not enable the outgoing scope proxy in ZAP; refusing to scan")
        ctx = await c.call("context", "action", "newContext", contextName="autofix-scope")
        await c.call(
            "context", "action", "includeInContext", contextName="autofix-scope", regex=self.scope_regex
        )
        await c.call(
            "context", "action", "setContextInScope", contextName="autofix-scope", booleanInScope="true"
        )
        await c.call("pscan", "action", "setScanOnlyInScope", onlyInScope="true")
        await c.call("pscan", "action", "enableAllScanners")
        await c.call("pscan", "action", "disableScanners", ids=DISABLED_PSCAN_RULES)
        del ctx

    async def drain(self, timeout: float) -> bool:
        """Wait until the passive scanner has processed every recorded message. True if drained."""
        assert self.client is not None
        deadline = time.monotonic() + timeout
        quiet = 0
        while time.monotonic() < deadline:
            left = int((await self.client.call("pscan", "view", "recordsToScan")).get("recordsToScan", 1))
            quiet = quiet + 1 if left == 0 else 0
            if quiet >= 2:
                return True
            await asyncio.sleep(0.5)
        return False

    async def alerts(self, baseurl: str) -> list[dict[str, Any]]:
        assert self.client is not None
        out: list[dict[str, Any]] = []
        start = 0
        while True:
            page = (
                await self.client.call("core", "view", "alerts", baseurl=baseurl, start=start, count=500)
            ).get("alerts", [])
            out += page
            if len(page) < 500 or len(out) >= 5000:
                return out
            start += 500

    async def scanner_rules(self) -> list[dict[str, Any]]:
        assert self.client is not None
        return list((await self.client.call("pscan", "view", "scanners")).get("scanners", []))

    def _log_tail(self) -> str:
        try:
            return (self._log.read_bytes()[-400:].decode("utf-8", "replace") if self._log else "").strip()
        except OSError:
            return ""

    def alive(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    async def stop(self) -> None:
        proc = self._proc
        if self.client is not None:
            with contextlib.suppress(Exception):
                await self.client.call("core", "action", "shutdown")
            with contextlib.suppress(Exception):
                await self.client.aclose()
        if proc is not None:
            for _ in range(20):
                if proc.poll() is not None:
                    break
                await asyncio.sleep(0.25)
            if proc.poll() is None:
                self._kill_tree(proc)
        if self._home is not None:
            shutil.rmtree(self._home, ignore_errors=True)
        self._proc = None

    @staticmethod
    def _kill_tree(proc: subprocess.Popen) -> None:
        with contextlib.suppress(Exception):
            if sys.platform == "win32":
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    capture_output=True,
                    timeout=15,
                    check=False,
                )
            else:
                import signal

                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        with contextlib.suppress(Exception):
            proc.wait(timeout=10)


__all__ = ["ALLOWED_API", "ZapApiForbidden", "ZapClient", "ZapInstance", "ZapUnavailable", "locate_zap"]
