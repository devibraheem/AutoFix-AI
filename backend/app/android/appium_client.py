"""Appium (UiAutomator2) server lifecycle and a minimal W3C WebDriver client.

The server is started by the worker on 127.0.0.1 and a random port, with a minimal environment and without insecure features; it is never exposed to the
network and is stopped (process tree killed) when the job ends. `AppiumDevice` uses Appium for page source, screenshots, taps and typing and adb for the rest.
Status of this module: the server start/stop and /status are verified on this machine; sessions on a phone are NOT verified (no device was attached).
"""

from __future__ import annotations

import base64
import socket
import subprocess
import time
from typing import Any

import httpx

from app.android.adb import Adb, AdbError
from app.android.device import AdbDevice
from app.android.env import WIN, Toolchain
from app.android.hierarchy import UiNode


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def kill_tree(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    if WIN:
        subprocess.run(
            ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
            capture_output=True,
            timeout=20,
            check=False,
            shell=False,
        )  # noqa: S603, S607
    else:  # pragma: no cover
        proc.kill()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:  # pragma: no cover
        pass


class AppiumUnavailable(Exception):
    pass


class AppiumServer:
    def __init__(self, tc: Toolchain, log_path: str | None = None) -> None:
        if not tc.appium:
            raise AppiumUnavailable("appium not installed")
        self.tc, self.port, self.log_path = tc, free_port(), log_path
        self.proc: subprocess.Popen | None = None
        self._log: Any = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self, timeout: float = 60.0) -> AppiumServer:
        assert self.tc.appium
        self._log = open(self.log_path, "wb") if self.log_path else subprocess.DEVNULL  # noqa: SIM115
        cmd = [str(self.tc.appium), "--address", "127.0.0.1", "--port", str(self.port), "--log-level", "warn"]
        self.proc = subprocess.Popen(
            cmd, env=self.tc.child_env(), stdout=self._log, stderr=subprocess.STDOUT, shell=False
        )  # noqa: S603
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            if self.proc.poll() is not None:
                raise AppiumUnavailable(f"appium exited with {self.proc.returncode}")
            try:
                r = httpx.get(self.url + "/status", timeout=2.0)
                if r.status_code == 200 and r.json().get("value", {}).get("ready"):
                    return self
            except (httpx.HTTPError, ValueError):
                pass
            time.sleep(0.5)
        self.stop()
        raise AppiumUnavailable("appium did not become ready")

    def status(self) -> dict[str, Any]:
        return dict(httpx.get(self.url + "/status", timeout=5.0).json().get("value", {}))

    def stop(self) -> None:
        if self.proc:
            kill_tree(self.proc)
        if self._log not in (None, subprocess.DEVNULL):
            self._log.close()  # type: ignore[union-attr]

    def __enter__(self) -> AppiumServer:
        return self.start()

    def __exit__(self, *a: object) -> None:
        self.stop()


class AppiumClient:
    def __init__(self, base_url: str, transport: httpx.BaseTransport | None = None) -> None:
        self.base, self.sid = base_url.rstrip("/"), ""
        self.http = httpx.Client(timeout=60, transport=transport)

    def _req(self, method: str, path: str, body: dict | None = None) -> Any:
        r = self.http.request(method, f"{self.base}{path}", json=body)
        data = r.json()
        if r.status_code >= 400:
            v = data.get("value", {})
            raise AdbError(f"appium {v.get('error', r.status_code)}: {str(v.get('message', ''))[:200]}")
        return data.get("value")

    def create_session(self, serial: str, package: str, activity: str = "") -> str:
        caps = {
            "platformName": "Android",
            "appium:automationName": "UiAutomator2",
            "appium:udid": serial,
            "appium:appPackage": package,
            "appium:noReset": True,
            "appium:newCommandTimeout": 120,
            "appium:autoGrantPermissions": False,
            "appium:disableWindowAnimation": True,
        }
        if activity:
            caps["appium:appActivity"] = activity
        v = self._req("POST", "/session", {"capabilities": {"alwaysMatch": caps}})
        self.sid = v["sessionId"]
        return self.sid

    def delete_session(self) -> None:
        if self.sid:
            try:
                self._req("DELETE", f"/session/{self.sid}")
            finally:
                self.sid = ""

    def source(self) -> str:
        return str(self._req("GET", f"/session/{self.sid}/source"))

    def screenshot(self) -> bytes:
        return base64.b64decode(self._req("GET", f"/session/{self.sid}/screenshot"))

    def find_by_id(self, testid: str) -> str | None:
        try:
            el = self._req("POST", f"/session/{self.sid}/element", {"using": "id", "value": testid})
        except AdbError:
            return None
        return next(iter(el.values()))

    def click(self, element: str) -> None:
        self._req("POST", f"/session/{self.sid}/element/{element}/click", {})

    def send_keys(self, element: str, text: str) -> None:
        self._req("POST", f"/session/{self.sid}/element/{element}/clear", {})
        self._req("POST", f"/session/{self.sid}/element/{element}/value", {"text": text})

    def tap_xy(self, x: int, y: int) -> None:
        actions = [
            {
                "type": "pointer",
                "id": "finger",
                "parameters": {"pointerType": "touch"},
                "actions": [
                    {"type": "pointerMove", "duration": 0, "x": x, "y": y},
                    {"type": "pointerDown", "button": 0},
                    {"type": "pause", "duration": 80},
                    {"type": "pointerUp", "button": 0},
                ],
            }
        ]
        self._req("POST", f"/session/{self.sid}/actions", {"actions": actions})

    def back(self) -> None:
        self._req("POST", f"/session/{self.sid}/back", {})


class AppiumDevice(AdbDevice):
    """AdbDevice whose observation and interaction go through an Appium UiAutomator2 session."""

    def __init__(self, adb: Adb, client: AppiumClient) -> None:
        super().__init__(adb)
        self.client = client

    def hierarchy_xml(self) -> str:
        return self.client.source()

    def screenshot(self) -> bytes:
        return self.client.screenshot()

    def tap(self, node: UiNode) -> None:
        self.client.tap_xy(*node.center)

    def type_text(self, node: UiNode, text: str) -> None:
        el = self.client.find_by_id(node.testid) if node.testid else None
        if el:
            self.client.send_keys(el, text)
        else:
            super().type_text(node, text)

    def back(self) -> None:
        self.client.back()
