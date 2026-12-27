"""Thin, safe wrapper around adb: argument lists only (no shell), the serial is always pinned, every call has a timeout."""

from __future__ import annotations

import re
import shlex
import subprocess
from pathlib import Path

from app.android.env import Toolchain

PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")
SERIAL_RE = re.compile(r"^[A-Za-z0-9._:-]{3,64}$")
SAFE_TEXT_RE = re.compile(
    r"^[A-Za-z0-9@._+#\- ]{0,200}$"
)  # `#` is safe: every argument is shell-quoted before it reaches the device (the benchmark password is Correct#123)


class AdbError(Exception):
    pass


def check_package(name: str) -> str:
    if not PACKAGE_RE.match(name or ""):
        raise AdbError(f"invalid package name: {name!r}")
    return name


class Adb:
    def __init__(self, tc: Toolchain, serial: str) -> None:
        if not tc.adb:
            raise AdbError("adb not found")
        if not SERIAL_RE.match(serial):
            raise AdbError(f"invalid device serial: {serial!r}")
        self.tc, self.serial, self._adb, self._env = tc, serial, str(tc.adb), tc.child_env()

    def run(self, *args: str, timeout: int = 30, binary: bool = False, check: bool = True) -> str | bytes:
        cmd = [self._adb, "-s", self.serial, *args]
        try:
            r = subprocess.run(cmd, env=self._env, capture_output=True, timeout=timeout, shell=False)  # noqa: S603
        except subprocess.TimeoutExpired as exc:
            raise AdbError(f"adb timed out after {timeout}s: {' '.join(args[:3])}") from exc
        except OSError as exc:
            raise AdbError(str(exc)) from exc
        if check and r.returncode != 0:
            raise AdbError(
                f"adb {' '.join(args[:3])} failed ({r.returncode}): {r.stderr.decode('utf-8', 'replace')[:300]}"
            )
        return r.stdout if binary else r.stdout.decode("utf-8", "replace")

    def shell(self, command: list[str], timeout: int = 30, check: bool = True) -> str:
        """Runs a command on the device. The arguments are quoted (the device shell would otherwise re-parse them)."""
        return str(self.run("shell", " ".join(shlex.quote(c) for c in command), timeout=timeout, check=check))

    def getprop(self, key: str) -> str:
        return self.shell(["getprop", key]).strip()

    def install(self, apk: Path, timeout: int = 180) -> None:
        out = str(self.run("install", "-r", "-t", str(apk), timeout=timeout, check=False))
        if "Success" not in out:
            raise AdbError(f"install failed: {out.strip()[:300]}")

    def uninstall(self, package: str) -> bool:
        return "Success" in str(self.run("uninstall", check_package(package), check=False))

    def installed(self, package: str) -> bool:
        return (
            f"package:{check_package(package)}"
            in self.shell(["pm", "list", "packages", package], check=False).split()
        )

    def screenshot(self) -> bytes:
        data = self.run("exec-out", "screencap", "-p", binary=True, timeout=30)
        assert isinstance(data, bytes)
        if not data.startswith(b"\x89PNG"):
            raise AdbError("screencap did not return a PNG")
        return data

    def ui_dump(self) -> str:
        """UiAutomator hierarchy XML via `uiautomator dump` (works without an Appium session). `/dev/tty` streams the XML on most devices; some vendor
        builds (observed on an OPPO ColorOS 13 phone) only print "dumped to: /dev/tty", so the dump is then written to a file the shell may write and read back."""
        out = self.shell(["uiautomator", "dump", "/dev/tty"], timeout=40, check=False)
        i, j = out.find("<?xml"), out.rfind("</hierarchy>")
        if i < 0 or j < 0:
            path = "/data/local/tmp/autofix_ui.xml"
            self.shell(["uiautomator", "dump", path], timeout=40, check=False)
            out = self.shell(["cat", path], timeout=20, check=False)
            self.shell(["rm", "-f", path], check=False)
            i, j = out.find("<?xml"), out.rfind("</hierarchy>")
        if i < 0 or j < 0:
            raise AdbError(f"uiautomator dump failed: {out[:200]}")
        return out[i : j + len("</hierarchy>")]

    def tap(self, x: int, y: int) -> None:
        self.shell(["input", "tap", str(int(x)), str(int(y))])

    def key(self, keycode: str) -> None:
        if not re.fullmatch(r"KEYCODE_[A-Z_]+", keycode):
            raise AdbError("invalid keycode")
        self.shell(["input", "keyevent", keycode])

    def text(self, text: str) -> None:
        if not SAFE_TEXT_RE.match(text):
            raise AdbError("text contains characters that are not allowed for `input text`")
        self.shell(["input", "text", text.replace(" ", "%s")])

    def stop_server_for_cleanup(self) -> None:
        subprocess.run(
            [self._adb, "-s", self.serial, "reverse", "--remove-all"],
            env=self._env,
            capture_output=True,
            timeout=15,
            shell=False,
            check=False,
        )  # noqa: S603
