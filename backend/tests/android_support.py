"""SIMULATED Android device for unit/integration tests of the Android code that must run without a phone.

`FakeLoginDevice` models the Phase 7A login benchmark app (screens, fields, lock-out, a navigation fault, a crash, a small touch target) and answers with the real
formats of `uiautomator dump`, `logcat -v threadtime` and `dumpsys`. It is a test double: results obtained with it are NOT device results and the tests say so.
"""

from __future__ import annotations

import io
from pathlib import Path

from app.android.adb import AdbError

PKG = "com.autofix.bench.login.ref"
DENSITY = 420  # 2.625 px per dp
PX = DENSITY / 160.0
W, H = 1080, 2400

CRASH_LOG = f"""12-05 10:00:01.100  1234  1234 E AndroidRuntime: FATAL EXCEPTION: main
12-05 10:00:01.100  1234  1234 E AndroidRuntime: Process: {PKG}, PID: 1234
12-05 10:00:01.100  1234  1234 E AndroidRuntime: java.lang.IllegalStateException: Forgot screen exploded
12-05 10:00:01.100  1234  1234 E AndroidRuntime: \tat com.facebook.react.bridge.JavaMethodWrapper.invoke(JavaMethodWrapper.java:1)
12-05 10:00:01.200   500   500 W ActivityManager: Process {PKG} (pid 1234) has died: fg  TOP
"""


def _node(
    testid: str,
    cls: str,
    bounds: tuple[int, int, int, int],
    *,
    text: str = "",
    clickable: bool = False,
    enabled: bool = True,
    pkg: str = PKG,
) -> str:
    b = f"[{bounds[0]},{bounds[1]}][{bounds[2]},{bounds[3]}]"
    return (
        f'<node index="0" text="{text}" resource-id="{testid}" class="{cls}" package="{pkg}" content-desc="" checkable="false" checked="false" clickable="{str(clickable).lower()}" '
        f'enabled="{str(enabled).lower()}" focusable="{str(clickable).lower()}" focused="false" scrollable="false" long-clickable="false" password="false" selected="false" bounds="{b}"/>'
    )


class FakeLoginDevice:
    serial = "SIMULATED"

    def __init__(
        self,
        *,
        n01: bool = False,
        small_button: bool = False,
        crash_on_forgot: bool = False,
        no_lockout: bool = False,
        kind: str = "physical",
        fail_after_crash_replay: bool = False,
    ) -> None:
        self.n01, self.small_button, self.crash_on_forgot, self.no_lockout, self.kind = (
            n01,
            small_button,
            crash_on_forgot,
            no_lockout,
            kind,
        )
        self.installed = True
        self.running = False
        self.screen = "login"
        self.email = ""
        self.password = ""
        self.failed = 0
        self.error = ""
        self.log = ""
        self.landscape = False
        self.cleaned = False
        self.install_count = 0
        self.taps: list[str] = []

    # -- identity -------------------------------------------------------------------------
    def info(self) -> dict[str, str]:
        return {
            "serial": self.serial,
            "model": "Simulated Phone",
            "manufacturer": "test",
            "android_version": "14",
            "sdk": "34",
            "cpu_abi": "arm64-v8a",
            "kind": self.kind,
            "density_dpi": str(DENSITY),
        }

    def density(self) -> int:
        return DENSITY

    # -- lifecycle ------------------------------------------------------------------------
    def install(self, apk: Path) -> None:
        self.installed = True
        self.install_count += 1

    def uninstall(self, package: str) -> bool:
        was, self.installed, self.running = self.installed, False, False
        return was

    def clear_data(self, package: str) -> None:
        self.screen, self.email, self.password, self.failed, self.error = "login", "", "", 0, ""

    def launch(self, package: str, activity: str = "") -> dict[str, float | str]:
        if not self.installed:
            return {"error": "Error: Activity class does not exist"}
        self.running, self.screen = True, "login"
        return {
            "ThisTime": 600.0,
            "TotalTime": 700.0,
            "WaitTime": 720.0,
            "Status": "ok",
            "LaunchState": "COLD",
        }

    def force_stop(self, package: str) -> None:
        self.running = False

    def is_foreground(self, package: str) -> bool:
        return self.running

    def is_running(self, package: str) -> bool:
        return self.running

    def pids(self, package: str) -> set[int]:
        return {1234} if self.running else set()

    # -- observation ----------------------------------------------------------------------
    def hierarchy_xml(self) -> str:
        if not self.running:
            raise AdbError("uiautomator dump failed: app not running")
        w, h = (H, W) if self.landscape else (W, H)
        s48 = int(48 * PX)
        nodes = [_node("", "android.widget.FrameLayout", (0, 0, w, h))]
        if self.screen == "login":
            btn_h = int(24 * PX) if self.small_button else int(48 * PX)
            nodes += [
                _node("login-title", "android.widget.TextView", (60, 200, 500, 300), text="Sign in"),
                _node(
                    "login-email", "android.widget.EditText", (60, 400, w - 60, 400 + s48), text=self.email
                ),
                _node(
                    "login-password",
                    "android.widget.EditText",
                    (60, 600, w - 60, 600 + s48),
                    text="*" * len(self.password),
                ),
                _node(
                    "login-submit",
                    "android.widget.Button",
                    (60, 900, w - 60, 900 + btn_h),
                    text="Sign in",
                    clickable=True,
                    enabled=not (self.failed >= 3 and not self.no_lockout),
                ),
                _node(
                    "login-forgot-link",
                    "android.widget.TextView",
                    (60, 1100, 600, 1100 + s48),
                    text="Forgot password?",
                    clickable=True,
                ),
            ]
            if self.error:
                nodes.append(
                    _node("login-error", "android.widget.TextView", (60, 1300, w - 60, 1380), text=self.error)
                )
        elif self.screen == "home":
            nodes += [
                _node("home-title", "android.widget.TextView", (60, 200, 500, 300), text="Home"),
                _node(
                    "home-welcome",
                    "android.widget.TextView",
                    (60, 320, w - 60, 400),
                    text=f"Welcome, {self.email}",
                ),
                _node(
                    "home-logout",
                    "android.widget.Button",
                    (60, 600, w - 60, 600 + s48),
                    text="Sign out",
                    clickable=True,
                ),
            ]
        else:
            nodes += [
                _node("forgot-title", "android.widget.TextView", (60, 200, 700, 300), text="Reset password")
            ]
        return (
            '<?xml version="1.0" encoding="UTF-8"?><hierarchy rotation="0">'
            + "".join(nodes[:1]).replace("/>", ">")
            + "".join(nodes[1:])
            + "</node></hierarchy>"
        )

    def nodes(self):  # noqa: ANN201
        from app.android.hierarchy import parse_hierarchy

        return parse_hierarchy(self.hierarchy_xml())

    def screenshot(self) -> bytes:
        from PIL import Image

        buf = io.BytesIO()
        Image.new("RGB", (W, H), (255, 255, 255)).save(buf, "PNG")
        return buf.getvalue()

    # -- interaction ----------------------------------------------------------------------
    def tap(self, node) -> None:  # noqa: ANN001
        self.taps.append(node.testid)
        t = node.testid
        if t == "login-submit" and node.enabled:
            if self.email.lower() == "demo@autofix.test" and self.password == "Correct#123":
                self.failed = 0
                if not self.n01:
                    self.screen = "home"
            else:
                self.failed += 1
                self.error = (
                    "Too many failed attempts. Sign-in is locked."
                    if self.failed >= 3 and not self.no_lockout
                    else "Invalid email or password"
                )
        elif t == "login-forgot-link":
            if self.crash_on_forgot:
                self.log += CRASH_LOG
                self.running = False
            else:
                self.screen = "forgot"
        elif t == "home-logout":
            self.screen = "login"

    def type_text(self, node, text: str) -> None:  # noqa: ANN001
        if node.testid == "login-email":
            self.email = text
        elif node.testid == "login-password":
            self.password = text

    def back(self) -> None:
        if self.screen != "login":
            self.screen = "login"

    def home(self) -> None:
        pass

    def rotate(self, landscape: bool) -> None:
        self.landscape = landscape

    # -- evidence -------------------------------------------------------------------------
    def logcat_clear(self) -> None:
        self.log = ""

    def logcat_text(self) -> str:
        return self.log or '12-05 10:00:00.000  1234  1234 I ReactNativeJS: Running "main"\n'

    def dumpsys(self, service: str, package: str = "") -> str:
        if service == "meminfo":
            return "** MEMINFO in pid 1234 [com.autofix.bench.login.ref] **\n   TOTAL PSS:   153600            TOTAL RSS:   250000      TOTAL SWAP PSS:        0\n"
        if service == "gfxinfo":
            return "Total frames rendered: 120\nJanky frames: 6 (5.00%)\n50th percentile: 8ms\n90th percentile: 14ms\n99th percentile: 30ms\n"
        if service == "cpuinfo":
            return f"  12% 1234/{PKG}: 8.1% user + 3.9% kernel\n"
        return ""

    def reset_gfxinfo(self, package: str) -> None:
        pass

    def health(self) -> dict[str, str]:
        return {"state": "device", "battery_level": "80", "df_data": "/data 100G 40G 60G 40% /data"}

    def cleanup(self, package: str) -> None:
        self.cleaned = True
        self.running = False
        self.installed = False
        self.landscape = False


def make_apk_zip(
    path: Path, *, manifest: bool = True, dex: bool = True, extra: dict[str, bytes] | None = None
) -> Path:
    import zipfile

    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        if manifest:
            z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
        if dex:
            z.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 64)
        for k, v in (extra or {}).items():
            z.writestr(k, v)
    return path
