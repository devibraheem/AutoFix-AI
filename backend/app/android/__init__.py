"""Phase 7B: Android device testing (physical device through adb + Appium/UiAutomator2), driven by the external local worker.

Modules: env (toolchain discovery + verification), adb, apk (validation, authorization, private store), hierarchy / logcat (parsers),
device (Device protocol + AdbDevice), appium_client, explorer (A1), hci (A2), security (A3), perf (A4), aibv_tools (A5), repair (A6/A7), engine.
Everything that needs a phone reports `unavailable` when none is attached: nothing is simulated in production code.
"""
