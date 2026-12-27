# Android testing, worker and the seven agents (Phase 7B)

Code: `backend/app/android/` (env, adb, apk, hierarchy, logcat, device, appium_client, explorer = A1, hci = A2, security = A3, perf = A4, aibv_tools = A5, repair = A6/A7, engine),
`backend/app/api/android.py`, `backend/app/workers/android_jobs.py`, worker `android-worker/worker.py`, installer `backend/scripts/install_android_tools.py`, tests `backend/tests/test_android_*.py`.
Dataset under test: [android-benchmark.md](android-benchmark.md) (Phase 7A). Reused unchanged: schemas (`Finding`, `Evidence`), the AIBV engine/formula/decision rules, A4's variability helpers, the evidence store.

## 1. Environment (no Android Studio, no emulator)

`python backend/scripts/install_android_tools.py [--accept-licenses]` installs into `<repo>/tools` (git-ignored): Temurin JDK 17 (SHA-256 checked), platform-tools/adb and cmdline-tools (SHA-1 from Google's repository manifest checked), Appium 3.4.0 + UiAutomator2 driver 7.0.0 (npm, pinned), and with `--accept-licenses` (YOU accept the Android SDK licence) `platforms;android-35` + `build-tools;35.0.0`.
Pinned versions: Node 24.16 (Appium needs >= 20), JDK 17, Appium 3.4.0, UiAutomator2 7.0.0, Android platform 35, build-tools 35.0.0.
```powershell
$env:JAVA_HOME    = "<repo>\tools\jdk"
$env:ANDROID_HOME = "<repo>\tools\android-sdk"           # ANDROID_SDK_ROOT is set to the same value by the worker
$env:APPIUM_HOME  = "<repo>\tools\appium\home"
$env:PATH         = "$env:JAVA_HOME\bin;$env:ANDROID_HOME\platform-tools;$env:PATH"
adb devices
<repo>\tools\appium\node_modules\.bin\appium driver doctor uiautomator2
```
`ANDROID_HOME`/`JAVA_HOME` need not be set globally: `app.android.env.locate()` finds them (settings `ANDROID_HOME`, `JAVA_HOME`, `APPIUM_DIR`, then env vars, then `<repo>/tools`) and passes a minimal environment to every tool.
`appium driver doctor uiautomator2` reports one "required" failure on this setup, the `emulator` binary: it is not needed for a physical phone (optional: bundletool, ffmpeg, gstreamer).

Phone: Settings > About phone > tap "Build number" 7 times > Developer options > enable USB debugging, connect by USB, accept "Allow USB debugging". `python android-worker/worker.py --check` (or `GET /api/android/status` once the worker runs) verifies java, adb, aapt2, Appium, the driver and the device; an `unauthorized` or emulator device is reported as such and an emulator is never treated as the physical test device.

## 2. APK security
* Upload (`POST /api/android/apks`, API key): size limit (200 MB default), ZIP magic, entry-name and zip-bomb checks, manifest + `classes.dex` present, CRC test, then identity from `aapt2 dump badging` (package, version, SDK, permissions, debuggable, launch activity) and `apksigner verify`. Nothing is executed.
* Authorization: the caller attests testing authorization AND the APK is trusted: package prefix in `ANDROID_TRUSTED_PACKAGE_PREFIXES` (default `com.autofix.bench.`) or SHA-256 in `ANDROID_TRUSTED_APK_SHA256`. Anything else is rejected (`403`): unknown public uploads are **disabled** (`ANDROID_ALLOW_PUBLIC_UPLOADS=false`) and this phase provides no isolation that would justify enabling it. The worker re-validates every APK it downloads and checks the SHA-256.
* Storage: `data/android/apks/<sha256>.apk` (private, hash-addressed); every job gets a temporary workspace under `data/android/work/` that is deleted at the end.

## 3. External worker
The worker runs on the computer the phone is plugged into and connects **out** (HTTPS; plain http only to localhost) with a bearer token (`ANDROID_WORKER_TOKEN` on the backend, `AUTOFIX_WORKER_TOKEN` on the worker; empty token = worker API disabled). It listens on no port: adb stays on 127.0.0.1:5037, Appium is started on 127.0.0.1 with a random port for the job and killed with its process tree afterwards.
```powershell
$env:AUTOFIX_BACKEND_URL="https://<backend>"; $env:AUTOFIX_WORKER_TOKEN="<secret>"
python android-worker/worker.py            # loop;  --once = one job;  --check = environment report
```
Protocol: `POST /api/android-worker/lease` (also the heartbeat/device report), `GET .../jobs/{id}/apk`, `POST .../jobs/{id}/events` (renews the lease, returns `cancel`), `POST .../jobs/{id}/result`. One job at a time (queue + a file lock on the device); lease expiry marks a silent worker's job `timed_out`; `POST /api/android/scans/{id}/cancel` reaches the worker through its next event; every job ends with device cleanup (stop app, uninstall, remove port forwards, restore rotation, home screen) and workspace removal; a hard per-job timeout stops the scan.
User API: `GET /api/android/status`, `POST /api/android/apks`, `POST /api/android/scans` (agents `a1..a5`, optional structured scenarios), `GET /api/android/scans/{id}[/report]`, `POST .../cancel`.

## 4. Agents on Android
| Agent | What it does | Evidence / classes |
|---|---|---|
| A1 | install, clean launch, bounded exploration (taps, typing predictable test data, back), structured scenarios with assertions, crash/ANR/JS-error detection from logcat | per screen UI hierarchy + screenshot, interaction trace, package-filtered logcat; crashes map to the existing `js_exception` kind, failed assertions to `assertion_failed`; destructive-looking controls (delete, logout, pay...) and password guessing are refused |
| A2 | measures on the hierarchy/screenshot, portrait and landscape: touch target < 48 dp, off-screen elements, unlabeled controls, inconsistent field heights, text contrast (pixels) | `measurable_defect` (number vs published guideline) separate from `heuristic_recommendation` (spacing, density) and `uncertain` |
| A3 | static: manifest checks through aapt2 (debuggable, allowBackup, cleartext, exported components, dangerous permissions, old targetSdk, signature) + MobSF REST client when configured | all `potential_weakness` (a configuration observation, never a confirmed exploit); original MobSF ids/severities kept |
| A4 | `am start -W` cold/warm start, `dumpsys meminfo/gfxinfo/cpuinfo`, APK size, N runs with variability | device model, Android version, kind, configuration and limitations in every result; unavailable metrics stay unavailable; Android-vitals limits (5 s / 2 s) only as indicators |
| A5 | the unchanged AIBV engine with Android tools: logcat inspection, action-trace verification, independent replay on a clean app state (up to twice), clean-session retest (uninstall + reinstall), environment check, declared expectations | decisions as on the web; only A1's findings are validated (A2/A3 are out of scope for auto-confirmation, as before); test costs are uniform (never calibrated on Android) |
| A6 | suggestions for every finding; automatic repair limited to Expo-managed projects and configuration-level patches (`app.json` `android.allowBackup`) with developer approval | unsupported (native, bare RN) projects get suggestions only |
| A7 | `AndroidVerifier`: rebuild a standalone APK (`LocalGradleBuilder`: expo prebuild + gradle), install it temporarily, re-run the original check and regression scenarios, clean up | Expo Go is refused as a verification target |

## 5. What was verified, and what was not (be exact)
Verified with real tools on this machine: JDK 17, adb 1.0.41, aapt2/apksigner (build-tools 35.0.0), Appium 3.4.0 server start/stop on loopback with `/status` ready and the UiAutomator2 7.0.0 driver listed, the worker `--check` command, the environment report (reports "no device" honestly), and, see the test log, APK validation + static analysis on a locally built APK.
Verified only on a SIMULATED device (`tests/android_support.py`, a test double of the login app with real-format uiautomator/logcat/dumpsys text): A1 exploration and scenarios, A2 measurements, A4 parsing/variability, A5 wiring (replay, clean retest, environment check) and its negative path, the engine's cleanup and device-unavailable path, the job queue and worker API. These are wiring/logic tests, **not device results**.
**Not verified (no phone was attached):** adb install/launch/uiautomator dump/screencap/logcat/dumpsys on a real device, Appium sessions (`AppiumDevice`), real crash detection, real timings (A4), real HCI measurements, AIBV replay on a phone, device cleanup on a phone, `LocalGradleBuilder` + A7 end to end, MobSF against a real MobSF (client tested against a fake server only), the worker against a deployed HTTPS backend.
Because of that, three of the seven Phase 7 completion criteria are **not met yet**: physical device connected via Appium/ADB, automatic install + test of APKs, AIBV validating real Android defects. The remaining ones (Expo apps previewed, standalone APK builds) are partially met, see the report.

## 6. Limitations
One device, one scan at a time; exploration is bounded and cannot reach every screen; A2 contrast from screenshots can misjudge gradients/anti-aliasing; A4 numbers are lab values of one phone; `uiautomator dump` is flaky during animations (retried 3 times); `adb input text` accepts only a limited character set (`[A-Za-z0-9@._+- ]`); the Appium client implements only what the agents need; A5 costs are uniform; the in-memory job queue is lost on backend restart; no per-user quota for Android scans yet; unknown APK uploads stay disabled until real isolation exists.
