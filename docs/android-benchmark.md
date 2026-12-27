# Phase 7A: Expo / React Native benchmark applications

Code: `benchmark/expo-apps/` (apps, fault overlays, oracle tests, mock API, scripts, scenarios).
Ground truth (kept apart from the apps and never read by A1-A7): `benchmark/ground_truth/android_cases.json`.
Measured evidence: `experiments/phase7a/` (`oracle_results.json`, `bundle_results_<app>.json`).

This is the first part of the Android research dataset. It is **authored by the AutoFix developers**: it measures detection of designed faults and is not evidence of general accuracy. Phase 7B/7C (Appium, ADB, MobSF, device runs) are separate and not part of this phase.

## 1. Applications

| App | Package id (reference) | Purpose | Screens / stable test ids |
|---|---|---|---|
| Login (`apps/login`) | `com.autofix.bench.login.ref` | authentication, form behaviour | `login-email`, `login-password`, `login-submit`, `login-error`, `login-forgot-link`, `home-title`, `forgot-*` |
| Shopping (`apps/shopping`) | `com.autofix.bench.shopping.ref` | navigation, cart, checkout | `product-add-<id>`, `open-cart`, `cart-*`, `discount-*`, `checkout-*`, `order-*` |
| Tasks (`apps/tasks`) | `com.autofix.bench.tasks.ref` | CRUD, state management | `task-input`, `task-add`, `task-item/toggle/edit/delete-<id>`, `filter-*`, `edit-*` |
| Profile (`apps/profile`) | `com.autofix.bench.profile.ref` | input validation, UI consistency | `profile-<field>`, `profile-<field>-error`, `profile-save`, `summary-*` |
| API (`apps/api`) | `com.autofix.bench.api.ref` | network and environment failures | `posts-*`, `post-item-<n>`, `signin-title` |

All apps: Expo SDK 58, React Native 0.88, React 19.3, TypeScript (strict), React Navigation native-stack. Dependency versions are pinned exactly in each `apps/<app>/package.json`. Test ids are the React Native `testID` prop (Android: `resource-id` in UiAutomator2 with `testID` exposed, plus `accessibilityLabel` as content-desc).
Predictable data: demo account `demo@autofix.test` / `Correct#123` (synthetic), six fixed products, discount code `SAVE10`, seeded tasks `t1..t3` (t1 and t3 share a title on purpose), deterministic order ids `ORD-1001...`, mock API posts 1-3.
Safety: no payment fields, no real accounts or customer data, no production endpoints, no destructive actions. The API app talks only to a loopback mock server.

## 2. Reference and faulty versions

* The **reference version is `apps/<app>`** and is preserved unchanged.
* A **faulty version = reference + one overlay** in `faults/<app>/<CASE-ID>/` (same relative path as the file it replaces). One fault per version, so the ground truth is unambiguous. 31 faulty versions:

| App | Cases |
|---|---|
| login | F01 weak email check, F02 prefix-only password, F03 no lock-out, N01 wrong route after sign-in, H01 24 dp button, H02 low-contrast error colour |
| shopping | F01 total ignores quantity, F02 removes wrong line, F03 empty-cart checkout, F04 stackable discount, F05 cart kept after order, N01 wrong route, P01 heavy catalogue (3000 rows + 700 ms) |
| tasks | F01 delete by title, F02 whitespace title, F03 toggle by title, F04 inverted filter, F05 edit not saved, P01 expensive selector |
| profile | F01 age range, F02 phone letters, F03 bio limit, F04 stale summary, F05 whitespace name, H01 inconsistent field height |
| api | F01 HTTP 500 as data, F02 no timeout, F03 unvalidated JSON shape, F04 refresh duplicates, F05 unlabelled stale data, R01 401 not handled (expected rejection) |

Categories: functional_defect, incorrect_validation, navigation_failure, network_failure, expected_rejection, hci_measurable, performance_heavy_resource. "Agent execution mistake" scenarios are the four `agent_traps` in the manifest (ambiguous "Add" buttons, duplicate task titles, login lock-out, API environment) plus `agent_trap` scenarios; they exist in every version.

## 3. Ground truth and scenarios

* `benchmark/ground_truth/android_cases.json`: per case a unique id, app version, package id, expected behaviour, actual cause, file, reproduction steps, observable symptom and evidence (the oracle test that fails on the faulty version, its recorded failure message, and whether the reference passes).
* `benchmark/expo-apps/scenarios/scenarios.json`: 37 reproducible scenarios (steps by test id) that describe the specified behaviour and **do not name any fault**. `scripts/check_manifest.mjs` fails if a fault id appears there and if backend code reads the manifest.
* The manifest is separate from the apps and the scenarios: testing agents receive only the APK and the scenarios.

## 4. How the dataset itself was verified (real runs)

`scripts/verify.mjs` runs the oracle tests (`oracle/<app>/*.test.tsx`, Jest + React Native Testing Library on the real app code; the API app runs against the real mock server over HTTP) against the reference and every faulty version:
reference passes everything, each faulty version fails the test(s) tagged with its own case id and nothing else (no collateral failures). Result: 36/36 variants OK (5 reference + 31 faulty), see `experiments/phase7a/oracle_results.json`.
`scripts/export_check.mjs` runs `expo export --platform android` (Metro + Hermes) for all 36 variants: 36/36 produce a Hermes bytecode bundle (about 1.9 MB). `tsc --noEmit` is clean for the five reference apps. `expo prebuild --platform android` generates a valid native project with the expected `applicationId`.
`scripts/check_manifest.mjs`: manifest, overlays, oracle tags and recorded evidence are consistent.

Limits of this verification: the oracle tests run in Jest (JS level), not on Android. The UI-level facts (bounds, contrast, start-up time) are measured only when a device is available (Phase 7B). The two performance cases are verified by timing in Jest (SHOP-P01: mount of the catalogue after a warm-up; TASK-P01: selector call), with wide margins (reference a few ms to tens of ms vs hundreds of ms); timings depend on the machine.

## 5. Setup and commands

Requirements: Node >= 22 (tested with 24.16), npm. No Android Studio is needed for anything below.
```powershell
cd benchmark/expo-apps
npm install                                  # one workspace install (hoisted node_modules)
node scripts/materialize.mjs                 # -> variants/<app>__<ref|CASE-ID>/ (36 self-contained Expo projects)
node scripts/verify.mjs [--app login]        # oracle tests on every variant -> experiments/phase7a/oracle_results*.json
node scripts/export_check.mjs [--app login]  # Metro + Hermes bundle for every variant
node scripts/check_manifest.mjs              # dataset consistency
node mock-api/server.mjs --port 8787         # mock backend for the API app (loopback only)
```
Preview in Expo Go (development preview only):
```powershell
cd benchmark/expo-apps/variants/login__ref
npm install
npx expo start          # scan the QR code with Expo Go on the phone (same network)
```
The API app needs the mock server to be reachable from the phone: `adb reverse tcp:8787 tcp:8787` (device) or `EXPO_PUBLIC_API_BASE=http://10.0.2.2:8787` (emulator).

## 6. Standalone APK (EAS Build)

Each materialized project contains `app.json` (unique `android.package`), `eas.json` (profile `preview`: `distribution: internal`, `android.buildType: apk`) and exact dependency versions.
```powershell
cd benchmark/expo-apps/variants/login__ref      # or any variant
npm install
npx eas-cli@latest login                        # your Expo account
npx eas-cli@latest init                         # first time: creates the EAS project and writes extra.eas.projectId into app.json
npx eas-cli@latest build -p android --profile preview
adb install path\to\build.apk                   # APK URL/QR is printed by EAS; then: adb shell monkey -p com.autofix.bench.login.ref 1
```
**Not done in this phase:** no APK was built or installed. EAS builds run on Expo's servers, use the account's build quota and upload the source to the account; that needs your decision on which Expo account/project to use. No Android device or `adb` is available on this machine either, so installation could not be verified. `benchmark/android-apks/` is empty on purpose (APK artifacts are git-ignored; nothing is fabricated).
Expo Go is a development preview shell: it is **not** the standalone APK and must not be used as the APK test target (different runtime, no custom native configuration, different package id and permissions).

## 7. Capabilities of the benchmark builds

Pure Expo managed workflow with the default SDK 58 runtime. Used native modules: React Native core, `react-native-screens`, `react-native-safe-area-context`, `expo-status-bar`. **No** custom native code, no config plugins, no permissions requested beyond the Expo defaults (`INTERNET` for development; the apps use the network only in the API app and only towards the mock server). Cleartext HTTP to `localhost` works through `adb reverse`; a build for a non-loopback HTTP host would need an Expo cleartext-traffic config that these builds do not include. No push notifications, camera, location, storage permissions or secure storage. Orientation is portrait; light theme only.

## 8. Known limitations

* No APK artifact, no device/emulator run, no Appium/UiAutomator2 run yet (Phase 7B). Measurable HCI and performance cases are verified at JS level only.
* Dependency pins give reproducible installs for `npm install`; EAS builds also depend on Expo's build images (not controlled here).
* The dataset is small (5 apps, 31 single-fault versions), written by the same authors as the detectors; do not read agent results on it as general accuracy.
* TASK-P01 is not reachable from the UI with the three seeded tasks (it needs a large list), so black-box agents cannot find it from the APK alone; it is kept as a JS-level performance example and flagged as such in the manifest.
