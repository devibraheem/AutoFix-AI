# Performance Agent (A4) — Phase 6C: real Lighthouse lab measurements

Code: `backend/app/perf/` (catalog, models, lighthouse, extract, stats, engine, explain, repair_bridge, remeasure, patch_guard, android),
`backend/app/agents/performance_agent/agent.py`, `backend/app/api/performance.py`, `backend/app/workers/perf_manager.py`, `backend/app/workers/workload_gate.py`.
Reused unchanged: target guard + scope-restricted egress proxy (Phase 6B `ScopedEgressProxy`), `ScanQuota`, EvidenceStore + Redactor, ManagedLLM, the untrusted-text sanitizer,
the orchestrator dispatcher, Phase 5 repair/verification (extended, see §9).

> **What A4 is and is not.** A4 runs **real Google Lighthouse** (Chrome) against an authorized site and reports what was *measured*. Numbers are **lab** data from this machine
> with *simulated* throttling: indicators, not the experience of real users. A metric Lighthouse could not produce is reported as **unavailable**, never as a made-up number.
> Real-user (field) data is a separate section and is `unavailable` unless a source really returned it. No performance number in a report comes from the LLM.

## 1. Pipeline
```
request -> target policy + quota -> exclusive workload gate -> scope proxy -> N sequential Lighthouse runs (restricted worker) -> per-run extraction
        -> variability (median/min/max/stdev/CV) -> findings (measured_defect | optimization_opportunity | uncertain) -> optional evidence-linked LLM text -> report
```

## 2. Restricted Lighthouse worker (`perf/lighthouse.py`)
* Lighthouse 13.7.0 (pinned, `scripts/install_lighthouse.py`, `tools/lighthouse`, lifecycle scripts disabled) run through Node as a **child process tree**; Chrome is the Playwright Chromium the other agents already use.
* **All browser traffic is forced through the scope proxy** (`--proxy-server` + `--proxy-bypass-list=<-loopback>`): the audit can only reach the approved origin (`host:port`); the SSRF rules of earlier phases still apply
  (public IPs only, IP pinning, port allow-list). Chrome's own background requests (e.g. to google.com) are refused by the proxy and listed in `blocked_requests`.
* Private throw-away Chrome profile, headless Chrome, minimal environment (no secrets passed), hard wall-clock timeout and cancellation that kill the whole tree (+ a straggler sweep by profile marker). Verified by tests
  (fake node script for flags/timeout/cancel/runtime error) and with the real tool (a page that never answers is killed after the timeout and no node/Chrome process remains).
* Recorded per run (read back from the Lighthouse report, never assumed): Lighthouse version, Chrome version (host user agent), emulated device user agent, form factor, screen emulation (viewport), throttling method and
  values (RTT, throughput, CPU slowdown), measurement timestamp, Lighthouse **CPU benchmark index** (a loaded machine is visible) and Lighthouse's own run warnings.
* Network throttling is Lighthouse's *simulated* (Lantern) throttling: the real load is unthrottled and the metrics are modelled. This is Lighthouse's default and is reproducible; it is not a real slow network.

## 3. What is collected
Lab metrics per run: **LCP, CLS, TBT** (primary), FCP, Speed Index, TTI, TTFB (root-document response time); resource summary (total transfer, requests, by type, largest resources); Lighthouse performance score;
and the Lighthouse opportunity/insight audits in the catalog (render-blocking, unused JS/CSS, unminified JS/CSS, image delivery, caching, document latency/compression, server response time, unsized images,
LCP discovery, long tasks) with their estimated savings and top items. INP is a field metric and is not measured (TBT is the lab proxy).
**Lab vs field:** `field_data` is reported separately (`unavailable` with the reason: the Lighthouse CLI has no CrUX data for local/unpublished origins and A4 has no field source configured).

## 4. Three result classes (kept apart in every finding)
| `classification` | meaning | confidence |
|---|---|---|
| `measured_defect` | a metric is beyond its published band in a **stable** series where ≥ 2/3 of the runs exceed it (LCP/CLS/TBT beyond "good"; FCP/SI/TTI/TTFB beyond "poor"), or total transfer > 1.6 MB (A4 convention) | 0.8 (≥3 runs), 0.7 (2), 0.5 (1) |
| `optimization_opportunity` | a Lighthouse audit reports estimated savings (above a threshold) in ≥ 2/3 of the runs. The savings are Lighthouse's simulation, not a guarantee | 0.7 (all runs), 0.5 |
| `uncertain` | unstable series, too few runs to judge, or a metric that could not be measured (`perf.measurement_unavailable`) | 0.3 |
Severity: "poor" band → medium (high beyond 2× the poor threshold), "needs improvement" → low; opportunities by estimated savings. Thresholds are the Core Web Vitals / Lighthouse bands (`perf/catalog.py`, each with its
source); they are defined for **field** data and are applied to lab data as an indicator, which every finding states. The 1.6 MB payload limit and the stability rules (CV ≤ 10%, or a spread ≤ 15% of the "good" threshold, CLS range ≤ 0.02)
are A4 conventions, documented as such. A diagnostic audit (long tasks) is only reported when its metric (TBT) is itself beyond "good": a stray unattributable task on an optimized page is noise.

## 5. Measurement reliability
* **Controlled conditions:** runs are sequential (default 3, max 7), each in a fresh Chrome profile; the manager takes an **exclusive workload gate** (`workers/workload_gate.py`). Functional (A1), HCI (A2), security (A3), orchestrator and
  repair runs take the gate in *shared* mode; a measurement waits (bounded by `PERF_GATE_WAIT_SECONDS`) until none is running, and while it waits or measures new scans queue behind it. If other work does not finish in time the measurement is
  **refused** ("a performance measurement under load would be misleading") instead of producing numbers under load. An orchestrated run that selects A4, and a repair whose verification measures performance, also run alone.
  Verified with real threads and the real manager (the measurement does not start while another scan runs; a scan arriving meanwhile queues; the wait and the other scans are recorded in `controlled_conditions`).
* **Variability** is reported per metric: values, median (headline value), min, max, stdev, CV, range, `stable | unstable | insufficient_runs`. Real example (3 runs, slow benchmark): LCP 30,489 / 30,481 / 30,480 ms (CV 0.02%), TBT 1,755 / 1,761 / 1,749 ms.
  On an optimized page TBT was 0 / 104 / 113 ms (a spurious 150 ms task in 2 of 3 runs): reported as *unstable*, below the "good" band, so no finding.
* **Limits of the isolation:** the gate guards AutoFix's own workloads in this process; other programs on the machine can still disturb a run (the CPU benchmark index and Lighthouse's warnings, recorded per run, show it). Compare numbers only
  between runs on the same machine.

## 6. Quotas and limits
Concurrency 1; `PERF_AUDITS_PER_HOST_PER_HOUR` (8) and `PERF_AUDITS_PER_DAY` (40) (429 from the API); one run `PERF_RUN_TIMEOUT_SECONDS` (150, request-level 30–300); whole measurement `max_seconds` (partial results are reported on timeout); leases are always
released. Quotas are in-memory (reset on restart).

## 7. Optimization recommendations (Gemini), evidence-linked
`use_llm: true` sends the **measured findings** (no screenshots) to the model with numbered evidence facts (E1, E2, ...) taken from the Lighthouse runs. The model may explain and recommend, and **every recommendation must cite an evidence ref of that finding**.
Code rejects: unknown findings, recommendations without a valid evidence ref, numbers with a unit (time/size/percent) that are not in the measured data (within 6%), and business-impact promises (conversion, revenue, ranking, "guarantee").
Rejected or missing items fall back to the catalog/Lighthouse text, which is *also* linked to evidence refs (`explanation.source`: `llm:<provider>` or `catalog_and_lighthouse`). Scanner/page text is fenced as untrusted data and sanitized.
Without a provider the step reports `blocked`; on an LLM failure it degrades; findings and numbers are unaffected. **Real Gemini was attempted in this phase but the free-tier quota was exhausted (HTTP 429): the degraded path ran, no real recommendation text was produced**
(`experiments/phase6c/performance_report_slow_mobile_gemini_rate_limited.json`). The validation logic is tested with a scripted MOCK provider only.

## 8. Android (Phase 7)
`perf/android.py` defines the platform-specific contract: `AndroidPerformanceResult` (cold/warm start, frame jank, slow frames, peak memory, CPU, APK size — each `available` or not, with a reason), the `MobilePerformanceAdapter` protocol, `PLANNED_TOOLING`
(how Phase 7 intends to measure each: `am start -W`, `dumpsys gfxinfo`, `dumpsys meminfo`, `top`) and `AdbPerformanceAdapter`, which reports itself **unavailable** (`GET /api/performance/tools`) and returns no numbers. Nothing was measured on a device or emulator.

## 9. Repair integration (Phase 5 reuse)
`perf/repair_bridge.route_to_repair` produces a `RepairRequest` only if: the finding is a stable `optimization_opportunity` whose fix is plausible in **source** without a new dependency or binary asset (render-blocking scripts, static caching headers,
unsized images, late-discovered LCP image; minification, image resizing, compression, code splitting and server latency stay recommendations); `developer_approved=true`; an authorized Node/Express or React/HTML repository exists.
Verification (A7, independent of the repair model) is a **real before/after Lighthouse measurement in the same configuration**: `PerfCheck` is measured twice on the unmodified app (the problem must be present both times) and twice after the patch, plus build,
the project's tests, regression probes for the page, and a comparison of the other metrics (a patch that pushes another metric into the "poor" band or makes the page heavy is rejected). Criteria: render-blocking → **FCP improves by ≥ 10%**
(observed run-to-run variability ~1%); caching → estimated savings at most half; unsized images / late LCP image → the Lighthouse audit passes. A static **performance patch guard** rejects, before apply, patches that remove `<script>/<img>/<link>`
elements or hide content (`display:none`, `hidden`, `visibility:hidden`) instead of optimizing. Process sandbox only (loopback); nothing is merged or deployed automatically.
Real example (express-perf benchmark): `defer` on the blocking script → baseline FCP 919 ms, after 785 ms → verified; a patch deleting the script was rejected by the guard first.

## 10. API and orchestrator
`GET /api/performance/tools`, `POST /api/performance/runs` (400 attestation, 403 target, 429 quota), `GET /api/performance/runs/{id}`, `.../report`, `POST .../cancel`.
Orchestrator: select `a4_performance` for the tool `a4_performance.measure_pages` (target + a few visited pages, 1–3 runs); findings are held (never AIBV, never auto-confirmed) and the run executes alone (exclusive gate).

## 11. Running it
```powershell
cd backend
.\.venv\Scripts\python scripts\install_lighthouse.py                    # Lighthouse 13.7.0 into <repo>/tools (needs Node >= 22.19; Chrome = Playwright Chromium)
.\.venv\Scripts\python scripts\run_perf_demo.py --profile both --runs 3 # slow + optimized benchmark, REAL Lighthouse -> experiments/phase6c/
.\.venv\Scripts\python scripts\run_perf_demo.py --profile blank         # unmeasurable page -> metrics unavailable
.\.venv\Scripts\python scripts\run_perf_demo.py --profile hang          # timeout -> process tree killed
.\.venv\Scripts\python scripts\run_perf_demo.py --profile slow --form-factor desktop --runs 2
.\.venv\Scripts\python scripts\run_perf_demo.py --explain gemini        # BLOCKED without a key; degraded when rate-limited
```
Benchmark: `benchmark/perf/server.py` (slow / optimized / blank / hang), `benchmark/repair/express-perf`, ground truth `benchmark/ground_truth/perf_faults.json`. Outputs: `experiments/phase6c/` (normalized reports, the reduced raw Lighthouse output of run 1, evaluations).

## 12. Results so far (honest)
* Real Lighthouse 13.7.0 on Chrome 159, mobile profile (Moto G Power emulation, simulated 150 ms RTT / 1.6 Mbps / CPU ×4), 3 runs: the deliberately **slow** site gave LCP 30.5 s, TBT 1.75 s, FCP 3.6 s, CLS 0.199, 8.8 MB over 19 requests;
  the **optimized** control gave LCP 0.75 s, CLS 0, 5 KB over 4 requests. **17 of 17** seeded faults were found with the expected class, and **0** defects / 0 unexpected findings on the control. The ground truth was extended once after the first run
  with five consequences of the same seeds (documented in the file); one extra audit (`lcp_discovery`) is tolerated, not expected. **Same-author benchmark:** this shows detection of faults the sites were built to contain, not general accuracy.
* On the desktop profile only 15 of the 17 are reported (FCP and TTI fall inside their "good/poor" bands there): results are profile-dependent; the ground truth is defined for the mobile profile.
* A page Lighthouse cannot paint (`/blank`) gave NO_FCP and unavailable metrics; a page that never answers hit the timeout and the process tree was killed.
* In the express-perf benchmark the seeded layout shift did **not** register in Lighthouse's CLS (Chrome held the first paint until the image arrived, so nothing shifted after paint): the unsized-image fix is therefore verified by the Lighthouse
  `unsized-images` audit (fail → pass), not by a CLS change.
* Real Gemini recommendations were **not** obtained (HTTP 429 quota); no human review of recommendation quality.

## 13. Limitations
* Lab data with simulated throttling on one machine: not real devices or networks, not real users; field data unavailable; INP not measurable. Core Web Vitals thresholds are applied to lab data as indicators.
* Cold-cache page load only (no login, no interaction, no repeat visits, one viewport/profile per run). Caching improvements affect repeat visits, which a cold-load audit cannot show (the audit's estimate is used for verification).
* Estimated savings are Lighthouse simulations and overlap; they are not additive and not guarantees.
* The scope proxy adds constant latency; other programs on the machine can still disturb a run (CPU benchmark index and warnings are recorded); the workload gate only coordinates AutoFix's own jobs in this process; quotas are in-memory.
* UI/repair: only source-level fixes without new dependencies or binary assets are repairable; verification covers the measured audit/metric, tests and regression probes, not visual quality; a human reviews the diff.
* Android performance is an interface only (Phase 7). Docker was not available, so the repair sandbox is the process backend (loopback).
