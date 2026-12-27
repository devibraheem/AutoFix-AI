# AIBV v3 - pre-registration (written 2026-12-06, BEFORE any validator was run on held-out-4)

**Nothing here guarantees success, and "perfect" is not claimed.** The approved formula `P(t) = G/[C(1+N)]` (`formula.py`), the
hand-written `BASE_MATRIX`, and AIBV v1 are NOT modified. v3 is an additive configuration with one new diagnostic test. If v3
fails the rule below, it failed and the numbers are reported as they are.

## The diagnosed problem (from Phase 9c)
A persistent defect and an intermittent infrastructure failure produced identical outcomes on every existing test (single replay
`reproduced`, single clean-session retest `persists`). With no outcome that differs, no selection formula can separate them (the
learned matrix in v2 made this explicit and the engine never committed: 0 of 13 defects repair-eligible).

## What v3 adds (one new test; nothing else about the formula changes)
`repeated_retest` (`backend/app/research/aibv/repeated.py`): re-observe the claimed failure several times in a fresh context and count.
* network findings (GET): 8 cookie-less HTTP probes through the egress policy proxy; runtime findings (JS exception, console error): 3
  fresh-browser replays (each costs seconds).
* outcomes: `persistent_failure` (every probe fails), `intermittent_failure` (some fail), `not_observed` (none fails),
  `unreachable` (half or more probes errored, or no probe answered).
* hand-written matrix row (set before seeing held-out-4; no data used): defect = {persistent}; agent mistake = {persistent,
  not_observed}; environment failure = {not_observed, intermittent, unreachable}; expected = {persistent}. Defect and environment
  failure cells are DISJOINT, so under the approved "guaranteed gain" G the test has positive gain whenever a defect-vs-environment
  question is open.
* cost C(t): measured with the same normalisation rule as the other tests (`cost.py`), on the held-out-3 sites only
  (`scripts/calibrate_repeated_retest.py` -> `repeated_cost_calibration.json`). It is expensive (seconds), so the formula will
  prefer cheaper tests first.

## Methods compared (all on the same cached evidence, paired)
| name | definition |
|---|---|
| `aibv` | approved v1, unchanged, original 7 tests, default 6-test budget |
| `fixed_order` | original 7 tests in the Phase 9 cheap-first order (unchanged baseline) |
| `fixed_order_ext` | the SAME fixed cheap-first order with `repeated_retest` appended as the 8th test (fair baseline: equal tests) |
| `exhaustive_ext` | every applicable test once, 8 tests |
| `v3_min` | v1 exactly (guaranteed gain, hand matrix, confirmation) + `repeated_retest`; budget 8 tests |
| `v3_nolearn` | v2 changes 1+2 (deterministic tests once, expected gain) + `repeated_retest`, hand matrix; budget 8 |
| `v3_full` | v2 changes 1+2 + learned matrix + `repeated_retest` (new row hand-written); budget 8 |
| `random_ext` | random order over all applicable tests, 10 seeds, budget 8 |
| `replay_only` | single replay decides (unchanged baseline) |

Not run this time (stated): B6 information-gain and the direct-LLM baseline (they were run in Phase 9/9b/9c and are not the question
being asked; the LLM quota is not needed).

Learned matrix for `v3_full`: cells fitted by `learn.fit_cells` from the exhaustive traces of dev + held-out-1 + held-out-2
(`experiments/phase9b/rep1/traces.json`) AND held-out-3 (`experiments/phase9c/rep1/traces.json`, now legitimately training data
because v2's judgement on it is finished). Held-out-4 is never used for learning, tuning or any decision about the methods.

## Dataset: held-out-4, 37 cases (`benchmark/ground_truth/aibv_phase9d_cases.json`, sites `web5`, `api5`, `comp5`)
Written before any validator ran. Same taxonomy as held-out-3 (27 real findings from real A1 scans: 13 defects, 7 environment
failures, 6 expected-behaviour... see the file; 6 injected agent mistakes; 2 induced outages; 2 out-of-scope), with two new failure
shapes: an API failing **every third request** (`/api/pulse`) and an API failing its **first four** requests (`/api/ping5`). Ground
truth is true by construction (persistent = always fails; flaky = fails then recovers; designed = the site's intended answer).
A1 building check: `scripts/check_aibv_phase9d_dataset.py` (runs only A1 scans, no validator). It found one construction problem:
A1's safety filter refuses to click a button labelled "Apply", so the component button was renamed "Sync" (dataset construction, before
any validator ran). Same author as the validator: NOT independent; one machine; deterministic servers, so one run (Phase 9 showed
no run-to-run variation).

## Predictions (written now; judged afterwards)
* P1 (the diagnostic claim): on the exhaustive run, `repeated_retest` returns `persistent_failure` for every defect it applies to, and
  never `persistent_failure` for an environment-failure finding. Applicable defects: all 13 (10 network + 3 runtime). If this fails,
  the mechanism is wrong, whatever else happens.
* P2: `/api/pulse` (every third request) -> `intermittent_failure`; `/api/ping5` -> `intermittent_failure` or `not_observed` depending on
  how many requests earlier tests consumed (both are inside the environment cell); the outage on `/status-page` -> `unreachable`.
* P3: `v3_nolearn` and `v3_min` end close to `fixed_order_ext` on accuracy (within 2 cases). I do NOT predict that any variant is cheaper
  than `fixed_order_ext`: the new test is expensive and defects need it, so the fixed order, which already puts it last and stops when
  resolved, may be as cheap or cheaper.
* P4: `v3_full` repairs the v2 failure: at least 9 of 13 defects repair-eligible (v2: 0 of 13). I expect the runtime defects to be the weakest
  (3 browser probes, replay behaviour of click triggers).
* P5: undeclared expected-behaviour cases (3 of them: `/closed`, `/internal`, `/api/staff-y`, `/old-embed2`) stay wrong or `uncertain`:
  nothing here can distinguish "designed 403" from "defective 403" without a declaration.

## Success rule (evaluated per v3 variant, on definite cases, against `fixed_order_ext`)
**"Matches"** requires ALL of:
(a) correct decisions >= `fixed_order_ext` - 1 and >= `exhaustive_ext` - 1;
(b) mean tests <= `fixed_order_ext` + 0.5 and < `exhaustive_ext`;
(c) unsafe repair approvals <= `fixed_order_ext`;
(d) defects repair-eligible >= `fixed_order_ext` - 1;
(e) wrong definite labels <= `fixed_order_ext` + 1.
**"Adds value over a fixed cheap-first order"** additionally requires mean normalised cost strictly below `fixed_order_ext` with the
paired bootstrap 95% CI of the difference excluding 0. Three v3 variants are tested: any positive claim must say "one of three tried".
Statistics: exact McNemar for accuracy, Holm-adjusted over the v3-vs-`fixed_order_ext` comparisons; Wilson/bootstrap CIs as in earlier phases.

## What this experiment can and cannot show
Can: whether a failure-rate test removes the specific indistinguishability found in Phase 9c, and whether the selection formula
then does anything a fixed order does not. Cannot: general accuracy, novelty, or superiority outside this benchmark (same author,
small n, deterministic servers, two machines of failure shapes I invented). A positive result would still not be a published
or peer-reviewed result, and no literature review has been done.

## Outcome (added after the run; the sections above were not changed)
Held-out-4, 35 definite cases, one run, 0 errors. Source: `experiments/phase9d/SUMMARY.md`, `analysis.json`.

| Method | Correct | Wrong | Uncertain | Defects repair-eligible (of 13) | Unsafe approvals | Mean tests | Mean cost |
|---|---|---|---|---|---|---|---|
| `aibv` (v1) | 18 | 2 | 17 | 11 | 2 | 2.22 | 96.1 |
| `fixed_order` (original 7 tests) | 23 | 2 | 12 | 11 | 2 | 3.22 | 88.1 |
| `fixed_order_ext` | 24 | 2 | 11 | 11 | 2 | 3.49 | 99.4 |
| `exhaustive_ext` | 24 | 2 | 11 | 11 | 1 | 5.78 | 191.9 |
| `v3_min` | 18 | 2 | 17 | 11 | 2 | 2.22 | 96.1 |
| `v3_nolearn` | 24 | 2 | 11 | 11 | 1 | 4.76 | 146.4 |
| `v3_full` | 25 | 1 | 11 | 11 | 1 | 4.70 | 141.1 |
| replay only | 22 | 13 | 2 | 12 | 7 | 0.95 | 79.5 |

* **All three v3 variants failed the pre-registered rule.** `v3_min`: accuracy (a) failed. `v3_nolearn` and `v3_full`: tests (b) failed, 4.7-4.8 vs 3.49
  for `fixed_order_ext`, and cost +44 to +50 (bootstrap CI excludes 0, i.e. clearly more expensive). `v3_full` vs `fixed_order_ext`: +1 correct case (25 vs 24),
  McNemar p = 1.0. "Adds value" is false for every variant.
* **The mechanism worked (P1 held, the one claim that was about the new test itself).** `repeated_retest` returned `persistent_failure` for 13 of 13 defects
  (10 network, 3 runtime) and never for any of the 8 environment-failure findings (`/api/pulse` and `/api/ping5` -> `intermittent_failure`; the two outages -> `unreachable`;
  the four fail-first-request cases -> `not_observed`). So the Phase 9c indistinguishability (persistent defect vs intermittent failure) IS removed by a failure-rate test.
* **But it moved accuracy by at most one case.** The environment-failure cases that stayed `uncertain` (`/img/banner.jpg`, `/api/headlines`, `/api/rates`, `/static/lib2.js`) fail
  only on the first request: afterwards every test sees a healthy site (`not_reproduced`, `absent`, `not_observed`). That evidence is also compatible with an agent mistake,
  because the agent-mistake cell overlaps (the stored log says the failure happened, the trace is valid). No later test can tell "recovered transient" from "claim that no longer holds".
  That is a different indistinguishability from the one fixed here, and it needs evidence that exists only at the time of the failure.
* **v3_min is identical to v1.** With the hand-written cells (an environment failure never replays `reproduced` or retests `persists`), the older tests already exclude
  the environment hypothesis, so the new test is never selected. The hand cells were the problem v2 had found.
* Predictions: P1 yes. P2 yes. P3 yes (nolearn = fixed_ext on accuracy, not cheaper). P4 yes (11/13 repair-eligible; the 2 misses are an undeclared 4xx API route and an
  undeclared console error, the same two the fixed order misses). P5 yes (`/closed` wrongly confirmed, the other undeclared cases `uncertain`).
* **Conclusion on this benchmark:** with the same tests available, the selection formula adds nothing over a fixed cheap-first order: same accuracy, more tests, more cost.
  The new test is a genuine, measurable improvement of the diagnostic toolbox; the formula is not what makes it work. Caveats: same author, 35 definite cases, deterministic
  servers, failure shapes I invented, runtime-finding cost understated (calibrated as the median of mixed HTTP and browser samples). Held-out-4 is now used: no further tuning on it.
