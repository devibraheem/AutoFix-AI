# AIBV v2 - pre-registration (written 2026-12-06, BEFORE v2 was run on held-out-3)

**"Perfect" is not a testable claim and is not claimed.** The goal is narrower and testable: match the best simple method's accuracy
with fewer tests, and keep repair safe. The approved AIBV (v1: `P(t) = G/[C(1+N)]`, guaranteed gain, hand-written matrix) is NOT
modified; v2 is a separate configuration. Everything here was decided after seeing dev, held-out-1 and held-out-2 results, so those
sets can only be used for LEARNING (the matrix) and never for judging v2. Judging set: held-out-3, 37 new cases
(`benchmark/ground_truth/aibv_phase9c_cases.json`), new instances of the same taxonomy plus two harder shapes (an API failing its first
three requests, an intermittent API). Same author as the validator: not independent.

## What v2 changes (three changes, each motivated by a diagnosed failure)
1. **Deterministic tests run once** (`deterministic_once`): `network_inspection`, `console_inspection`, `action_trace_verification`, `expected_behavior_check` read stored data or declared expectations; a second run cannot differ. (Failure seen in Phase 9b: re-runs made the repair gate reject confirmed defects.)
2. **Expected gain** (`gain_mode="expected"`): G is the Jaccard-distance gain of the matrix cells instead of "guaranteed pairs only". The formula keeps its form `G/[C(1+N)]`. (Failure seen in Phase 9: AIBV stopped at `uncertain` on agent mistakes because no test was *guaranteed* to help.)
3. **Learned rule matrix** (`learn.fit_cells`): each (test, cause) cell = outcomes observed in the 97 labelled dev + held-out-1 + held-out-2 cases (exhaustive runs); unobserved pairs fall back to the hand-written cell. (The learned cells show the hand matrix was wrong for intermittent infrastructure failures: replay `reproduced` and retest `persists` do occur under an environment failure.)

Ablations also run: `v2_no_learn` (changes 1+2, hand matrix), `v2_learn_only` (changes 1+3, guaranteed gain).

## Predictions
* P1: v2 recovers the agent-mistake cases (at least 5 of 6) because the evidence tests are no longer skipped.
* P2: v2 keeps at least 11 of 13 defects repair-eligible.
* P3: v2's mean tests are about equal to fixed order's (within +-0.5), not clearly lower; its accuracy will not exceed exhaustive's by more than 2 cases.
* P4: the learned matrix turns the intermittent-API mislabels (`agent_mistake`) into `uncertain` or correct, not into `confirmed_defect`.
* P5: undeclared expected-behaviour cases and the "fails first three requests" case stay wrong or `uncertain` (undecidable for these tools).

## Success rule (all must hold on held-out-3, definite cases)
(a) correct decisions within 1 case of exhaustive and not below fixed order minus 1; (b) mean tests below exhaustive and at most fixed order + 0.5; (c) unsafe repair approvals not above fixed order; (d) defects repair-eligible not below fixed order minus 1; (e) wrong definite labels not above fixed order + 1.
If all hold: "v2 matches the best simple method with fewer tests than exhaustive on this benchmark". Otherwise v2 failed. Either way the numbers are reported.

## Protocol
One run (the servers are deterministic; Phase 9 showed no variation across repetitions). Methods: exhaustive, approved `aibv`, v2 and its two ablations, fixed order, random (10 seeds), replay only, B1 direct LLM, B6 information gain (uniform; and calibrated on the same 97 training cases, so the comparison is fair). Primary comparisons, Holm-adjusted together: v2 vs `aibv`, v2 vs fixed order, v2 vs exhaustive (exact McNemar, bootstrap CI).

## Outcome (added after the run; the sections above were not changed)
Held-out-3, 35 definite cases, one run, source `experiments/phase9c/SUMMARY.md`:

| Method | Correct | Wrong | Uncertain | Defects repair-eligible (of 13) | Unsafe approvals | Mean tests | Mean cost |
|---|---|---|---|---|---|---|---|
| approved `aibv` (v1) | 18 | 3 | 16 | 11 | 2 | 2.24 | 98.3 |
| fixed order | 23 | 3 | 11 | 11 | 2 | 3.19 | 87.1 |
| exhaustive | 23 | 3 | 11 | 11 | 2 | 4.84 | 152.5 |
| **AIBV v2 (all three changes)** | **12** | 0 | 25 | **0** | 0 | 4.68 | 138.1 |
| v2 without the learned matrix (changes 1+2) | 23 | 3 | 11 | 11 | 2 | 4.08 | 119.5 |
| v2 learned matrix + guaranteed gain | 8 | 0 | 29 | 0 | 0 | 1.05 | 79.6 |

* **v2 failed the pre-registered success rule** (a: accuracy, b: tests, d: defects repair-eligible failed; c, e held). Accuracy difference v2 vs fixed order -0.31 (CI [-0.46, -0.17], McNemar p = 0.001, Holm 0.003); vs exhaustive the same; vs v1 -0.17 (CI [-0.37, 0.06], p = 0.21).
* **What worked: changes 1 + 2 together** (`v2_no_learn`): agent mistakes 6/6 (v1: 1/6), 23/35 correct, equal to fixed order and exhaustive, 11/13 defects repair-eligible. It is NOT cheaper than fixed order (4.08 vs 3.19 tests; cost 119.5 vs 87.1). So the first two changes repair the accuracy loss of v1 but add no advantage over the simple fixed order.
* **What failed: the learned matrix** (change 3). All 13 defects ended `uncertain` (stop reason: test budget used up). Cause: the learned environment-failure cell contains `reproduced` (replay) and `persists` (retest), because the intermittent API cases produce exactly those outcomes. A persistent defect then looks identical to an intermittent infrastructure failure on those tests, so the engine never commits. The learned matrix is honest about what these tests can show, and it is useless as a decision rule: the tests cannot separate a persistent defect from an intermittent failure. Fixing that needs a new test (e.g. repeated replays that measure a failure rate), not a better matrix.
* Predictions: P1 yes (6/6). P2 no for full v2 (0/13), yes for `v2_no_learn` (11/13). P3 no (4.68 tests vs fixed order 3.19). P4 partly: the intermittent cases went to `uncertain`, not to `confirmed_defect`, under full v2 (but the persistent defects went there too). P5 yes.
* **v1 is dominated** on held-out-2 and held-out-3: fixed order was more accurate (+5 cases on each) and had lower normalised cost (87 vs 98 on held-out-3), although v1 runs fewer tests (2.24 vs 3.19) because it prefers expensive live tests first.
* Not done: a repeated-replay test or any further tuning on held-out-3. Held-out-3 is now used.
