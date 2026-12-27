# Phase 9b - pre-registration of the AIBV variant experiment

Written on 2026-12-06 **before** any variant was run on the held-out-2 cases. The approved AIBV (`P(t) = G(t) / [C(t)(1+N(t))]`,
guaranteed gain, no final test) is NOT modified; its code path and defaults are unchanged (unit tests cover that). Variants are separate,
named and experimental.

## Why this experiment
Phase 9 showed AIBV stops with `uncertain` when no test has *guaranteed* gain (agent mistakes 1/8 correct vs 8/8 for fixed order).
The two variants below were designed after seeing those held-out-1 results, so held-out-1 can no longer test them. The 37 new
held-out-2 cases (`benchmark/ground_truth/aibv_phase9b_cases.json`) were written before the variants were run, with different
shapes (see its note), same taxonomy. They share an author with the validator: not independent.

## Variants (all keep the engine, tools, costs, confirmation phase and repair gate of AIBV)
| Name | Change |
|---|---|
| `aibv_eg` | G is replaced by the *expected gain*: for each pair of remaining hypotheses the Jaccard distance of their predicted outcome sets (a guaranteed pair counts 1, an overlapping pair a fraction). Formula form `G / [C(1+N)]` unchanged. |
| `aibv_lt` | when no test has positive gain but several hypotheses remain, run **one** last not-yet-run test that could still separate some of them (the cheapest), then decide. |
| `aibv_eg_lt` | both. |

## Predictions (stated in advance)
* P1: `aibv_lt` raises held-out-2 accuracy over approved `aibv`, mainly on agent mistakes, for at most about one extra test on average.
* P2: `aibv_eg` changes little or lowers accuracy (a fractional gain keeps almost every test "useful", so the stopping behaviour stays similar).
* P3: no variant beats fixed order on accuracy.
* Success for a variant: held-out-2 accuracy within 2 cases of fixed order AND fewer mean tests than fixed order AND unsafe repair approvals not higher than approved AIBV.
* Failure: anything else. Results are reported either way.

## Protocol
One repetition (Phase 9 showed zero variation across repetitions because the servers are deterministic). Methods: approved `aibv`, the three
variants, fixed order, exhaustive, B6 (uniform and dev-calibrated), random (10 seeds), replay only, B1 direct LLM. Primary table: held-out-2.
Dev and held-out-1 are re-run and reported as descriptive only (the variants were motivated by them). Comparisons made: each variant vs
`aibv` and vs fixed order (6), exact McNemar with Holm adjustment, bootstrap CI for differences.

## Outcome (added after the run; the sections above were not changed)
Held-out-2 (35 definite cases), source `experiments/phase9b/SUMMARY.md`:

| Method | Correct | Wrong | Defects approved for repair (of 13) | Unsafe repair approvals | Mean tests |
|---|---|---|---|---|---|
| approved `aibv` | 18 | 3 | 11 | 2 | 2.22 |
| `aibv_lt` | 20 | 3 | 11 | 2 | 2.49 |
| `aibv_eg` (= `aibv_eg_lt`) | 19 | 3 | **2** | 0 | 5.19 |
| fixed order | 23 | 4 | 11 | 3 | 3.14 |

* **No variant met the pre-registered success rule** (within 2 cases of fixed order, fewer tests than fixed order, no more unsafe approvals than AIBV).
* P1 (`aibv_lt` helps): partly. +2 correct cases (agent mistakes 1/6 -> 3/6) for +0.27 tests; accuracy difference +0.057, bootstrap CI [0.0, 0.14], McNemar p = 0.5 (Holm 1.0): **not distinguishable from no effect** with 35 cases. Fixed order remained ahead by 3 cases.
* P2 (`aibv_eg` changes little or lowers): confirmed in a worse way than predicted. Accuracy +1 (agent mistakes 6/6, but declared expected-behaviour cases 0/8), tests 5.19 (more than fixed order and exhaustive) and **only 2 of 13 defects remained repair-eligible**. The "0 unsafe approvals" figure is an artefact of approving almost nothing.
* P3 (no variant beats fixed order): confirmed.
* **Cause of the `aibv_eg` failure (diagnosed on one case, trace re-run):** an expected gain stays positive for overlapping cells, so the variant re-runs `network_inspection` and `action_trace_verification`, tests that re-read stored evidence and can never change their answer. The repair gate requires each confirming test to have exactly one outcome, so the repeated runs make it report "confirmation did not corroborate the defect". This is a flaw in how the variant was specified (no rule against re-running deterministic tests), not evidence about the expected-gain idea itself.
* Not done, deliberately: fixing `aibv_eg` and re-running on held-out-2. That would tune on the set that exposed the flaw. A corrected variant needs a pre-registered rerun on new cases (held-out-3).
* Descriptive (variants were motivated by these sets): held-out-1: approved AIBV 18/36, `aibv_lt` 21/36, `aibv_eg` 21/36 with 2/12 defects repair-eligible, fixed order 25/36. Dev: AIBV 13/20, `aibv_lt` 13/20, `aibv_eg` 16/20 with 2/11 repair-eligible, fixed order 17/20.
