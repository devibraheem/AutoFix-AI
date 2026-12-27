# AIBV - Adaptive Independent Bug Validation (A5): specification

**Status: proposed methodology. Nothing here is claimed to be original or superior.** No literature review has
been done yet (see §9) and the experiments are tiny (§8). The prioritisation formula is an **experimental
heuristic**, not a proven result.

Code: `backend/app/research/aibv/` (LLM-free). Agent wrapper: `backend/app/agents/validation_agent/agent.py`.

## 1. Problem
A1 reports *suspected* defects. A suspected defect may be (D) a genuine defect, (A) an artefact of the agent's
own execution, (E) a transient/infrastructure failure, or (X) expected behaviour. AIBV decides which, using
independent diagnostics instead of trusting the reporting agent, and only then permits automatic repair.

## 2. Fault model (operational definitions)
| Cause | Operational meaning (what independent diagnostics can observe) |
|---|---|
| D `defect` | the failing behaviour persists when re-observed independently of the original agent |
| A `agent_mistake` | the observation is an artefact of the agent: unsupported claim, invalid/unsafe action, stale state, control that does not exist |
| E `environment_failure` | the failure vanishes, flickers, or the origin is unavailable when re-observed |
| X `expected_behavior` | behaviour matches a declared (or presumed) expectation |

A **hypothesis** is a non-empty *set* of causes holding simultaneously (D and X are mutually exclusive), giving
11 hypotheses over {D,A,E,X}. Parsimony: the *current set* R is the set of **minimum-cardinality hypotheses
consistent with all outcomes so far**. Singletons are tried first; multi-cause hypotheses appear only when no
singleton explains the evidence. If nothing explains it, evidence is *contradictory* -> `uncertain`.

## 3. Formula (approved, unchanged)
```
P(t) = G(t) / [ C(t) * (1 + N(t)) ]
```
* **G(t)** - number of unordered pairs {h1,h2} in R whose predicted outcome sets for t are **disjoint**
  (guaranteed distinguishable). A hypothesis predicts the union of its causes' cells (§4), restricted to the
  outcomes t can produce for *this* finding (feasible set). Overlapping predictions are never counted.
  If the restriction empties a hypothesis' prediction it is treated as unconstrained (cannot be eliminated).
* **C(t)** - measured cost, normalised (§5), strictly positive.
* **N(t)** - previous attempts of t in the same diagnostic context `(finding_id, test_id)`, counted independently
  per context.

`priority(G, C, N)` rejects non-finite G, C <= 0 and non-integer/negative N (`formula.py`).

## 4. Diagnostic rule matrix
Cells = outcomes the test may produce if the cause holds (`matrix.py`, `BASE_MATRIX`). These are **modelling
assumptions, not measurements**.

| Test (real tool) | Outcomes | D | A | E | X |
|---|---|---|---|---|---|
| `network_inspection` (stored network log) | supported, unsupported, policy_blocked | supported | supported, unsupported, policy_blocked | supported | supported |
| `console_inspection` (stored console log) | supported, unsupported | supported | supported, unsupported | supported | supported |
| `action_trace_verification` (A1 action history) | trace_valid, trace_fault_found | trace_valid | trace_valid, trace_fault_found | trace_valid | trace_valid |
| `expected_behavior_check` (declared expectations only) | violates_spec, allowed_by_spec | violates_spec | violates_spec, allowed_by_spec | violates_spec | allowed_by_spec |
| `independent_replay` (fresh Chromium, claim re-derived, control re-located by text) | reproduced, not_reproduced, intermittent, trigger_missing, replay_infra_failure | reproduced, intermittent | not_reproduced, trigger_missing | not_reproduced, intermittent, replay_infra_failure | reproduced |
| `clean_session_retest` (cookie-less direct HTTP GET; clean-context reload for runtime errors) | persists, absent, unreachable | persists | persists, absent | absent, unreachable | persists |
| `environment_health_check` (3 live probes of the origin) | healthy, degraded, down | healthy | healthy | healthy, degraded, down | healthy |

Guaranteed-distinguishable pairs over the four singletons (computed, tested): replay 3, clean-session 2,
expected-behaviour 2, all one-sided tests 0. One-sided tests (network/console/trace/health) can never be
*guaranteed* to separate anything because agent mistakes and recovered failures may leave them clean; the
`partial_gain` (pairs whose predictions merely differ) is logged for research and used only by the
`possible` ablation.

**Independence.** Replay launches a new browser process/context through the policy proxy, never reuses the
agent's selector/index, compares failures by path + status class (not the agent's wording), refuses to click
destructive-looking controls, and uses only safe HTTP methods. Evidence-based tests are labelled as reading the
agent's own records and are used as consistency checks, not as independent confirmation.

## 5. Cost model
Measured by `scripts/calibrate_aibv_costs.py` (>= 3 real executions per test on real findings; raw samples in
`cost_calibration.json` with Python/OS/Chromium provenance).
`C(t) = (median_t + 0.05 s) / (min_u median_u + 0.05 s)` - cheapest test = 1.0; the 0.05 s floor models per-test
overhead and keeps C > 0. Without a calibration file costs fall back to uniform 1.0 and the trace says
`uniform-uncalibrated`. Measured on the development machine (2026-12-03): replay 84.0, health 40.0, clean-session
35.0, network 1.10, console 1.18, trace 1.00, expectation 1.00. These are machine/workload specific.

## 6. Algorithm
```
validate(finding):
  if category in {UX, SECURITY} or source in {A2, A3}: return UNCERTAIN("out of scope"), no tests   # never auto-confirmed
  universe <- {D,A,E,X};  remove X if kind is a "universal invariant" and no expectation declared   # recorded assumption
  feasible[t] <- t.feasible(finding)  (None => inapplicable)
  loop:
    R <- min-cardinality hypotheses consistent with aggregated outcomes
    if R empty or contradiction:            stop(contradictory_evidence)
    if |R| == 1:                            stop(resolved)
    if tests >= max_tests or cost >= max_cost: stop(budget)
    cands <- { t : feasible, attempts(finding,t) < max_attempts_per_test }
    for t in cands: G <- gain(t,R); P <- G / (C(t) * (1 + N(finding,t)))
    t* <- argmax P over G>0 ; tie-break: higher G, lower C, smaller test id        # deterministic
    if none: stop(no_informative_test)
    outcome <- run t* (real tool); attempts(finding,t*)++ ; record trace step
    repeated outcomes of one test that disagree -> "intermittent" (if feasible) else contradiction
  decision <- UNCERTAIN unless the causes common to ALL hypotheses in R are non-empty;
              primary = first common cause in order D, A, E, X; the rest are reported as secondary causes
  if decision == CONFIRMED_DEFECT: confirmation phase (may only DOWNGRADE):
      run replay, clean-session, health, network inspection if not yet run; recompute R and decision
  repair_eligible <- decision == CONFIRMED_DEFECT and R == {{D}} and category in {functional, runtime_error}
                     and kind in {http_error, api_error, resource_error, js_exception}
                     and replay==reproduced and clean-session==persists and health==healthy and network==supported
  return decision, trace
```
Stopping conditions: single hypothesis, contradiction, no informative test, `max_tests` (default 6),
`max_cost` (optional), retry limit `max_attempts_per_test` (default 2). `confidence` in the schema is an
**ordinal evidence-sufficiency score, not a probability**.

Decision classes: `confirmed_defect`, `agent_mistake`, `environment_failure`, `expected_behavior`, `uncertain`.
Uncertain keeps `remaining_hypotheses` and never enables repair.

**Assumption "universal invariants".** A failing same-origin page/link (status not 401/403), missing script/
stylesheet/resource, uncaught JS exception, API 5xx, navigation or network failure is *presumed* unintended
unless the user declares an expectation covering it (then X stays a hypothesis and `expected_behavior_check`
applies). Intentionally broken pages without a declaration would therefore be confirmed as defects (see
`test_same_404_without_declaration...`). 401/403, API 4xx and `console.error` keep X, so they end `uncertain`
unless declared.

## 7. Research trace
Every step records: phase, hypotheses before/after, all candidate tests with G, C, N, P (and the logged partial
gain), the selected test, its gain/cost/previous attempts/priority score, the observed outcome (and aggregated
outcome), duration, tool details, contradiction flag; the result adds decision, secondary causes, assumptions,
stop reason, repair blockers, totals, cost source, config and the formula text. Real traces:
`experiments/phase3/traces/*.json`. Example (real run, broken link `/missing-page`):
```
#1 selection clean_session_retest : G=1 C=35.03 N=0 P=0.0285 -> persists    R: [defect, agent_mistake, environment_failure] => [defect, agent_mistake]
#2 selection independent_replay   : G=1 C=84.03 N=0 P=0.0119 -> reproduced  R: [defect, agent_mistake] => [defect]
#3 confirmation environment_health_check -> healthy ; #4 confirmation network_inspection -> supported
decision=confirmed_defect repair_eligible=True
```
An agent-mistake claim that the strict formula could not resolve (real run):
```
#1 selection clean_session_retest : G=1 C=35.03 N=0 P=0.0285 -> absent   R: [D,A,E] => [agent_mistake, environment_failure]
no informative test (A vs E overlap under every test) -> decision=uncertain
```
The exhaustive baseline resolves the same claim because `network_inspection` returns `unsupported`
(exclusive to A) - a test the strict formula never selects (G=0).

## 8. Experiments actually run (descriptive only)
`scripts/run_aibv_benchmark.py`; results `experiments/phase3/results.json`. 22 cases: 11 real A1 findings on the
faulty site (all documented defects), 3 real findings on a "validation" site (one transient failure, one declared
404, one undeclared 403), 5 **injected** agent-mistake claims, 1 induced outage, 2 out-of-scope (UX / security)
claims. Ground truth is in `benchmark/ground_truth/aibv_cases.json`, read only by the evaluator.

| strategy | exact label acc. | uncertain | wrong label | false confirmations | unsafe repair approvals | defects approved for repair | mean tests | mean cost (norm.) |
|---|---|---|---|---|---|---|---|---|
| exhaustive | 17/20 | 5 | 0 | 0 | 0 | 9/11 | 4.59 | 146.5 |
| **AIBV (strict G)** | 13/20 | 9 | 0 | 0 | 0 | 9/11 | 2.36 | 102.3 |
| AIBV without confirmation | 13/20 | 9 | 0 | 0 | 0 | 9/11 | 1.55 | 83.8 |
| AIBV `possible` gain (ablation) | 6/20 | 16 | 0 | 0 | 0 | 0/11 | 4.45 | 51.1 |
| fixed order | 17/20 | 5 | 0 | 0 | 0 | 9/11 | 2.64 | 69.3 |
| random (seeds 0-2) | 51/60 | 15 | 0 | 0 | 0 | 27/33 | 3.09 | 107.3 |
| replay only | 14/20 | 2 | 6 | 2 | 2 | 9/11 | 0.91 | 76.4 |
| direct LLM | not run (interface only) | | | | | | | |

What this shows and does **not** show:
* AIBV used fewer tests than exhaustive validation but was **less accurate** (more `uncertain`) and **not cheaper
  than fixed order**. The data give no support for claiming AIBV is superior.
* All strategies except replay-only produced no wrong definite label and no unsafe repair approval on these
  cases. Replay-only made 6 wrong labels: it approved 2 non-defects for repair (the intentional `/legacy` 404 and
  `/members` 403 reproduce faithfully, so a replay alone cannot tell designed behaviour from a defect) and
  labelled 4 injected agent-mistake claims `environment_failure` (a non-reproduced claim is not necessarily
  environmental).
* `possible` gain spent its budget re-running cheap one-sided tests (their cost is ~80x lower than replay, the
  `(1+N)` factor only halves their priority), reaching the replay too late. An observation about the formula
  under calibrated costs, not a bug fix target in this phase.
* n=22, one run, hand-built sites, injected mistakes, no statistics: descriptive only.
* The recovered transient failure ended `uncertain` (A vs E indistinguishable after recovery) - safe, but AIBV
  did not label it `environment_failure`.

## 9. Limitations and open questions
1. Matrix cells are assumptions. A finer fault model (splitting agent mistakes into claim/action/state modes)
   would make one-sided tests guaranteed-distinguishing for sub-modes; **not done** to avoid tuning on this tiny
   benchmark - candidate future work.
2. Strict (disjoint) gain systematically ignores tests that can only *confirm* one cause. Whether that trade
   (safety, never assuming distinction) is worth the lost accuracy needs larger experiments.
3. Operational definitions: a persistent site-wide outage or a defect that only appears intermittently is
   misclassified by construction; health check + confirmation phase mitigate the first, not the second.
4. Presumption of universal invariants can confirm intentionally broken pages when expectations are undeclared.
5. Cost calibration is machine- and workload-specific (one Windows machine, local servers, no network latency).
6. Only A1 web findings are supported; Android, HCI and security findings are explicitly out of scope.
7. **No literature review has been performed.** Related areas to review before any originality statement:
   model-based diagnosis with multiple faults (e.g. de Kleer & Williams 1987; Reiter 1987 - cited from memory,
   to be verified), active/adaptive test selection and information gain, flaky-test and test-failure triage
   research. Until then AIBV is only a candidate methodology.
