# AIBV baselines

All run through the same tools, cost model and decision rules (only test *selection* differs) except the last two.

| Baseline | Where | Selection / behaviour | Status |
|---|---|---|---|
| Fixed-order validation | `FixedOrderStrategy` | evidence checks first, live tests last: network, console, trace, expectation, replay, clean-session, health; stops when one hypothesis is left | implemented, run |
| Random test selection | `RandomStrategy(seed)` | uniformly random among applicable, not-yet-run tests; seed-reproducible | implemented, run (seeds 0-2) |
| Exhaustive validation | `ExhaustiveStrategy` | runs every applicable test once; decision from the same rules | implemented, run |
| Replay-only validation | `ReplayOnlyValidator` | one independent replay; reproduced -> confirmed + repair-eligible, not_reproduced / infra -> environment failure, trigger_missing -> agent mistake, intermittent -> uncertain. No hypothesis logic, no safeguards | implemented, run |
| Direct LLM reporting (B1) | `DirectLLMValidator` + `llm_direct.py` | a Gemini model sees only a neutral text rendering of the finding; trusted as-is, no diagnostics | implemented, run in Phase 9 (`gemini-3.1-flash-lite`), see `docs/phase9-research.md` |
| Information-gain diagnostic baseline (B6) | `infogain.py` | argmax IG/C over singleton causes; uniform or dev-calibrated likelihoods | implemented, run in Phase 9 (simplifications listed in the module docstring) |

## Specification: information-gain diagnostic baseline (literature-informed, to be verified)
Idea (standard in model-based/active diagnosis and sequential testing): keep a probability distribution over
hypotheses and pick the test with the highest expected information gain per cost.

* Hypotheses and outcome sets: same as AIBV (§4 of `aibv-specification.md`) so the comparison isolates the
  selection rule.
* Belief `b(h)`: initial prior uniform over singleton causes (a stated assumption; ablate with priors estimated
  from historical A1 findings once such data exist). Multi-cause hypotheses get mass only by explicit
  escalation, as in AIBV.
* Likelihood `p(o | t, h)`: **needs data**. Without labelled history use uniform over the outcomes in the matrix
  cell (an assumption); with labelled history estimate it by counting with Laplace smoothing.
* Expected gain: `IG(t) = H(b) - sum_o p(o|t,b) * H(b | o,t)` with Shannon entropy `H`.
* Selection: `argmax_t IG(t) / C(t)`, the same measured cost model; same stopping rules (budget, |R| = 1) and
  the same confirmation phase, so only the gain definition differs from AIBV.
* Update: Bayes rule, with the same contradiction rule (zero total likelihood -> `uncertain`).
* Decision: the hypothesis with posterior above a threshold *and* the same repair-eligibility gate.
* Known issue to examine: uniform likelihoods make IG depend on cell sizes, not on evidence quality; results
  without calibrated likelihoods must be reported as such.

References for this family of methods have not been reviewed by us yet; add verified citations during the
literature-review step before using this baseline in any claim.
