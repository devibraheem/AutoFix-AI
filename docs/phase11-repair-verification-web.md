# Phase 11: Automatic Repair and Verification, web only

Scope: web applications only. Android code, APIs, configuration and UI are untouched. Simple/Safe Scan and Deep Scan are unchanged.

## What was found in the audit
The repair engine (A6) and the independent verification (A7) were already real since Phases 5 and 9: authorised clone, independent baseline on the unmodified code, up to 3 propose/apply/verify attempts, real `npm install/build/test`, regression probes, rollback, developer approval, publication of a NEW branch, Celery `repair` queue, repair history in Supabase. The text "Started from the Repair Center after findings are validated" came from `product/agents.py` and only meant "A6/A7 are not part of a scan". It read like a broken feature; the wording now says what to do.

Missing and now added:
| Gap | What was added |
|---|---|
| No visible dependency chain | `GET /scans/{id}/repair-readiness`: Functional Testing ran?, AIBV ran?, repair-eligible findings, repair environment; each missing step carries the action that supplies it (a scan with A1 + A5 on the same target) |
| No run progress | `StageLog` in `repair/review.py`: real steps with agent, status, seconds and a result line, written to the DB while the run is going and shown in the Repair Center |
| No independent patch review | Patch Review agent (`review_patch`): a SECOND model call that sees the finding and the exact diff, not the author's reasoning. `blocking` rejects the attempt before the build runs and the reason goes back to the generator; an unavailable reviewer is recorded as "unavailable", never as "ok" |
| Verification status was a boolean + verdict | `final_status`: Verified / Partially verified / Failed / Regression detected / Blocked, derived ONLY from the verification report (build, original failure fixed, regression flags, coverage warnings) |
| No before/after view | `comparison()` from stored results: validation, original failure on unmodified code, tests before/after, build, regression, remaining issues |
| No verification after approval | `POST /repairs/{id}/verify`: worker re-runs a clean baseline from the recorded base commit, then build + original failure + tests + regression on the committed patch; stored as a second `verification_runs` row (`details.kind = post_approval`) and in `report.reverification` |
| No rollback | `POST /repairs/{id}/discard`: deletes the temporary clone of an unpublished patch (the repository was never modified) |
| No history/final report | `GET /repairs`, `GET /repairs/{id}/report` |

## Flow
AIBV + Functional Testing (scan) -> validated findings -> `POST /findings/{id}/repairs` (repository + attestation) -> worker: eligibility -> code analysis -> baseline -> [patch generation -> patch guard -> patch review -> build + verification + regression] x up to 3 -> awaiting approval -> developer approves -> `POST /repairs/{id}/verify` -> publish a new branch. Nothing is merged or deployed.

## Agents (what each really is)
| Stage | Real implementation |
|---|---|
| Repair Orchestrator | `RepairEngine.run` state machine, eligibility, retries, cancellation, stage log |
| Code Analysis | `repair/localize.py` (static localisation, reliability check) |
| Root cause + Patch Generation | ONE model call (`agents/repair_agent/proposer.py`) that returns the root cause and exact search/replace edits. Root-cause analysis and planning are NOT separate model calls |
| Patch Guard | `repair/patching.py` + `policy.py`: static rules, applied only inside the temporary clone |
| Patch Review | separate model call (new) |
| Web Build + Verification + Regression | `agents/verification_agent/verifier.py` in the sandbox: build, original-failure re-check, existing tests, regression probes, UI/security/performance re-measurement when declared |
| Final reporting | `final_status` + `comparison` + `/repairs/{id}/report` (deterministic, no model) |

## API additions
`GET /scans/{id}/repair-readiness`, `GET /repairs`, `GET /repairs/{id}/report`, `POST /repairs/{id}/verify` (202), `POST /repairs/{id}/discard`. `GET /repairs/{id}` and the scan repair list now include `stages`, `final`, `patch_review`, `reverification`, `comparison`. Setting `REPAIR_PATCH_REVIEW` (default true). No database migration: results live in the existing `repairs.report` and `verification_runs.details` JSON columns.

## Tests (all run)
* `tests/test_repair_phase11.py` (real git repo, real npm build/tests, real HTTP reproduction; only the model is scripted): stage order and live emission, reviewer sees the diff but not the author's reasoning, blocking review rejects before the build and feeds back, unavailable reviewer recorded honestly, failed repair has final status `failed`, unreproducible baseline is `blocked`, status derivation table.
* `tests/test_product_repair.py::test_phase11_...` (real Supabase): readiness chain and action, verify only after approval, one verification at a time, post-approval clean baseline + patched verification, clone left on the repair branch with the patch commit, two verification rows, history/report ownership, discard, audit actions.
* Frontend: 73 tests (readiness chain, stages, review, final status, comparison table, verify/discard buttons call the backend, no verify before approval).

## Limitations
* Patches are approved or rejected as a whole; per-hunk or per-file approval is not implemented.
* Model-written patches and reviews were only exercised with scripted responses (Gemini quota); no claim is made about real patch or review quality.
* Reviewer verdicts are advisory; only the independent verification can make a repair Verified.
* Rollback covers unpublished patches. A published branch is not deleted by AutoFix.
* Verification needs the temporary clone on the worker (kept until approval/publication or 7 days).
* A repository is still supplied by the developer (local authorised path or authorised GitHub repo); the scan URL alone cannot be repaired because AutoFix has no source code for it. Supported projects: React and Node.js/Express (the localiser and sandbox commands).
* Not run in a real browser end to end for this phase.
