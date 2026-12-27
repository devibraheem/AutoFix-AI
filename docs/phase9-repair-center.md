# Phase 9: Repair Center (A6 repair + A7 verification behind the dashboard)

The repair engine (authorised clone, localisation, independent baseline, up to 3 propose/apply/verify attempts, rollback) exists since Phase 5 (`backend/app/repair`, `agents/repair_agent`, `agents/verification_agent`). Phase 9 connects it to the product: database-backed runs, the Celery `repair` queue, the approval state machine, publication of a new branch and the Repair Center UI. The Repair Center no longer only records suggestions.

## Flow
```
POST /findings/{id}/repairs {source, app, attestation}  -> checks (eligibility, attestation, allow-list, security approval, capability) -> row `repairs: queued` -> Celery queue `repair`
worker: claim (queued->running, compare-and-set) -> RepairEngine.run: clone -> localise -> A7 baseline (reproduce the failure independently) -> A6 propose -> static patch guards -> apply -> A7 verify (build, tests, reproduction, regression probes) -> rollback + feedback on failure (max 3)
  -> `awaiting_approval` (diff, original/modified code, verification)  | failed | uncertain | manual_review_required | suggestions_only | ineligible | cancelled   (always with a reason)
developer: approve -> `approved` -> publish-branch (NEW branch in the repository) -> optional draft pull request (GitHub)   |  reject -> clone deleted
```
Never merged, never deployed, never pushed to an existing branch. A verified patch is a candidate that needs review.

## Safeguards (tested)
* Only a finding confirmed by AIBV (`repair_eligible`) is repaired; a measurable finding only with the explicit `allow_unvalidated` flag. Security findings need an additional explicit approval before any code is changed.
* The repository must be on the server allow-list (`REPAIR_AUTHORIZED_LOCAL_ROOTS`, `REPAIR_AUTHORIZED_GITHUB_REPOS`); the caller must attest to being authorised; the GitHub token lives only in the server environment and is passed to git per call.
* Work happens in a disposable clone; the original repository and its checked-out branch are untouched (tests compare `HEAD`/`main` and the working tree before and after).
* Verification is independent of the patch author: the baseline must reproduce the failure first (otherwise the run ends `uncertain`), the patch must fix the reproduction, build, keep the existing tests and the regression probes green, and not edit tests/configuration (static guards).
* Idempotent redelivery (a redelivered Celery job is skipped), cancel, heartbeat + recovery of runs whose worker died (`failed: interrupted`), clones removed on reject/publish/delete/retention and after 7 days awaiting approval.
* Ownership: RLS reads with the user's token, writes by the backend after an ownership check; another user gets 404.

## Configuration (server `.env`)
`REPAIR_AUTHORIZED_LOCAL_ROOTS` (absolute directories), `REPAIR_AUTHORIZED_GITHUB_REPOS` (`owner/name`, comma separated) + `GITHUB_TOKEN` (fine-grained, one repo, contents:write and pull_requests:write), `REPAIR_BACKEND=docker` (production; `node:22-bookworm-slim` image) or `process` with `REPAIR_ALLOW_UNISOLATED=true` (development only: a weaker sandbox), `LLM_PROVIDER=gemini` + `GEMINI_API_KEY`. `GET /api/v1/capabilities` -> `integrations.repair` reports honestly what is missing; the UI disables Automatic repair and says why.

## Tests (real Supabase, real git, real npm install/build/tests, real HTTP reproduction)
* `backend/tests/test_product_repair.py`: 7 passed (suggestions only; refusals: no attestation, repository outside the allow-list, GitHub repo not allowed, security without approval, not eligible, other user; full flow queued -> verified -> approve -> NEW branch published with the original `main` unchanged and the clone removed; three failing attempts roll back and end `failed`; reject deletes the clone, queued cancel, duplicate delivery skipped; no LLM -> suggestions only and no code change; capability report).
* `backend/tests/test_product_repair_celery.py`: 2 passed (the run is executed by a separate Celery worker process via Redis and persisted; interrupted run recovery).
* `frontend`: 62 unit tests (3 new for the Repair Center form/publish/cancel/unavailable notice).
* The patch author in these tests is a SCRIPTED MOCK: they prove the pipeline, not the quality of patches Gemini writes. No live Gemini patch has been generated yet (quota).

## Limitations (honest)
* Supported project types are those of the Phase 5 engine: JavaScript/TypeScript React and Node/Express repositories. Android / React Native / Expo source repair is not part of this phase; Android findings stay suggestion-only.
* Without Docker the verification sandbox is the restricted process sandbox (development only). Docker was not installed on the development machine, so the Docker sandbox path was not exercised in this phase.
* GitHub: clone, branch push and draft pull request are covered against a local bare remote and a local fake of the REST endpoint (Phase 5 tests); no real GitHub repository has been used.
* The kept clone lives on the worker's disk; the API and worker must share that host (or a shared volume) for publishing after approval. If it is gone (restart/expiry) publication answers 410 and the repair must be run again.
* Real-model patch quality, repro derivation for non-HTTP findings (A2/A3/A4 re-measurement specs are not auto-generated from dashboard findings) and the browser end-to-end of the new Repair Center form were not exercised.
