# Repair Agent (A6) and Independent Verification Agent (A7) — Phase 5

Code: `backend/app/repair/` (engine, models, policy, patching, localization, suggestions),
`backend/app/agents/repair_agent/proposer.py` (A6), `backend/app/agents/verification_agent/verifier.py` (A7),
`backend/app/tools/{sandbox,repo_workspace}.py`, `backend/app/api/repair.py`, `backend/app/workers/repair_manager.py`.
Scanner, AIBV and orchestrator are unchanged. Repair is **on demand and developer-approved**; the orchestrator never
starts it automatically.

## 1. Workflow
```
finding (repair_eligible by AIBV) + authorized repo + attestation
  -> open disposable clone (record base branch + commit, create autofix/<finding>-<run> branch)
  -> localize (deterministic scoring)         unreliable -> manual review + suggestions
  -> A7 baseline on UNTOUCHED code: install, build, existing tests, reproduce the failure twice
                                              not reproducible / project broken -> UNCERTAIN (model never called)
  -> up to 3 attempts:  A6 proposes structured edits -> policy + apply (atomic) -> A7 verifies -> pass: commit on the
     repair branch, wait for developer;  fail: rollback (git reset --hard + clean), failure evidence -> next prompt
  -> review package (original code, modified code, diff, evidence, verification) -> approve -> publish branch -> draft PR
```
Statuses: `awaiting_approval, approved, branch_published, pull_request_created, rejected, failed, uncertain,
manual_review_required, suggestions_only, ineligible, cancelled`. There is no merge/deploy route or code.

## 2. Eligibility and repository integration
* Eligible only if the finding has `repair_eligible=true` (set solely by AIBV: reproduced, persistent, healthy
  environment, functional kind). `allow_unvalidated=true` is an explicit operator override, recorded in the report.
* `attestation=true` is required, and the repository must be authorized by configuration:
  `REPAIR_AUTHORIZED_LOCAL_ROOTS` (directories) or `REPAIR_AUTHORIZED_GITHUB_REPOS` (`owner/name`). Empty = nothing allowed.
* Always works in a temporary clone; the original repository/branch is never edited. Local repos are cloned with
  `--no-hardlinks`; hooks are disabled for every git call. `base_commit` and the repair branch are recorded.
* GitHub: token only from `GITHUB_TOKEN`, sent as a one-off `http.extraheader` (never in URLs, `.git/config`, logs or
  reports). Least privilege needed: *contents: write* (push the repair branch) + *pull requests: write*, scoped to the
  one repository (fine-grained token). The code only pushes `autofix/*` branches and creates **draft** PRs.
* No source repository -> actionable suggestions (model-written if a provider is configured, otherwise a labelled
  rule-based table). Suggestions are advice, never patches.

## 3. A6 – patch generation
Input to the model: sanitized finding/evidence (redacted, instruction-like sentences removed, wrapped in
`<untrusted_data>`), AIBV summary, and at most 4 localized source files (secrets redacted, instruction-like *comment*
lines neutralized; code left intact so edits still match). Not shown: the verifier's reproduction/overlay tests.
Output: strict `PatchProposal` JSON (`edits[] = {path, search, replace}`, `needs_manual_review`). `search` must occur
exactly once. The model has no tools, shell or network.

Patch policy (static, all-or-nothing, in `repair/policy.py` + `patching.py`):
* paths: normalized, no absolute/`..`/NUL, no symlinks, must exist (no file creation/rename), JS/TS source only,
  must be one of the top localized files; protected: `.git`, `node_modules`, hidden/config files, `package.json`,
  lockfiles, CI, Docker, build configs, tests directories and `*.test.*`/`*.spec.*` files.
* shape: <=4 files, <=80 changed lines (minimal).
* rejected content: empty/silent `catch`, swallowed promise rejections, global error handlers, `console.error`
  overrides, `@ts-ignore`/eslint-disable, skipped/only tests, secrets/credentials/personal data in added text,
  and removal of routes/functions/classes/exports that existed before or net deletion of many lines.
These are heuristics: they catch the listed patterns, not every way to cheat. Behavioural verification is the real gate.

## 4. A7 – independent verification
Everything is re-measured by the verifier itself:
1. baseline on untouched code — dependencies (`npm ci --ignore-scripts`, lockfile only), build, existing tests, and the
   reproduction **twice** (HTTP probes against the app started in the sandbox and/or a verifier-owned overlay test that
   exists only while it runs). Not consistently reproduced -> `uncertain`.
2. after the patch — changed files re-derived from git and re-checked against the path policy; test files must be
   byte-identical; build must pass; the reproduction must pass in both runs; existing tests must not fail more than
   at baseline and the passing count must not drop; regression probes that worked at baseline must still work.
Reproduction is derived from the finding (GET-able HTTP failure) unless the operator supplies `repro_http` /
`repro_overlay`+`repro_test_command`. Findings without a reproducible signature (e.g. a console error) stay `uncertain`.
Failure evidence (reasons, failing probes, build output, the failed diff) is returned to A6 for the next attempt
(max 3), after rolling the workspace back.

## 5. Isolated execution
`app/tools/sandbox.py`. Commands are never free text: only `npm ci --ignore-scripts`, `npm test|start`,
`npm run build|test|start|lint|typecheck`, `node --check|--test <path>`, `node <file>`; arguments are validated and the
model never chooses commands. The project's own scripts run, but the patch cannot modify `package.json`.
* **Docker backend (intended for production)**: `--network none`, memory/CPU/pids limits, read-only root, `--cap-drop
  ALL`, `no-new-privileges`, non-root user, only the workspace mounted, no Docker socket, no host env.
  **Not exercised on a daemon in this phase** (Docker is not installed here): only the command construction is unit-tested.
* **Process backend (development fallback)**: refused unless `REPAIR_ALLOW_UNISOLATED=true`. Enforces wall-clock
  timeout, output cap, memory + process-count + CPU hard cap (Windows Job Object; POSIX rlimits, POSIX path untested),
  scrubbed environment (no host variables), fresh HOME/TEMP. It **cannot** block network access or host file reads by the
  child (reports say `isolated: false`). Dependency install is the only step with network.
Without an available backend no repair is verified and the run ends `uncertain`.

## 6. API and configuration
`POST /api/repair/runs` (body: `finding`, `validation`, `evidence_excerpts`, `source`, `app`, `attestation`,
`max_attempts`), `GET /api/repair/runs/{id}`, `.../review`, `.../cancel`, `POST .../approve` (`confirm:true` required),
`.../reject`, `.../publish-branch`, `.../pull-request`. Same optional `X-API-Key` guard as scans.
Settings (env): `REPAIR_AUTHORIZED_LOCAL_ROOTS`, `REPAIR_AUTHORIZED_GITHUB_REPOS`, `GITHUB_TOKEN`, `GITHUB_API_URL`,
`GITHUB_GIT_BASE`, `REPAIR_BACKEND` (auto|docker|process), `REPAIR_ALLOW_UNISOLATED`, `REPAIR_DOCKER_IMAGE`,
`REPAIR_CMD_TIMEOUT_SECONDS`, `REPAIR_MEMORY_MB`, `REPAIR_CPU_PERCENT`, `REPAIR_MAX_PROCESSES`, `REPAIR_WORKSPACE_DIR`,
plus the Phase 4 `LLM_*`/`GEMINI_*` variables.

## 7. Running the demonstration
```powershell
cd backend
.\.venv\Scripts\python scripts\run_repair_demo.py                 # scripted MOCK model, real clone/build/tests/verification
.\.venv\Scripts\python scripts\run_repair_demo.py --planner gemini  # real Gemini (cases 01 + 07 only); set GEMINI_MODEL if the main model's quota is used up; reports go to experiments/phase5/gemini/
```
Reports with real diffs and verification data: `experiments/phase5/`. Benchmark repositories: `benchmark/repair/`
(`express-api` with a seeded 500 on `GET /api/profile`, `react-card` with a render crash).

## 8. Limitations (honest)
* **Real Gemini was never used.** All patches in tests/demos are hand-written proposals returned by a scripted mock;
  they validate the pipeline, not the quality, success rate or safety of real model patches.
* Supported: JavaScript React (createElement/JSX sources) and Node.js/Express. React verification used server-rendered
  tests; browser-level/Vite/CRA build verification and TypeScript projects are untested. No Android/RN/Expo (Phase 7).
* Verification coverage = reproduction + existing tests + declared probes; a patch can still be wrong where those
  are silent (e.g. the demo's "fix" returns 200 for unknown behaviour). Developer review is mandatory.
* Reproduction exists only for GET/HEAD-able HTTP failures or operator-supplied tests; JS/console findings need an
  operator-supplied overlay test, otherwise they are `uncertain`.
* Localization is heuristic (route literals, stack frames, quoted messages, identifiers); it was tested on two small
  repositories only.
* Process sandbox is not an isolation boundary (see §5); Docker backend untested; GitHub push/PR verified only against
  a local bare repo and a fake REST server, not real GitHub.
* Run/workspace state is in memory and workspaces of runs awaiting approval live on disk until decided.

## Update (Phase 6B): security findings
Security-category findings (A3) need `security_change_approved=true` in addition to the usual approval (enforced by the engine). Verification adds `SecCheck` (A3 re-observation of the weakness on the sandboxed app, twice before and twice after the patch),
a comparison of ALL weakness observations before/after (a patch that introduces a new weakness is rejected) and a static security patch guard (`app/appsec/patch_guard.py`). Process sandbox only (loopback). See docs/security-agent.md section 9.

## Update (Phase 6C): performance findings
Performance findings (A4) are verified with `PerfCheck`: real Lighthouse runs on the sandboxed app, the same configuration before and after the patch (twice each), a comparison of the other metrics (no new "poor" metric, no heavy payload),
the project's tests and regression probes, and a static performance patch guard (`app/perf/patch_guard.py`: no removing or hiding of script/img/link elements). A repair whose verification measures performance runs under the exclusive workload gate.
Process sandbox only (loopback). See docs/performance-agent.md section 9.

## Real Gemini run (2026-12-06)
Model `gemini-3.1-flash-lite`. Express bug: the model first returned 404 for a missing user (rejected twice by A7 because the probe accepts only 2xx), then `{}` with 200 (verified). React card: `user.address?.city` verified on attempt 1. Both ended `awaiting_approval`. The verifier proves the build, repo tests and the reproduction pass; it cannot prove the chosen behaviour (empty 200 vs 404) is what the developer wants, which is why approval stays human. Two cases, one model: not a success rate. Docker backend and real GitHub remain unverified.
