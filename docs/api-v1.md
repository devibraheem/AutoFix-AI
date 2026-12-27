# AutoFix AI product API (v1): contract between the web application and the backend

Base: `VITE_API_URL` + `/api/v1`. Every endpoint except `GET /api/v1/health` needs `Authorization: Bearer <Supabase access token>` (the token comes from Supabase Auth in the browser; the backend verifies it and enforces ownership: a user can only see/modify their own resources, other users' ids answer 404).
Errors: JSON `{"detail": "..."}` with 400 (invalid), 401 (no/invalid token), 403 (not authorized / not allowed target), 404, 409 (conflict, e.g. dependency or worker offline), 413, 422, 429, 503. Nothing here returns made-up data: missing information is `null`/absent, unavailable things say so.
Timestamps are ISO-8601 UTC strings.

## Identity / capabilities
* `GET /me` -> `{id, email, display_name, created_at}`; `PATCH /me` `{display_name}`.
* `GET /capabilities` ->
  `{agents: [{id, name, description, platforms: ["web"|"android"], implemented: bool, available: bool, reason: string|null, requires: [agent_id], selectable: bool}], integrations: {llm: {configured: bool, provider: string}, mobsf: {configured: bool}, queue: {backend: "celery+redis"|"inline", online: bool}, android_worker: {online: bool}}, limits: {max_apk_mb: number, scan_max_agents: number}}`.
  Agent ids: `a1_functional, a2_hci, a3_security, a4_performance, a5_validation, a6_repair, a7_verification`. `requires` lists dependencies the server enforces (e.g. a5 requires a1; a6 requires a5; a7 requires a6). `available:false` + `reason` = cannot run now (show it, disable it). The server auto-adds required dependencies and returns them in `auto_added_agents`; the UI must show the dependency rules and never let the user bypass them.

## Projects and authorization
* `GET /projects` -> `[{id, name, platform, repository_url, created_at, scan_count, last_scan_at}]`; `POST /projects` `{name, platform: "web"|"android", repository_url?}` (201); `DELETE /projects/{id}` (deletes the project, its scans, findings, evidence files; 204).
* `GET /projects/{id}/authorizations` -> `[{id, target_type, target_value, statement, granted_at, expires_at, revoked_at}]`; `POST /projects/{id}/authorizations` `{target_type: "web_host"|"android_package"|"repository", target_value, statement, expires_at?}`.
* `POST /apks` multipart (`file`, `attestation=true`) -> `{apk_sha256, package, version, authorization, apk: {...}}`; 403 for unknown/unauthorized APKs, 422 invalid file, 413 too large.

## Scans
* `POST /scans` (202) body:
  `{project_id, platform, target, agents: [agent_id], attestation: true, objective?, expected_behavior?: {expected_statuses: {"/path*": [200, 404]}, allowed_console_substrings: ["..."]}, security_authorization?: {kind: "verified_ownership"|"documented_authorization", reference?, approver?, hosts?: [], expires_at?}, idempotency_key?}`
  `target` = website URL (platform web) or `apk_sha256` (platform android). Response `{scan: Scan, auto_added_agents: [agent_id]}`. 409 when an Android scan is requested while no worker/device is available (the scan is NOT created as successful; it is rejected, never faked).
* `GET /scans?project_id=` -> `[Scan]` (history); `GET /scans/{id}` -> `Scan`; `POST /scans/{id}/cancel`; `DELETE /scans/{id}`.
* `Scan` = `{id, project_id, platform, target, status: "queued"|"running"|"completed"|"failed"|"cancelled", enabled_agents: [agent_id], created_at, started_at, finished_at, error, progress: {agents: [{agent_id, state: "queued"|"running"|"completed"|"failed"|"skipped"|"unavailable", started_at, finished_at, duration_seconds, findings_count, detail}], current_step: string|null}, counts: {functional, runtime_error, ux, security, performance, confirmed, false_alarms, verified_repairs}}`. All values come from the backend (real events); `counts` fields are `null` until the scan has results.
* `GET /scans/{id}/events?after=0` -> `[{seq, ts, agent_id, type, message}]` (poll every 1-2 s while running; use the highest `seq` as `after`).

## Results
* `GET /scans/{id}/findings?category=functional|runtime_error|ux|security|performance` -> `[Finding]`:
  `{id, scan_id, title, description, category, source_agent, severity: info|low|medium|high|critical, confidence: 0..1, affected_resource, evidence: [{id, kind: screenshot|dom|har|log|video|report|trace, metadata}], reproduction: {steps: [], expected, actual, environment: {}}, validation_status: unvalidated|confirmed_bug|agent_error|environment_failure|expected_behavior|inconclusive, repair_eligible: bool, classification: string|null, solution: {text, automatic_repair_possible}|null}`.
  Classification examples: `measurable_defect | heuristic_recommendation | uncertain` (A2), `confirmed_issue | potential_weakness` (A3), `measured_defect | optimization_opportunity | uncertain` (A4). Show them as separate groups; never present a heuristic recommendation or potential weakness as a confirmed defect.
* `GET /findings/{id}` -> `Finding`.
* `GET /evidence/{id}/url` -> `{url, expires_in_seconds, kind, content_type}` (short-lived signed URL of the private object; fetch it right before showing it).
* `GET /scans/{id}/validation` (AIBV) -> `[{finding_id, title, decision: confirmed_defect|agent_mistake|environment_failure|expected_behavior|uncertain, evidence_level, stop_reason, total_cost, tests: [{test_id, description, gain, cost, attempts, priority, outcome, phase}]}]`. `priority = gain / (cost * (1 + attempts))` (experimental heuristic: label it so; do not claim it is proven).
* `GET /scans/{id}/performance` -> `{metrics: [...], environment: {...}, lab_vs_field: ...} | null` real A4 measurements (null if A4 did not run).
* `GET /scans/{id}/report.json`, `GET /scans/{id}/report.pdf` (Bearer; download with fetch -> blob) generated from the stored scan data.

## Repair center / verification
* `Repair` = `{id, finding_id, finding_title, status, reason, root_cause, explanation, diff, target_branch, suggestion, approved_by_developer, created_at, finished_at, source: {kind, path|repo, base_branch}|null, changed_files: [], original_code, modified_code, base_branch, repair_branch, patch_commit, publication: {published_to, branch, pull_request?: {number, url, draft}}|null, attempts: [{attempt, outcome, violations, verdict}], limitations: [], workspace_available: bool, verification: {fixed, regressions_found, notes, created_at, verdict, details}|null}`. `status`: `proposed` (suggestion only) | `queued | running` | `awaiting_approval` (verified patch) | `approved | branch_published | pull_request_created` | `rejected | cancelled` | `failed | uncertain | manual_review_required | suggestions_only | ineligible` (each with an honest `reason`).
* `GET /scans/{id}/repairs` -> `[Repair]`; `GET /repairs/{id}` -> `Repair` (poll while `queued|running`).
* `POST /findings/{id}/repairs`: without a body (or without `source`) it records suggestions only (`status: proposed`, `diff: ""`). With `{source: {kind: "local", path} | {kind: "github", repo: "owner/name", base_branch?}, app: {build_command?, test_command?, start_command?, ready_path?}, attestation: true, security_change_approved?, allow_unvalidated?}` it queues a REAL repair run (A6 proposes, A7 verifies independently, max 3 attempts) on the `repair` queue and returns the `queued` repair. Refusals: 409 finding not confirmed by AIBV (measurable findings only with `allow_unvalidated`), security finding without `security_change_approved`, active repair exists, repair unavailable on this deployment (see `/capabilities` -> `integrations.repair`); 422 no `attestation`; 403 repository not on the server allow-list (`REPAIR_AUTHORIZED_*`).
* `POST /repairs/{id}/cancel` (queued/running only).
* `POST /repairs/{id}/approve` `{approve: bool, security_change_approved?: bool}`: for a suggestion it records the decision; for an `awaiting_approval` verified patch, approve -> `approved` (unlocks publication) and reject -> `rejected` (the temporary clone is deleted). Security repairs need `security_change_approved`.
* `POST /repairs/{id}/publish-branch` (approved only): creates a NEW branch (local repository: fetched into it; GitHub: pushed) and removes the temporary clone. `POST /repairs/{id}/pull-request` (GitHub, after the branch is published): opens a DRAFT pull request. AutoFix has no merge or deploy code path.

## Android devices, research, settings
* `GET /android/workers` -> `{worker_online: bool, workers: [{worker_id, last_seen, online, android_version, device_model, device_kind, state}], queue: {queued, running}, current_job: {scan_id, phase}|null}`.
* `GET /research/experiments` -> `[{id, name, hypothesis, status, config, results, completed_at, source}]` (real recorded results only).
* `GET /audit?limit=50` -> `[{id, action, entity_type, entity_id, created_at, details}]`.
* `GET /settings` -> `{profile, retention_days, integrations}`; `PATCH /settings` `{retention_days?: 7..365}`.
* `GET /health` (no auth) -> `{status: "ok", version}`.

## Safe Scan (Phase 10): read-only inspection of any public URL
* `SafeScan` = `{id, url, final_url, status: completed|unreachable, level: no_strong_risk_signals|some_concerns|multiple_risk_signals|null, created_at, report}`; the list omits `report`. `report` = `{report_version: "safe-scan-1", url, final_url, checked_at, duration_ms, status, error, page: {status_code, title, content_type, redirects: [{url, status, location}], truncated, forms, external_links}, tls: {verified, verify_error, protocol, issuer, subject_cn, not_after, days_left, names, self_signed}|null, domain: {checked, queried, registered, age_days, reason?}, reputation: {checked, listed?, threats?, reason?}, measurements, findings: [{id, category: trust|security|performance|accessibility, severity: high|medium|low|info, title, detail, evidence}], summary: {level, text, trust_score, counts, rule}, not_checked: [{check, reason}], limitations: [], third_parties: []}`.
* `POST /safe-scans {url}` (a bare host is accepted) -> 201 `SafeScan`. No project or authorization is needed. 400 malformed URL, 403 non-public address or port (`url not allowed: ...`), 429 per-user hourly limit.
* `GET /safe-scans` -> `[SafeScan without report]`; `GET /safe-scans/{id}` -> `SafeScan`; `DELETE /safe-scans/{id}` -> 204. Other users' ids answer 404.
* `GET /capabilities` -> `integrations.safe_scan: {available, reputation_lookup, rate_per_hour}`.
See [phase10-safe-scan.md](phase10-safe-scan.md).

## Repair and verification additions (Phase 11, web)
* `GET /scans/{id}/repair-readiness` -> `{ready, chain, steps:[{id, label, state: done|not_run|blocked|missing, detail, action}]}`.
* `GET /repairs` -> history rows `{id, scan_id, finding_title, status, reason, created_at, changed_files, repair_branch, final_status}`; `GET /repairs/{id}/report` -> final report.
* `POST /repairs/{id}/verify` -> 202 (approved, unpublished repair only; 409 otherwise, 410 if the clone is gone). `POST /repairs/{id}/discard` (awaiting_approval or approved only).
* Repair view adds `stages`, `final {status, reasons}`, `patch_review`, `reverification {state, final, verification}`, `comparison`.
See [phase11-repair-verification-web.md](phase11-repair-verification-web.md).

## Simple Scan crawl (Phase 12)
* `POST /safe-scans` now crawls up to `SAFE_SCAN_MAX_PAGES` pages (default 12; 1 = entered page only) and answers with `report_version: "safe-scan-2"`. New report keys: `crawl`, `pages`, `agents`, `measurements.site`. Findings gain `agent` and `pages`; categories add `privacy`, `content`, `usability`.
* `POST /safe-scans/{id}/design-review` runs the A2 browser review on the crawled pages and stores `report.design`. See [phase12-simple-scan-crawl.md](phase12-simple-scan-crawl.md).
