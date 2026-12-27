# API specification (Phase 1)

Base URL (dev): `http://localhost:8000`. CORS allows only origins in `CORS_ORIGINS` (default `http://localhost:5173`).

## GET /api/health
```json
{"status":"ok","service":"autofix-ai-backend","env":"development",
 "configured":{"gemini":false,"supabase":true,"github":false}}
```
`configured` contains booleans only; secret values are never returned.

## GET /api/agents
Array of `{agent_id, description, allowed_tools, status}`. Unimplemented agents return `status:"unavailable"`; A1 is `idle` since Phase 2.

Interactive docs: `/docs` (Swagger). Scan, finding and report endpoints arrive in later phases.

# Phase 2: website scanning API
All `/api/scans*` endpoints require header `X-API-Key` when `API_ACCESS_KEY` is set.

| Method & path | Purpose | Success | Errors |
|---|---|---|---|
| `POST /api/scans` | Start a scan. Body `WebScanCreate` (see `schemas/web_scan.py`): `target_url`, `attestation:true`, optional `scenarios`, `expected_behavior`, `test_account`, `limits`, `allow_mutating_requests` | 202 `ScanStatusResponse` | 400 invalid URL / attestation false; 403 target not authorized or non-public; 401 key; 422 schema |
| `GET /api/scans/{id}` | Status + live progress | 200 | 404 |
| `POST /api/scans/{id}/cancel` | Cancel queued/running scan | 200 | 404 |
| `GET /api/scans/{id}/report` | Full JSON report | 200 | 404; 409 not ready |
| `GET /api/scans/{id}/evidence` | Evidence index | 200 | 404 |
| `GET /api/scans/{id}/evidence/{evidence_id}` | Evidence content (png/json; DOM as text/plain) | 200 | 404 |

Example:
```json
POST /api/scans
{"target_url":"https://staging.example.com","attestation":true,
 "limits":{"max_pages":15,"max_seconds":120},
 "scenarios":[{"name":"search works","steps":[{"action":"goto","url":"/"},{"action":"fill","selector":"input[name=q]","value":"shoes"},{"action":"press","selector":"input[name=q]","value":"Enter"}],
               "assertions":[{"type":"url_contains","value":"q=shoes"}]}]}
```
`GET /api/agents` now reports `a1_functional` as `idle` (implemented); the others remain `unavailable`.

# Phase 4: orchestrated runs
| Method & path | Purpose | Errors |
|---|---|---|
| `POST /api/orchestrator/runs` | start an adaptive multi-agent run; body `OrchestratorRunCreate` (`target_url`, `attestation:true`, `objective`, `selected_agents`, `budget`, `use_llm`) -> 202 `{run_id, status, planner}` | 400 invalid URL / attestation false / LLM configured but unusable; 403 target not authorized; 401 key; 422 schema |
| `GET /api/orchestrator/runs/{id}` | status + summary | 404 |
| `POST /api/orchestrator/runs/{id}/cancel` | cancel a queued/running run | 404 |
| `GET /api/orchestrator/runs/{id}/report` | full JSON report (findings, validation traces, logs, usage, contradictions) | 404; 409 not ready |
See `docs/orchestrator.md`. `GET /api/agents` is unchanged (A1 and A5 `idle`, others `unavailable`).

# Phase 5: repair runs (A6/A7), developer-approved
| Method | Path | Purpose |
|---|---|---|
| POST | /api/repair/runs | start a repair for a repair-eligible finding (needs `attestation`, authorized repo) |
| GET | /api/repair/runs/{id} | status |
| GET | /api/repair/runs/{id}/review | original/modified code, diff, evidence, verification, attempts |
| POST | /api/repair/runs/{id}/approve | `{approver, confirm:true}` developer approval |
| POST | /api/repair/runs/{id}/reject | discard workspace |
| POST | /api/repair/runs/{id}/publish-branch | after approval: create `autofix/*` branch (local: new branch; GitHub: push) |
| POST | /api/repair/runs/{id}/pull-request | after publish: open a DRAFT PR (GitHub only). No merge/deploy endpoint exists. |
| POST | /api/repair/runs/{id}/cancel | cancel |
Details: docs/repair-verification.md

# Phase 6A: HCI/UX evaluation (A2)
| Method | Path | Purpose |
|---|---|---|
| GET | /api/hci/rubric | the evaluation rubric (markdown) |
| POST | /api/hci/runs | start an evaluation (`attestation`, optional `pages`, `viewports`, `use_vision`, `send_screenshots`) |
| GET | /api/hci/runs/{id} | status + summary |
| GET | /api/hci/runs/{id}/report | full report (findings split into measurable / heuristic / uncertain) |
| GET | /api/hci/runs/{id}/evidence/{evidence_id} | screenshot (PNG) |
| POST | /api/hci/runs/{id}/cancel | cancel |
Orchestrator: select `a2_hci` for an advisory pass (tool `a2_hci.assess_pages`). Details: docs/hci-agent.md

# Phase 6B: security assessment (A3, passive)
| Method | Path | Purpose |
|---|---|---|
| GET | /api/security/scanners | ZAP / MobSF availability, quota snapshot, limitations |
| POST | /api/security/ownership/challenge | token + file content to publish at /.well-known/autofix-security.txt (`target_url`) |
| POST | /api/security/runs | start a passive assessment: `target_url`, `attestation`, `authorization` {basis: verified_ownership / documented_authorization, reference, authorized_by, scope_domains, valid_until}, `max_pages`, `max_requests`, `max_seconds`, `confirm`, `use_llm`, `require_zap`. 400 invalid, 403 not authorized, 429 quota |
| GET | /api/security/runs/{id} | status + summary |
| GET | /api/security/runs/{id}/report | normalized report (findings split into confirmed_issue / potential_weakness, scanners, coverage) |
| POST | /api/security/runs/{id}/cancel | cancel (kills the ZAP process) |
Orchestrator: select `a3_security` and pass `security_authorization` (tool `a3_security.passive_scan`). Repair of a confirmed issue: `app.appsec.repair_bridge.route_to_repair` -> `/api/repair` with `security_change_approved`. Details: docs/security-agent.md

# Phase 6C: performance measurement (A4, Lighthouse)
| Method | Path | Purpose |
|---|---|---|
| GET | /api/performance/tools | Lighthouse / Android adapter availability, quota snapshot, workload gate state, limitations |
| POST | /api/performance/runs | start a measurement: `target_url`, `attestation`, `pages` (same origin, max 3), `runs` (1-7), `form_factor` (mobile / desktop), `run_timeout_seconds`, `max_seconds`, `use_llm`. 400 attestation, 403 target not allowed, 429 quota |
| GET | /api/performance/runs/{id} | status + summary (status may be `rejected` when other workloads never finished, or `unavailable` without Lighthouse) |
| GET | /api/performance/runs/{id}/report | normalized report: findings (measured_defect / optimization_opportunity / uncertain), per-metric variability, environment record, field_data, controlled_conditions |
| POST | /api/performance/runs/{id}/cancel | cancel (kills the Lighthouse process tree) |
Orchestrator: select `a4_performance` (tool `a4_performance.measure_pages`). Repair of an optimization opportunity: `app.perf.repair_bridge.route_to_repair` -> `/api/repair`. Details: docs/performance-agent.md
