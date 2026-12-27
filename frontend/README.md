# AutoFix AI web frontend

React 19 + TypeScript + Vite. Talks to the AutoFix backend through the contract in `../docs/api-v1.md`. The browser only ever uses the Supabase **anon** key (auth only); all data comes from the backend with `Authorization: Bearer <access_token>`.

## Test ids (stable `data-testid`s)

| Area | Ids |
| --- | --- |
| Login | `login-email`, `login-password`, `login-submit`, `login-error` |
| Register | `register-email`, `register-password`, `register-confirm-password`, `register-submit`, `register-error`, `register-confirm` (confirm-your-email screen) |
| Landing | `landing`, `cta-register`, `cta-login`, `cta-app`, `limitations` |
| Nav | `nav-dashboard`, `nav-new-scan`, `nav-projects`, `nav-history`, `nav-devices`, `nav-research`, `nav-settings`, `nav-user`, `nav-toggle` (mobile menu), `sign-out` |
| Dashboard | `dashboard-overview`, `dashboard-recent`, `dashboard-workers`, `worker-queue`, `worker-android`, `stat-functional`, `stat-hci`, `stat-security`, `stat-performance`, `stat-false-alarms`, `stat-verified-repairs` |
| Projects | `project-name`, `project-platform`, `project-repo`, `project-repo-statement`, `project-create`, `project-error`, `project-list`, `project-<id>`, `project-delete-<id>`, `project-auth-toggle-<id>`, `auth-type-<id>`, `auth-value-<id>`, `auth-statement-<id>`, `auth-add-<id>` |
| New scan | `tab-website`, `tab-android`, `scan-url`, `scan-project`, `scan-new-project-name`, `scan-attestation`, `scan-objective`, `expected-behavior`, `expected-path-<i>`, `expected-statuses-<i>`, `expected-add-row`, `expected-console`, `security-authorization`, `sec-kind`, `sec-reference`, `sec-approver`, `sec-hosts`, `sec-expires`, `agent-selector`, `agent-<agent_id>` (checkbox), `agent-reason-<agent_id>`, `agent-count`, `agent-note`, `start-scan`, `start-hint`, `scan-error`, `new-scan-card` |
| Android scan | `apk-section`, `apk-file`, `apk-upload`, `apk-result`, `apk-error`, `android-worker-banner`, `android-offline` |
| Live analysis | `live-page`, `scan-status`, `agent-cards`, `agent-card-<agent_id>` (has `data-state`), `agent-state-<agent_id>`, `agent-duration-<agent_id>`, `agent-findings-<agent_id>`, `agent-detail-<agent_id>`, `progress-label`, `current-step`, `event-log`, `event-<seq>`, `events-empty`, `events-error`, `cancel-scan`, `auto-added-note`, `open-reports`, `reports-ready`, `live-poll-error` |
| Reports | `report-tabs`, `tab-live`, `tab-functional`, `tab-hci`, `tab-security`, `tab-performance`, `tab-aibv`, `tab-repairs`, `tab-verification`, `download-json`, `download-pdf`, `download-error`, `report-target`, `report-status`, `finding-groups`, `group-confirmed`, `group-heuristic`, `group-uncertain`, `group-dismissed`, `finding-<id>` (has `data-group`), `severity-badge`, `confidence-badge`, `classification-badge`, `validation-badge`, `repro-<id>`, `solution-<id>`, `evidence-<id>`, `evidence-open-<id>`, `evidence-image`, `evidence-text`, `metrics-table`, `performance-metrics` |
| AIBV | `report-aibv`, `aibv-heuristic-note`, `aibv-<finding_id>`, `aibv-decision` |
| Repair Center | `report-repairs`, `no-auto-merge`, `eligible-<finding_id>`, `create-repair-<finding_id>`, `repair-<id>`, `repair-status-<id>`, `repair-suggestion-<id>`, `diff-<id>`, `no-diff-<id>`, `approve-repair-<id>`, `reject-repair-<id>`, `security-approval-<id>`, `approve-error`, `repair-unavailable`, `open-auto-repair-<finding_id>`, `auto-repair-form-<finding_id>`, `repair-kind-<finding_id>`, `repair-location-<finding_id>`, `repair-attest-<finding_id>`, `repair-secok-<finding_id>`, `start-auto-repair-<finding_id>`, `repair-start-error-<finding_id>`, `repair-progress-<id>`, `cancel-repair-<id>`, `repair-reason-<id>`, `repair-attempts-<id>`, `repair-verified-<id>`, `publish-repair-<id>`, `pr-repair-<id>`, `repair-published-<id>`, `repair-pr-<id>`, `repair-action-error` |
| Verification | `report-verification`, `verification-<repair_id>`, `verification-fixed`, `verification-regressions`, `not-verified-<repair_id>` |
| Dialogs | `confirm-dialog`, `confirm-ok`, `confirm-cancel` |
| Devices | `device-manager`, `device-status`, `devices-offline`, `devices-refresh`, `queue-info`, `current-job`, `no-current-job`, `worker-table`, `worker-<worker_id>` |
| History | `filter-project`, `filter-platform`, `filter-status`, `scan-table`, `scan-row-<id>`, `scan-live-<id>`, `scan-report-<id>`, `scan-delete-<id>` |
| Research | `research-caveat`, `experiments`, `experiment-<id>` |
| Settings | `settings-profile`, `settings-display-name`, `settings-save-profile`, `profile-msg`, `settings-retention`, `settings-retention-days`, `settings-save-retention`, `retention-msg`, `settings-integrations`, `settings-audit`, `audit-<id>`, `settings-sign-out` |
| Generic | `skeleton`, `empty-state`, `error-state`, `error-message`, `retry`, `refresh-error`, `not-found`, `auth-loading` |

## Setup

```powershell
cd d:\AutoFix\AutoFix-AI\frontend
npm install
copy .env.example .env.local   # then fill in the values (never commit .env.local)
npm run dev
```

Environment (`.env.local`):

- `VITE_SUPABASE_URL`, `VITE_SUPABASE_ANON_KEY`: Supabase project URL and **anon** key (browser-safe). Never put a service-role key here.
- `VITE_API_URL`: backend origin, for example `http://localhost:8000` (the client appends `/api/v1`).

## Scripts

- `npm run dev`: Vite dev server.
- `npm run build`: `tsc -b && vite build`.
- `npm run lint`: oxlint.
- `npm test`: vitest (jsdom). Run it from PowerShell with a normal-case path (`cd d:\AutoFix\AutoFix-AI\frontend; npm test`); vitest fails under Git Bash lowercase paths.

## Pages

`/` landing, `/login`, `/register`, `/app` dashboard, `/app/projects`, `/app/new-scan`, `/app/scans/:id/live`, `/app/scans/:id/{functional,hci,security,performance,aibv,repairs,verification}` (shared report layout with tabs and JSON/PDF download), `/app/devices`, `/app/history`, `/app/research`, `/app/settings`, and a 404 page. `/app/*` is protected: unauthenticated users go to `/login`, and any API 401 signs the user out.

## Source layout

`src/lib` (api client with `ApiError`, supabase client, auth context, agent dependency logic, finding classification grouping, formatting, hooks), `src/types/api.ts` (contract types), `src/components`, `src/pages`, `src/styles` (design tokens in `tokens.css`, component CSS in `app.css`).

## Honesty rules implemented

- No placeholder data: values come from the API; loading shows skeletons, empty lists show an empty state, failures show the error with a retry. Null counts/durations render as a dash or are omitted.
- Heuristic recommendations, potential weaknesses and optimization opportunities are grouped apart from confirmed defects and badged "not a confirmed defect".
- AIBV priority `P(t) = G / (C(1 + N))` is labeled an experimental heuristic.
- Repairs: nothing is merged or deployed by AutoFix; approval only records the developer decision (security repairs require an explicit extra checkbox).

## Contract assumptions

- The report PDF/JSON endpoints are fetched with the Bearer token and saved from a blob; filename `autofix-report-<scan id>.<ext>`.
- Dashboard / tile totals sum the non-null `counts` of the 20 most recent scans from `GET /scans`; "Functional Bugs" = `functional + runtime_error`, "HCI Findings" = `ux`. A tile stays a dash when no scan reported that value. `confirmed` is not displayed as a tile.
- `GET /scans/{id}/findings` is requested once per category (`functional` and `runtime_error` for the Functional tab); the Repair Center requests all findings to learn each repair's category (a repair of a `security` finding needs the extra approval checkbox) and to list repair-eligible findings.
- Finding groups: heuristic classifications (`heuristic_recommendation`, `potential_weakness`, `optimization_opportunity`) are always "heuristic"; validation statuses `agent_error|environment_failure|expected_behavior` are "dismissed"; `measurable_defect|confirmed_issue|measured_defect` or `confirmed_bug` are "confirmed"; everything else (including `classification: null` and unvalidated) is "unvalidated or uncertain".
- Evidence: images (`content_type` image/* or kind screenshot) and video are shown from the signed URL; other kinds are fetched as text (JSON pretty-printed, truncated at 200k characters) with a plain `fetch` (no Authorization header) right before display.
- `performance.metrics` has no fixed shape: rendered as a generic table of the keys present; `environment` and `lab_vs_field` as JSON.
- `/android/workers` `worker_online` decides whether an Android scan can be submitted; the server's 409 is still shown if it rejects.
- A run counts as "agent finished" when state is completed, failed, skipped or unavailable. Polling stops when the scan is not queued/running; polling stops on 401/403/404 and retries every 3 s on other errors.
- `idempotency_key` is a random UUID per submit. `scan_max_agents` is enforced client-side as a maximum number of selected modules.
- `repair.verification.regressions_found` may be boolean or number; both are rendered.
- `GET /settings` is used for `retention_days`; the profile display name uses `GET/PATCH /me`.
- Supabase e-mail confirmation: sign-up without a returned session shows the "check your email" screen.

## Not implemented / limitations

- No end-to-end browser tests (only unit/component tests with mocked API); the app has not been exercised against the real backend.
- PDF evidence (report kind) opens in a new tab rather than inline.
- No pagination: `/scans`, `/audit` (limit 50) and findings are rendered in full.

### Safe Scan page test ids
`safe-url`, `safe-submit`, `safe-busy`, `safe-error`, `safe-result`, `safe-level`, `safe-summary-text`, `safe-unreachable`, `safe-facts`, `safe-tls`, `safe-domain`, `safe-reputation`, `safe-section-<trust|security|performance|accessibility>`, `safe-finding-<id>`, `safe-measurements`, `safe-not-checked`, `safe-history`, `safe-history-empty`, `safe-row-<id>`, `safe-open-<id>`, `safe-delete-<id>`, `nav-safe-scan`.
