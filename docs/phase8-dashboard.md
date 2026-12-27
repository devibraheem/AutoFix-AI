# Phase 8: dashboard, Supabase and integration

Contract: [api-v1.md](api-v1.md). Screenshots (real runs): `docs/screenshots/phase8/` (30 files). Test log: [phase8-test-log.txt](phase8-test-log.txt).

## Architecture
```
Browser (React/TS/Vite, Supabase anon key only) --Bearer JWT--> FastAPI /api/v1 --PostgREST (user token = RLS | service role for system writes)--> Supabase Postgres + private Storage
                                                                   |-- Redis + Celery (queues web | security | performance | repair; separate workloads) --> orchestrator / agents A1-A5 (unchanged)
                                                                   '-- Android job queue --(outbound HTTPS, bearer token)-- external Android worker (adb/Appium on the phone's computer)
```
* `backend/app/product/`: `auth` (Supabase JWT verified locally via the project's JWKS, ES256, issuer/audience/expiry), `db` (PostgREST + Storage client), `agents` (catalogue, dependency rules, real availability), `service` (scan creation: ownership, dependency closure, SSRF/target policy, authorization rows, idempotency, events, audit), `executor` (real progress from orchestrator graph states, persistence of findings/evidence/AIBV traces), `queueing` (Celery app, acks-late tasks, retries for a busy measurement gate, heartbeats), `maintenance` (interrupted-scan recovery, retention purge), `android_bridge`, `reports` (JSON + PDF), `catalog` (suggested solutions). API: `backend/app/api/v1.py`.
* Migrations: `supabase/migrations/20261203000001_core_schema.sql`, `...02_rls_and_storage.sql` (Phase 1) and the Phase 8 ones `20261205000003_product_api.sql` (progress/idempotency/counts columns, `scan_events`, `apks`, `android_workers`, retention, tightened RLS: users cannot forge backend-written results) and `20261205000004_validation_trace.sql` (AIBV traces in the engine's own vocabulary). Apply: `python backend/scripts/apply_migrations.py`.
* Agents A6/A7 are not selectable in a scan (they start from the Repair Center after validated findings); the server enforces dependencies (A5 needs A1, A6 needs A5, A7 needs A6) and returns `auto_added_agents`; unavailable agents are rejected with the reason (no Android worker, no ZAP/Lighthouse installed, ...).

## Security model (what is enforced and tested)
* Every endpoint except `/health` needs a valid Supabase token; forged/expired/foreign-signature tokens give 401. Reads run with the user's own token, so Postgres RLS enforces ownership even if backend code had a bug; writes use the service role only after an ownership check; other users' ids answer 404.
* RLS probes through PostgREST with the anon key and two users: no cross-user select/update/delete/insert, no forged findings or worker rows, anonymous sees nothing; private buckets (`evidence`, `apks`, `reports`): path `<owner>/<scan>/<file>`, another user is refused, public URLs fail, access to files only through signed URLs that expire (300 s).
* The service-role key is read only by the backend (never in the frontend env, `VITE_*` carries the URL and the public anon key only). Retention (`profiles.retention_days`, default 90) and project/scan deletion remove rows and private files.
* Android: worker API disabled without `ANDROID_WORKER_TOKEN`, only the lease holder can fetch the APK/post events/evidence/result; a scan for a device that is not available is rejected with 409 and never created.

## Run it
```powershell
cd backend
.\.venv\Scripts\python scripts\install_redis.py                     # portable Redis 5.0.14 (Windows); production: managed Redis, set REDIS_URL
.\.venv\Scripts\python scripts\run_stack.py --frontend --demo-site  # redis + celery worker + API (:8000) + Vite (:5173) + a local benchmark site (:8801)
```
Then open http://127.0.0.1:5173, register (Supabase sends a confirmation e-mail; the project has e-mail confirmation ON), log in, create a project, scan `http://127.0.0.1:8801` (a development target). `.env` (root, git-ignored) holds SUPABASE_* and optional GEMINI_API_KEY; `frontend/.env.local` holds VITE_SUPABASE_URL, VITE_SUPABASE_ANON_KEY, VITE_API_URL. Worker: `python android-worker/worker.py` (see android-worker.md). Tests: see the test log.

## Verified (real) and not verified
Verified with real Supabase, real Redis/Celery, real Chromium and the real agents: authentication and token rejection; project/scan CRUD; cross-user isolation (API and database level); the website scan end to end through the browser UI (A1 + A2 + A5, live per-agent progress from backend events, findings with private screenshots through signed URLs, AIBV traces with G/C/N/P, JSON and PDF downloads, repair proposal and approval record, history, device manager, research page, settings/retention, deletion, other user cannot open the scan); the Redis/Celery path (queue routing, idempotent redelivery, recovery of a scan whose worker was killed, honest refusal when Redis is down); Android worker protocol against the real backend and Supabase with a real uploaded APK (presence, device info, lease, APK download with hash check, live progress, evidence upload, result persistence, failed worker = failed scan, cancel); responsive layout (390 px viewport: no horizontal scroll).
**Not verified / blockers:**
* **Sign-up end to end:** the UI form and its validation work, but completing a registration needs a mailbox for the Supabase confirmation e-mail; tests use accounts created through the Auth admin API.
* **No phone:** the Android worker was exercised with a protocol-level test client; a real Android scan through the UI/worker/device is still BLOCKED (see android-worker.md).
* **Repair Center is limited:** it records suggestions and the developer's approval/rejection. No code diff is generated and nothing is verified automatically: authorized GitHub repository connection stores the URL only (no clone, no patch, no branch); A6 patch generation needs the Gemini quota and a sandbox, A7 needs the rebuilt app. "Verification" therefore shows "not verified" for every repair.
* **A3 (ZAP) and A4 (Lighthouse) through the dashboard** are wired (queues `security` / `performance`, exclusive measurement gate) but the UI e2e ran A1+A2+A5 only (those two take several minutes each); their agents were verified in Phases 6B/6C.
* Celery runs one worker process with a threads pool (the measurement gate is in-process); the Windows Redis build is 5.0.14, which forces celery 5.4 / kombu 5.4.2 (newer kombu needs Redis >= 6.2). The Android job queue is in memory (a backend restart loses it; interrupted scans are then marked failed, not resumed). The retention purge and recovery run at startup / via the `autofix.maintenance` task, but no Celery beat schedule is configured.
* Frontend: no pagination, no end-to-end test for Android upload with a real file in the browser, bundle 565 kB. Supabase token rotation (exposed earlier) and a git commit are still pending on your side.
