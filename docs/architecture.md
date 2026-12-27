# Architecture

```
React/TS (Vite) ──HTTP──▶ FastAPI ──▶ Celery workers (Redis) ──▶ LangGraph orchestrator ──▶ A1..A7
                              │                                         │
                              └──────── Supabase (Postgres, Auth, Storage) ◀── evidence/results
Physical Android device ◀─ADB/Appium─ android-worker (separate machine/process)
```

## Backend packages (`backend/app`)
| Package | Role |
|---|---|
| `api` | FastAPI routers (`/api/health`, `/api/agents`) |
| `config` | Env-based settings (secrets never in code) |
| `schemas` | Pydantic communication models (mirrored in `frontend/src/types/autofix.ts`) |
| `orchestrator` | LangGraph graph (later phase) |
| `agents/*` | One package per agent; common `BaseAgent` interface in `agents/base.py` |
| `tools` | Wrappers for Playwright, Appium, ZAP, MobSF, Lighthouse |
| `evidence`, `research`, `security`, `workers`, `database` | Evidence capture, AIBV/experiments, SSRF & authorization guards, Celery tasks, Supabase access |

## Agent interface
`agent_id`, input `ScanContext`, output `AgentResult`, `allowed_tools`, `ExecutionBudget` (seconds/steps/LLM calls), `status`, `error`. Unimplemented agents return `status=unavailable` with an explanatory error — never fake output.

## Android testing architecture
- Android Studio is **optional**. Android benchmark apps are built with **Expo** (`benchmark/expo-apps`) into APKs (`benchmark/android-apks`, git-ignored).
- A separate **android-worker** runs on a machine with a physical device attached over USB/ADB. It receives jobs from Redis, installs the APK, drives Appium, collects screenshots/logs/metrics and uploads evidence to private Supabase Storage. The cloud backend never connects to devices directly.
- Static analysis (MobSF) runs server-side on the uploaded APK.

## Security model (Phase 1)
RLS on every table; private buckets (`evidence`, `apks`, `reports`); `scans` insert trigger requires an active, same-owner, same-project authorization. Backend uses the service-role key and must enforce ownership itself.
