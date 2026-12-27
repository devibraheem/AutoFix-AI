# Software Requirements Specification — AutoFix AI (Phase 1 baseline)

## 1. Purpose
AutoFix AI is an agentic QA platform that explores **authorized** websites and Android apps, detects defects, validates them (AIBV), explains solutions, and proposes verified repairs when authorized repository access exists.

## 2. Scope
Platforms: websites (URL) and Android (APK). Phase 1 delivers foundation only: schemas, agent interfaces, database, health API, homepage, CI. No scanning is implemented yet.

## 3. Functional requirements
| ID | Requirement | Status |
|----|-------------|--------|
| FR-1 | Accept a scan request (URL or APK) bound to a target authorization | Schema only |
| FR-2 | Seven agents (A1–A7) behind a common interface | Interfaces; all `unavailable` |
| FR-3 | Findings carry id, category, source agent, severity, confidence, resource, evidence IDs, reproduction, validation status, repair eligibility | Schema + DB |
| FR-4 | AIBV classifies findings: confirmed bug / agent error / environment failure / expected behavior / inconclusive | Schema only |
| FR-5 | Repairs are patches for a branch; never applied to production automatically | Schema + policy |
| FR-6 | Per-user data isolation (RLS) and private evidence storage | Implemented (migrations) |
| FR-7 | Audit log of security-relevant actions | Table (append-only) |

## 4. Non-functional requirements
- Security: SSRF protection, prompt-injection defense, no unsafe tool execution, explicit target authorization (later phases implement guards; Phase 1 enforces authorization at DB level for scans).
- Secrets only in environment variables.
- Windows development, Linux (Docker, Hostinger VPS) production.
- Honesty: no simulated results; unimplemented capability is reported as unavailable.

## 5. Constraints
Fixed stack: React/TS/Vite, FastAPI, LangGraph, Gemini, Playwright, Appium/ADB, ZAP, MobSF, Lighthouse, Supabase, Redis/Celery, GitHub, Docker, Hostinger VPS.
