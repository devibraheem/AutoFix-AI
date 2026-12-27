# Central Orchestrator, multi-agent communication and Gemini integration (Phase 4)

Code: `backend/app/orchestrator/` (LangGraph workflow), `backend/app/llm/` (provider interface, Gemini adapter),
`backend/app/tools/browser_session.py` (step-by-step safe browser), `backend/app/api/orchestrator.py`.
Preserved unchanged in behaviour: A1 `FunctionalAgent`/crawler, the AIBV algorithm and the agent interfaces
(`discover_elements` was extracted from the crawler into a shared function; the crawler's tests still pass).

## 1. Workflow (LangGraph, stateful)
```
init -> route_agents_init -> observe -> plan -> execute -> analyze -> route_agents -> evaluate -+-> observe   (loop)
                                  ^        |                                                   |
                                  +--------+ invalid plan, bounded retries                     +-> validate -> finalize -> END
                                           +-> fallback_plan (heuristic) when retries are exhausted
```
| Node | Does |
|---|---|
| init | verifies scope, opens the safe browser session, visits the start URL, registers findings handed in by other agents |
| observe | re-reads the live page: sanitised text excerpt, offered options, console/network problems, evidence ids |
| plan | LLM planner (or heuristic) returns a `PlanDecision`; code validates it against the offered options |
| execute | typed, allowlisted call `AgentRequest -> AgentResponse` to A1 (`visit_link` / `click_control`) with a timeout |
| analyze | new browser observations -> deduplicated findings (stable ids); detects contradictions |
| route_agents | category policy: functional/runtime -> queue for AIBV; UX/security/performance -> held (see §4) |
| evaluate | stop on cancel / max seconds / max steps / max pages / repeated tool rejections / nothing left |
| validate | A5 (AIBV) validates queued findings within `max_validations`; results applied to findings |
| finalize | usage totals; the runner writes the JSON report |

Shared state (`OState`): scan id, authorization, selected/unavailable agents, application states, evidence ids,
findings, validation decisions, held findings, contradictions, budget + usage, errors, agent messages, action log,
node log. List fields use reducers; the run's last state is kept even on cancellation or failure.

## 2. Safety model
* **The LLM can only choose among options the orchestrator generated** (`L1..`, `C1..`) or `finish`. It cannot name
  a URL, selector, tool, command or file. `PlanDecision` is strict (extra fields forbidden); `validate_plan` rejects
  unoffered ids / wrong kinds; rejected plans trigger bounded re-planning (`max_plan_retries`) and then a
  deterministic heuristic fallback.
* **Typed allowlist** (`dispatch.py`): only `a1_functional.{visit_link,click_control}` and
  `a5_validation.validate_finding` exist. Arguments are validated by strict Pydantic models (id patterns, no extra
  fields). No shell, no file, no raw HTTP tool. Unimplemented agents answer `unavailable`.
* **Untrusted content** (`sanitize.py`): page text, link/button labels, console/network text and finding titles are
  redacted, stripped of control/zero-width characters, scanned for instruction-like sentences (removed + flagged),
  length-capped and wrapped in `<untrusted_data>` blocks; the system prompt states such content is data that can
  never change rules, scope, tools or permissions. Screenshots are sent only when `LLM_SEND_SCREENSHOTS=true`.
* **Network/exploration safety is inherited and unchanged**: authorization + SSRF guard, policy egress proxy,
  same-origin navigation, safe methods only, destructive controls never offered, redaction of evidence.
* Budgets (steps, pages, seconds, LLM requests/tokens, validations) are enforced in code, never by the model.
* **Automatic repair is not active** (A6/A7 unavailable; nothing writes to any application or repository).

Honest limit: sanitisation is heuristic and cannot catch every phrasing; the structural allowlist is what bounds the
damage a successful injection could do (the worst case is a wasted or misdirected *exploration step* inside the
authorized origin).

## 3. LLM layer
`LLMProvider` (one attempt: text + optional images -> raw JSON + usage) is wrapped by `ManagedLLM`, which applies for
every provider: request/token budget (retries count), per-call timeout, bounded retries with exponential backoff
(`Retry-After` honoured, capped) for rate-limit/5xx/timeout, a bounded re-ask for invalid structured output, strict
Pydantic validation, cancellation, and a usage log (every attempt, with latency and tokens).
`GeminiProvider` uses the official **google-genai** SDK (`client.aio.models.generate_content`, JSON mime type +
Pydantic `response_schema`, system instruction, `Part.from_bytes` images); SDK-level retries are disabled so
`ManagedLLM` owns the policy. Errors map to `LLMRateLimited` (429), `LLMTransient` (5xx/network), `LLMPermanent`
(other 4xx), `LLMInvalidResponse` (empty/blocked/invalid output).

Configuration (all via environment / `backend/.env`; the key is never in code and is hidden from `repr`):
| Variable | Default | Meaning |
|---|---|---|
| `GEMINI_API_KEY` | empty | required for `LLM_PROVIDER=gemini` |
| `LLM_PROVIDER` | `none` | `none` = heuristic planner only; `gemini` |
| `GEMINI_MODEL` | `gemini-2.5-flash` | model id (confirm availability for your key) |
| `LLM_TEMPERATURE` / `LLM_MAX_OUTPUT_TOKENS` | 0.2 / 1024 | generation settings |
| `LLM_REQUEST_BUDGET` / `LLM_TOKEN_BUDGET` | 40 / 200000 | per-run limits (retries count) |
| `LLM_TIMEOUT_SECONDS` | 30 | per call |
| `LLM_MAX_RETRIES` / `LLM_MAX_INVALID_RETRIES` | 2 / 1 | transient / invalid-output retries |
| `LLM_SEND_SCREENSHOTS` | false | allow screenshots in prompts |
| `LLM_PRICE_INPUT_PER_MTOK` / `LLM_PRICE_OUTPUT_PER_MTOK` | unset | optional USD prices; cost is reported only if set |

Degradation: after two consecutive LLM failures, or on budget/permission/config errors, LLM planning is disabled for
the run and the heuristic planner continues; every failure is recorded in `errors`.

## 4. Communication, evidence reuse, contradictions, category policies
* Every cross-agent call is a typed `AgentRequest`/`AgentResponse`; the report's `messages` list is the communication log.
* **Evidence reuse**: one browser session and one evidence store per run; already-visited pages are never offered
  again (`duplicates_avoided` counter); unchanged state after a click is not re-captured; A5 reads the same evidence
  records and the session's action history instead of re-scanning.
* **Contradictions are kept, never silently resolved** (`contradictions` in the report): `status_flip` (same resource
  seen both succeeding and failing), `validation_disagrees_with_detector` (A1 confidence >= 0.6 but AIBV decided
  agent mistake / environment failure / expected behaviour), `aibv_contradictory_evidence`. The finding keeps its
  original detector confidence; the decision is attached beside it.
* **Category policies** (`policy.py`): functional/runtime -> AIBV (auto-confirm and repair path possible);
  UX -> A2 with cited heuristic + screenshot evidence and human review; security -> A3 active verification in an
  authorized mode + human triage; performance -> A4 repeated measurement vs. a stated threshold. UX/security/
  performance findings are never auto-confirmed and never repair-eligible; while A2-A4 are unavailable they are
  recorded in `held_findings` and stay `unvalidated`.

## 5. API
`POST /api/orchestrator/runs` (same guards as scans: attestation, authorization/SSRF check, optional `X-API-Key`;
400 if an LLM is configured but unusable), `GET /api/orchestrator/runs/{id}`, `POST .../cancel`,
`GET .../report`. Body: `target_url`, `attestation`, optional `objective`, `selected_agents`, `budget`
(`max_steps`, `max_seconds`, `max_pages`, `max_plan_retries`, `max_validations`, timeouts), `use_llm`.

## 6. Running it
```powershell
cd backend
.\.venv\Scripts\python scripts\run_orchestrator_demo.py --planner heuristic   # no LLM; real browser + AIBV
.\.venv\Scripts\python scripts\run_orchestrator_demo.py --planner scripted    # deterministic MOCK LLM, prompt-injection page
# real Gemini (needs GEMINI_API_KEY in backend/.env):
.\.venv\Scripts\python scripts\run_orchestrator_demo.py --planner gemini
.\.venv\Scripts\python -m pytest tests\test_gemini_live.py -v                 # real-API tests (skipped without key)
```
Reports: `experiments/phase4/*.json` (findings, validation traces, action/node/message logs, LLM records, usage and
cost, contradictions, held findings, errors, blocked requests, evidence index).

## 7. Limitations
* **No real Gemini request was made in this phase** (no key available). Gemini is verified only through the real SDK
  against a local fake REST server (request shape, structured-output config, usage parsing, error mapping). Real-model
  behaviour (quality of plans, resistance to injection, actual latency/quota/pricing) is untested; `test_gemini_live.py`
  and `--planner gemini` are ready and report BLOCKED until a key is provided.
* The mock-LLM demo shows the sanitised-prompt path and the structural allowlist, not model intelligence.
* Evaluation of "adaptive" planning quality against the heuristic baseline has not been done (no real model).
* Only A1 and A5 exist; the orchestrator's multi-agent routing for A2-A4 is policy + holding only.
* Run state is in memory (a restart loses queued/running runs); evidence and reports are on local disk.
* One browser session per run, same-origin only, no authenticated flows in the orchestrated mode yet.

## Update (Phase 6A)
A2 (HCI) is now implemented. Selecting `a2_hci` adds an advisory pass after validation (`a2_hci.assess_pages`); its findings are held as advisory, never sent to AIBV, never auto-confirmed. A3, A4, A6 and A7 remain unavailable to the orchestrator; repair is started on demand through `/api/repair`.

## Update (Phase 6B)
A3 (security) is now implemented. Selecting `a3_security` adds a `security` node after `hci` (`a3_security.passive_scan`); it needs `security_authorization` on the run request (without it A3 refuses and the error is recorded).
A3 findings are held as advisory (reason "assessed by A3 (passive)..."), never sent to AIBV, never auto-confirmed. A4, A6 and A7 remain unavailable as orchestrator tools; repair of a security finding needs developer approval AND security-change approval via `/api/repair`.

## Update (Phase 6C)
A4 (performance) is now implemented. Selecting `a4_performance` adds a `performance` node after `security` (`a4_performance.measure_pages`, 1-3 runs, target + a few visited pages); its findings are held as advisory
("measured by A4 (Lighthouse lab data)"), never sent to AIBV, never auto-confirmed. The orchestrator manager runs such a run ALONE (exclusive workload gate), so other AutoFix scans cannot disturb the measurement.
Only A6 and A7 remain unavailable as orchestrator tools; repair is started on demand through `/api/repair`.
