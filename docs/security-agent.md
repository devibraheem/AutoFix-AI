# Security Agent (A3) — Phase 6B: authorized passive security assessment

Code: `backend/app/appsec/` (catalog, models, authorization, egress, quota, zap, crawler, native, transport, normalize, confirm, explain, mobsf,
repair_bridge, remeasure, patch_guard, engine), `backend/app/agents/security_agent/agent.py`, `backend/app/api/security.py`,
`backend/app/workers/security_manager.py`. Reused unchanged: target guard + policy egress proxy (Phase 1), EvidenceStore + Redactor, ManagedLLM,
untrusted-text sanitizer, orchestrator dispatcher, Phase 5 repair/verification (extended, see §8).

> **What A3 is and is not.** A3 reads what a site exposes (response headers, cookies, markup, TLS configuration) on an **explicitly authorized
> target**, with **passive** tooling only. It is not a penetration-testing or hacking tool: no active scanning, fuzzing, brute force, exploit
> automation, form submission or authenticated testing exists in the product, and ZAP's active-scan / spider / fuzzer APIs are blocked in code.
> A finding is a **configuration/exposure observation**, not proof of exploitability. An empty result is **not** a statement that a site is secure.

## 1. Pipeline
```
request -> authorization gate -> quota lease -> scope proxy -> ZAP daemon (passive) | degraded mode
        -> GET-only crawl through ZAP -> ZAP passive alerts + A3 native checks + TLS probe
        -> normalize (original ids kept) -> dedupe -> independent confirmation -> optional LLM explanation -> findings + report
```

## 2. Authorization (all must hold, otherwise nothing is scanned)
1. `attestation: true`.
2. The target passes the Phase 1 policy: host in `AUTHORIZED_TARGET_HOSTS` (or the development loopback allow-list), allowed port, **every resolved IP public**
   (private ranges, loopback, link-local and cloud metadata `169.254.169.254` are refused).
3. **Authorization evidence** is required (`authorization`):
   * `verified_ownership` — A3 fetches `/.well-known/autofix-security.txt` from the target and requires the HMAC token it issued for that host
     (`POST /api/security/ownership/challenge`). Verified by A3 itself, through the scope proxy.
   * `documented_authorization` — `reference` (contract/ticket), `authorized_by`, exact `scope_domains` (no wildcards), optional `valid_until`.
     A3 **records** it; it cannot verify a document, so the operator allow-list (rule 2) remains the technical control. Expired or non-covering evidence is refused.
4. Every additional scope domain must also be allowed by the operator policy.

Scope enforcement is technical, not advisory: the target's own origin is limited to **its** port (`host:port`); extra approved hosts get default web ports only.
`ScopedEgressProxy` (a subclass of the Phase 1 proxy) refuses every other host:port — for ZAP's outgoing traffic, for A3's own HTTP client and for the ownership check —
and still applies the SSRF rules per connection (public IPs only, IP pinning, port allow-list). Active attacks, exploit automation and destructive testing are not in the MVP.

## 3. Scanner isolation (ZAP)
* Child process in daemon mode, **bound to 127.0.0.1**, random port, **random per-run API key** (header, not URL), private temp home deleted afterwards. Verified by test:
  not reachable on the LAN address, unauthenticated API calls are dropped, process killed and directory removed on stop/cancel.
* `-silent -notel`: no update/marketplace/telemetry calls. ZAP's *outgoing proxy* is the scope proxy (verified: a request through ZAP to an out-of-scope name is blocked).
* `ZapClient` exposes an **allowlist** of API calls (`core`, `pscan`, `context`, `network` only). `ascan`, `spider`, `fuzz`, `script`, authentication/session APIs are unreachable (unit-tested).
* ZAP only analyses messages in the approved scope context (`pscan setScanOnlyInScope`). Rule 10116 ("ZAP is out of date") is disabled; the other bundled passive rules run (62 in ZAP 2.17.1).
* Limits: JVM heap (`ZAP_MAX_HEAP_MB`, default 512), below-normal process priority, start timeout, overall wall-clock limit (`max_seconds` + start time; partial results are reported on timeout),
  cancellation (kills the process tree), request cap (`max_requests`), page cap (`max_pages`), 400 KB per body, quotas (§7). No cgroup/CPU quota (plain child process): documented limitation.
* If ZAP/Java is missing the run **degrades** (A3's native checks only; `scanners.zap.status = unavailable` with the reason; no ZAP alerts) or **fails** with `require_zap: true`.

## 4. What is collected
* **ZAP passive alerts** for rules in the catalog (`appsec/catalog.py`): missing CSP / clickjacking / nosniff / HSTS headers, cookie flags (HttpOnly, Secure, SameSite, scope), server/technology banners,
  banner-vs-vulnerability-database matches, CORS, directory listing, error disclosure, suspicious comments, private IPs, vulnerable JS libraries, SRI, cross-domain scripts, CSRF-token heuristic, tabnabbing, mixed content.
  Informational alerts (e.g. "Session Management Response Identified") and alerts for unmapped rule ids are **kept in the report** (`informational_alerts`, `unmapped_alerts`) but are never findings.
  ZAP "False Positive" alerts are dropped and counted.
* **A3 native checks** (pure functions over the fetched responses; they overlap with ZAP on purpose — agreement raises confidence and they keep A3 useful without ZAP):
  headers (incl. weak CSP, Referrer-Policy, Permissions-Policy), cookies (names and flags only), disclosure headers, wildcard CORS, password form over HTTP.
* **Transport** (HTTPS origins): certificate expiry/near-expiry/self-signed/untrusted/host mismatch, negotiated protocol, acceptance of deprecated TLS 1.0/1.1, HTTP→HTTPS redirect (port 443 targets).
  Two independent handshakes must agree. Skipped (and listed in `coverage.skipped_checks`) for loopback development targets that are plain HTTP by design.
* Preserved per source record: original scanner id (`pluginId`, `alertRef`, message id), ZAP's own risk and confidence text, CWE/WASC, URL, method, parameter, **sanitized** evidence, scanner solution and reference.
  Cookie values, tokens and other secrets are never stored: cookie evidence is name + attributes only, and the raw ZAP alerts are stored as evidence only after sanitation.

## 5. Two result classes (always kept apart)
| `classification` | meaning | confidence |
|---|---|---|
| `confirmed_issue` | A3's **own independent request** (no ZAP, no cookies) reproduced the same observation **twice** on the same URL (transport: two handshakes). A configuration observation — **not** an exploit. | 0.9 |
| `potential_weakness` | reported by a passive scanner/heuristic and not independently confirmed: either A3 cannot re-observe this kind of alert (banner/library/comment/CSRF heuristics are **never** confirmed), or A3's request did **not** reproduce it (confidence 0.3, `validation_status: inconclusive`). | ≤ 0.6 (ZAP Low 0.3 / Medium 0.5 / High 0.6) |

Severity is the scanner's rating (ZAP risk) when ZAP reported the weakness, otherwise A3's catalog default; it is not a business-risk assessment.
All findings are category `security`, source `a3_security`, `repair_eligible=false`, and carry `reproduction.environment.security`
(classification, rule/source, CWE, occurrences, affected URLs, source records, ZAP original alerts, confirmation runs, explanation, remediation, `passive_only: true`).

## 6. Duplicate handling
The same weakness type on the same scope — **origin** for site-wide configuration (headers, cookie flags, banners), **page** for page-level issues — and the same cookie name (or product, for
version alerts) is **one** finding with all source records, up to 20 URLs and an occurrence count. ZAP and A3-native observations of the same weakness merge (`source_counts`).
Example (real run): 64 raw ZAP alerts + native observations → 24 findings, 96 duplicates merged.

## 7. Quotas and safety limits
`security_max_concurrent` (1), `security_scans_per_host_per_hour` (6), `security_scans_per_day` (30) — enforced before a run starts (`429` from the API); leases are always released.
In-memory: they reset on restart (limitation). Crawler: GET only, same scope only, never sends cookies or authenticates, skips URLs that look state-changing (`logout`, `delete`, `remove`, `reset`, `checkout`, ...).

## 8. AI reasoning (Gemini), opt-in
`use_llm: true` sends the **redacted, normalized** findings (ref, weakness, classification, scanner ids, sanitized evidence, affected URL) to the model — no screenshots, no raw pages. The model may only explain findings by ref and
suggest configuration fixes. Code rejects: unknown refs, text claiming exploitation/compromise ("is vulnerable to", "was exploited", ...), and CVE ids that are not in the provided scanner data. Rejected/missing items fall back to the
catalog/scanner text (`explanation.source = scanner_and_catalog`; accepted items are labelled `llm:<provider>`). Scanner-provided text is fenced as untrusted data and sanitized for prompt injection. Without a provider the
explanation step reports `blocked`; with an LLM failure it degrades; findings are unaffected either way. Real Gemini (`gemini-3.5-flash`) was exercised on the insecure benchmark: 24/24 findings explained in one request, 0 rejected by validation (experiments/phase6b/demo_console_gemini.txt). The explanations were short and consistent with the scanner data; they repeat banner-based claims such as "corresponds to a PHP release with known vulnerabilities" without the back-port caveat, which is why those findings stay `potential_weakness` regardless of the text.

## 9. Repair integration (Phase 5 reuse, security-sensitive)
`appsec/repair_bridge.route_to_repair` produces a `RepairRequest` only if **all** hold: the finding is a `confirmed_issue`; its type can be re-observed in the sandbox
(`SEC_VERIFIABLE`: headers, HttpOnly/SameSite/Domain cookie flags, X-Powered-By/Server banners, wildcard CORS — Secure-cookie/HSTS need HTTPS and are not verifiable there);
`developer_approved=true` **and** `security_change_approved=true` (an additional approval; the Repair engine enforces it again by itself); an authorized Node/Express or React source repository exists. Otherwise the answer is the remediation text only.

Verification (A7), independent of the repair model: `SecCheck` baseline reproduction twice on the unmodified app, build, the same re-observation twice after the patch, existing tests + regression probes for the other affected pages,
and a comparison of **all** weakness observations before/after — a patch that fixes one header but introduces another weakness (e.g. a `Server` version banner) is rejected. A static **security patch guard** rejects, before apply,
patches that add wildcard CORS, disable TLS verification, add `unsafe-inline`/`unsafe-eval`, weaken cookie attributes, add dynamic code execution, or remove an existing security control. Changes to shared Phase 5 files:
`SecCheck`/`AppSpec.repro_sec`/`RepairRequest.security_change_approved` (models), `sec_measure` in the verifier, `security_mode` in `apply_proposal`, security localization signals, the engine gate. Nothing is merged or deployed automatically.

## 10. Mobile (MobSF) — interface only
`appsec/mobsf.py` defines the `MobileScanner` protocol, normalized `MobileFinding`/`MobileScanResult` (original id/severity preserved, never auto-"confirmed") and `MobsfAdapter`, which reports itself **unavailable**
(`GET /api/security/scanners`) and raises `MobileScannerUnavailable`. No upload, scan or finding is produced; the documented MobSF REST paths were not exercised against a live MobSF. APK analysis is Phase 7.

## 11. API and orchestrator
`GET /api/security/scanners`, `POST /api/security/ownership/challenge`, `POST /api/security/runs` (403 unauthorized, 400 invalid, 429 quota), `GET /api/security/runs/{id}`, `.../report`, `POST .../cancel`.
Orchestrator: select `a3_security` and pass `security_authorization`; tool `a3_security.passive_scan` (bounded args). Findings are held (never AIBV, never auto-confirmed); without authorization evidence A3 refuses and the error is recorded.

## 12. Running it
```powershell
cd backend
.\.venv\Scripts\python -m pip install -r requirements-dev.txt
.\.venv\Scripts\python scripts\install_zap.py                         # portable ZAP 2.17.1 + Temurin 17 JRE into <repo>/tools (checksum verified)
.\.venv\Scripts\python scripts\run_security_demo.py --profile both    # insecure + control benchmark, REAL ZAP; writes experiments/phase6b/
.\.venv\Scripts\python scripts\run_security_demo.py --profile insecure --tls selfsigned    # HTTPS through ZAP
.\.venv\Scripts\python scripts\run_security_demo.py --profile insecure --tls expired --no-zap
.\.venv\Scripts\python scripts\run_security_demo.py --explain gemini  # BLOCKED without GEMINI_API_KEY
```
Other OS/ZAP installs: set `ZAP_HOME` (directory with `zap-*.jar`) and `ZAP_JAVA` (Java 17+). Benchmark apps: `benchmark/security/server.py` (insecure / secure, optional TLS), `benchmark/repair/express-sec`; ground truth `benchmark/ground_truth/security_faults.json`.

## 13. Results so far (honest)
* Real ZAP 2.17.1 passive scans of the local benchmark: insecure profile — 18/18 seeded configuration weaknesses found and independently confirmed, 4/4 seeded "potential" alerts reported as potential, 0 unexpected confirmed issues;
  control profile — 0 confirmed issues, 2 low-confidence potential leads (a ZAP CSRF-token heuristic and a 500-page alert that A3's own check could not reproduce). **The benchmark and the checks were written by the same author**:
  this shows detection of faults the app was designed to contain, not general accuracy, and says nothing about false-negative rates on real sites.
* Self-signed, expired and TLS-1.1-only servers were detected by real handshakes; ZAP also scanned the self-signed HTTPS site through the scope proxy.
* Real Gemini explanations were run once on the insecure benchmark (24/24 explained, 0 rejected); quality was judged by reading a sample, not by an independent reviewer.
* ZAP alert counts vary slightly between runs (passive-scan ordering); the findings do not.

## 14. Limitations
* Passive and anonymous only: no login, no state-changing requests, nothing behind authentication, no API fuzzing. Injection, XSS, access-control and logic flaws are **not** detectable this way.
* Coverage = pages fetched (default 12 pages / 80 requests / time cap); unlinked endpoints are not assessed. The TLS probe covers the target origin only.
* Confirmation re-observes configuration; it does not prove exploitability. Banner/library alerts can be wrong (back-ported patches); they are never confirmed.
* Legacy-TLS acceptance depends on this machine's TLS stack being able to offer TLS 1.0/1.1; otherwise the probe is inconclusive and reports nothing.
* Loopback development targets are plain HTTP: transport and password-over-HTTP checks are skipped there (listed in the report) and were verified separately with local HTTPS servers and unit tests.
* ZAP runs as a child process (heap/priority limits, no OS-level CPU/memory/network isolation); production should additionally run it in a container or network namespace. Quotas are in-memory.
* Documented authorization is recorded, not verified. Security severity is the scanner's rating. UI/other agents are unchanged.
