# Phase 10: Safe Scan (read-only inspection of ANY public URL)

The Deep scan (A1 to A5) needs an authorized target because it fills forms, clicks and sends active security tests. Safe Scan is the second mode: paste any public address and get a report without any authorization, because nothing is attacked, submitted or executed. The Deep scan is unchanged.

| | Safe Scan | Deep scan (existing) |
|---|---|---|
| Targets | any public internet URL | only authorized hosts |
| Traffic | one GET per page hop, no cookies sent, no JavaScript executed | browser automation, form filling, ZAP |
| Finds | trust signals, passive security, one-request performance, static accessibility | functional bugs, active security findings, UX, validated by AIBV |
| Repair | none (nothing to repair) | Repair Center |

## What it checks (`backend/app/safescan/`)
* **Guard** (`guard.py`): http/https only, no credentials in the URL, URL length limit, only ports 80/443/8080/8443, and EVERY address the host resolves to must be public (loopback, private, link-local incl. 169.254.169.254, CGNAT, multicast, reserved, IPv4-mapped/6to4/NAT64, decimal/hex spellings). The same guard runs on every redirect hop.
* **Fetch** (`fetch.py`): the request is sent to the IP address that passed the check (TLS still verifies against the real host name), so a DNS answer that changes after the check cannot reach an internal address. Max 5 redirects, body cut at 1.5 MB, per-request timeout and an overall 40 s deadline. Trust store is Mozilla's CA list (`certifi`), not the operating-system store (on the Windows dev machine the OS store lacked a root and reported example.com as untrusted; found and fixed during this phase).
* **TLS probe**: verification result, protocol, issuer, expiry, names. A certificate that does not verify is a high trust finding, and the page is read once more WITHOUT verification (plain GET) so the other checks can run; the report states that.
* **Trust signals** (`scan.py`): bare-IP host, punycode (`xn--`) host with the decoded form, deep subdomain chains, no https, untrusted/expired certificate, domain registration age (RDAP), cross-site redirects, password form on http / posting to http / posting to another site, hidden iframes, meta-refresh to another site, optional Google Safe Browsing listing.
* **Passive security**: HSTS, CSP, clickjacking protection, nosniff, referrer policy, version disclosure, cookie flags (Secure/HttpOnly/SameSite, session-looking cookies weigh more), mixed content (http resources on an https page).
* **Performance (one request, no rendering)**: time to first byte, total time, size, compression, redirects, render-blocking scripts, script count. This is NOT Lighthouse.
* **Accessibility (static HTML)**: language, title, image alt, unlabeled form fields, empty buttons/links, viewport, headings. JavaScript-added content is not seen.

## The summary level (heuristic, not a verdict)
`no_strong_risk_signals` | `some_concerns` | `multiple_risk_signals`, derived ONLY from the `trust` findings (high=3, medium=2, low=1, info=0; score >= 5 or a Safe Browsing listing = multiple, >= 2 = some concerns). The rule text is part of every report. The wording never says "safe" or "legit": "No strong risk signals were found by these checks. This is not a guarantee that the site is safe."

## API (`/api/v1`, Supabase token required)
* `POST /safe-scans {url}` runs the scan synchronously (5 to 40 s), stores the report, answers 201 with `{id, url, final_url, status, level, created_at, report}`. `url` may be a bare host (`example.com`). Refusals: 400 malformed URL, 403 non-public address or port, 429 more than `SAFE_SCAN_RATE_PER_HOUR` (default 20) scans in the last hour for this user.
* `GET /safe-scans` (light list), `GET /safe-scans/{id}` (with report), `DELETE /safe-scans/{id}`. Another user's id answers 404.
* `GET /capabilities` -> `integrations.safe_scan {available, reputation_lookup, rate_per_hour}`.
* Table `public.safe_scans` (migration `20261205000006_safe_scans.sql`, applied): RLS read/delete own rows; rows are written by the backend only.

## Configuration
`SAFE_SCAN_RATE_PER_HOUR`, `SAFE_SCAN_MAX_BODY_BYTES`, `SAFE_SCAN_TIMEOUT_SECONDS`, `SAFE_SCAN_DEADLINE_SECONDS`, `SAFE_BROWSING_API_KEY` (optional; without it the reputation check is reported as "not checked").

## Tests (all run, results in the Phase 10 report)
* `backend/tests/test_safescan.py`: 43 tests. SSRF guard with real resolver output (loopback, metadata address, decimal/hex IPs, IPv6, CGNAT, mixed public+private answers), redirect to an internal host is stopped before any request, DNS-rebinding pin, real HTTP against local servers that behave like specific sites (clean, suspicious, redirect chain, loop, slow, oversized, JSON, gzip, closed port), real TLS handshakes with certificates generated in the test (trusted CA, self-signed, expired), RDAP and Safe Browsing parsing against stand-in transports, summary rule, parser details, and a live scan of example.com.
* `backend/tests/test_safescan_api.py`: 7 tests against the real Supabase project (token required, persistence, RLS ownership, refusals not stored, per-user rate limit, capabilities, live scan through the API without any authorization).
* `frontend/src/pages/SafeScan.test.tsx`: 7 tests. Real browser check: Playwright logged in, opened Safe Scan, saw a refusal and a live scan of example.com render (no page errors).

## Limitations (honest)
* Trust signals are heuristics and the severity weights were chosen by the author and tuned on a handful of sites (example.com, youtube.com and the synthetic test pages). They have NOT been measured against a labelled set of phishing and legitimate sites, so no accuracy, false-positive or detection rate is claimed.
* Not implemented: brand impersonation / visual clone detection, text analysis for scam wording, and anything that needs JavaScript to run. These are listed in every report under "What this scan did not check".
* Google Safe Browsing: implemented, but NOT verified against the live API (no key was available); only the request and response handling are tested against a stand-in transport.
* RDAP covers the TLDs whose registries answer through the rdap.org bootstrap; for others the age is reported as "not checked". The registrable-domain logic is a heuristic (walks up the labels, skips `co.uk`-style suffixes), not the public suffix list.
* Privacy: the domain is sent to rdap.org (and the URL to Google when a key is set); the report lists these third parties. The scanned site sees our server's address and the user agent `AutoFix-SafeScan/1.0`.
* DNS rebinding is closed by connecting to the checked address; production should still isolate the worker at network level (egress rules).
* The scan runs inside the API request (up to 40 s). A large public deployment would move it to the queue.
