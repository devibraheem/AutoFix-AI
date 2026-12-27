# Phase 12: Simple Scan reads the whole site (crawl + 8 analysers + design review)

Simple Scan (formerly "Safe Scan") works on any public URL without authorization. Before this phase it analysed ONE page. Now it crawls the site and reports per area. Deep Scan is unchanged and is the next piece of work.

## What happens when a user enters a site
1. **Crawler** (`app/safescan/crawl.py`): reads `robots.txt` (obeyed for the agent name `AutoFix-SafeScan`) and `sitemap.xml`, follows the site's own links, up to `SAFE_SCAN_MAX_PAGES` (12) pages, choosing different sections (first path segment) before repeating one. `/index.html` and pages with identical text count once. Error pages (4xx/5xx) are reported as broken links, never analysed as content. Links to OTHER sites are counted, never requested. Every request uses the Phase 10 guard (public addresses only, IP pinning, size and time limits, GET only, no cookies, no JavaScript).
2. **Site probes**: does `http://` redirect to https, is there a `security.txt`, what does a made-up address return (soft 404), up to 6 same-site JavaScript files are read for key-shaped strings.
3. **Analysers** (`app/safescan/analyzers.py`, `scan.py`) over all crawled pages. Every finding carries `agent` and `pages` (where it was seen):
   * Trust & safety: domain age, certificate, redirects, login forms, reputation list, scam-style wording (5 families; counts only when several appear).
   * Security: header consistency across pages, weak/zero HSTS, cookies, GET password forms, http form posts, third-party scripts without SRI, AWS/Stripe/GitHub/Slack/private-key/Google-key patterns (values are shortened in the report), server error text, http to https, security.txt.
   * Privacy & data: 30 known tracker/ad hosts, third-party domains, tracking cookies set before consent, privacy-policy link, cookie-notice text, forms that collect personal data, emails in plain text.
   * Content & readability: Flesch reading ease (English only, 0 to 100, raw value kept), sentence length, thin pages, titles, descriptions, placeholder text (`Lorem ipsum`, `{{ x }}`).
   * Usability: broken internal links (each tested with one GET), 404 behaviour, navigation, contact/about link, landmarks, skip link, search, redirect chains.
   * Accessibility and Performance: per page (HTML only, not Lighthouse).
4. **Design & usability (HCI, UI, UX)**: the existing A2 engine opens up to `SAFE_SCAN_DESIGN_PAGES` (4) crawled pages in Chromium at three sizes. No click, no typing, no submit. `POST /safe-scans/{id}/design-review`.

The report (`safe-scan-2`) adds `crawl` (coverage, robots, skipped, stopped_by), `pages` (one row per page), `agents` (what each did and its checks) and `measurements.site`. The summary level still comes only from the `trust` findings and never says "safe".

## Honest limits
* The analysers are deterministic rules. No AI model reads the pages in Simple Scan; Gemini is not used here.
* JavaScript is not run in the HTML analysis (single-page apps show little text). The design review does run the page in a browser.
* Reading ease is English-only. Tracker list is 30 services, not exhaustive. Scam wording is a weak keyword heuristic.
* Thresholds (e.g. thin page under 120 words, HSTS under 180 days) are the author's choices, not measured against labelled data.
* (Phase 13 raised this: see below.) The scan stopped at 12 pages and 70 seconds; the report says how many pages were left. A scan takes about 20 to 70 seconds, plus 30 to 90 seconds for the design review.
* No accuracy figure is claimed. Two checks were compared with the real site by hand (books.toscrape.com): http not redirecting, an http script on https, no robots.txt, HSTS `max-age=0`; all true.

## Bugs found by running it on a real site
* Phase 10 counted a link whose only content is an image with alt text as an empty link (false positive). Fixed in the parser; test added.
* The crawler counted `/` and `/index.html` as two pages, and a robots.txt with a relative `Sitemap:` line was ignored. Fixed; tests added.

## Tests
`tests/test_safescan_crawl.py` (11, a real local multi-page site with planted problems: robots-forbidden path must never be requested, no other host contacted, leaked key never copied into the report), the 43 Phase 10 tests, `test_safescan_api.py` (9, real Supabase and Chromium), frontend 80. Live run on books.toscrape.com: 12 pages, 41 links, 36 s for the quick report.

## Phase 12b - plain-English report, technology, pictures and download (2026-12-05)
* **Plain English.** Evidence is no longer shown as JSON. `frontend/src/lib/plain.ts` turns lists, tables and small records into labelled text. Every finding says which pages it was seen on, by page name. Design findings show the visible text of affected elements ("Add to basket") and keep the CSS selector only under "Technical detail (for developers)".
* **Visuals.** A severity bar per section, "Fix these first", an issues-by-page table (page x area), and a per-page delay chart (dark = waiting for the server, light = the rest of the download; red above the 800 ms limit the scan itself uses).
* **Technology** (`backend/app/safescan/techstack.py`). Recognised only from visible traces on the entered page and its headers: Server / X-Powered-By, generator tag, well-known file paths and markers, CDN headers, library file names with versions (also from folder names such as `/jquery/1.9.1/`). Each item says how it was recognised. Plus counts of headings, links, images, forms, scripts and style files. The only "outdated" claim is jQuery before 3.5.0 (CVE-2020-11022 and CVE-2020-11023), because that is a published fact. Report field: `technology`.
* **Pictures.** Design findings with a known element position get a cropped screenshot with a red box. They exist only in a temporary folder during the review and in the response of that request. They are NOT saved in the report or the database; opening a scan later shows a note instead.
* **Download.** `Download report` builds one self-contained HTML file in the browser (no scripts, no external files, all scanned text escaped, pictures embedded only if they are our own JPEG data). It prints cleanly to PDF from any browser. AutoFix keeps no copy. The button waits for the design review so the file includes it.
* **Page names on findings.** Findings that come from the entered page itself (for example http files on an https page, slow response, no compression) now name that page instead of saying "whole site". Header and TLS findings stay site-wide.
* **Limits.** Technology detection is a list of known signs, not a complete scan; a technology that leaves no trace is not listed. The report is HTML, not a generated PDF file. Screenshots cover design/accessibility elements the browser measured, not headers, cookies or trackers.


## Phase 12d - measured accuracy of technology detection
How to run: `cd backend; PYTHONPATH=. python evals/tech_eval.py` (read-only GET of 21 home pages, writes `evals/tech_results.json`). Labels: `evals/tech_labels.json`.

Labels are sites whose own public documentation says what they are built with (WordPress.org, Next.js, Gatsby, Nuxt, Angular, Svelte, Hugo, Jekyll, Docusaurus, Astro, Drupal, Bootstrap, nginx, Cloudflare, ...). Labels were written before the run. Sites I was not sure about were left out (ghost.org was removed after the run when the page itself showed a Hugo generator tag, so my label was doubtful).

First run: 17 of 24 labelled items found (71%). Reading the misses found real bugs, fixed:
- generator tag with no quotes (`<meta name=generator content="Hugo ...">`, common in minified pages) was ignored; names were shown lower-case; the generator header and tag could appear twice (`Drupal` and `Drupal 11 (https://...)`). Now parsed in one place with name and version.
- WooCommerce was reported on wordpress.org because the word appeared inside a script value. A false positive. Now needs a plugin path, a WooCommerce stylesheet or a page class.
- one label was wrong on my side (`Vue` instead of the detector's name `Vue.js`).

After fixes: 19 of 22 labelled items found (86%) on 20 sites. joomla.org answered our scanner with a 403 page, so it is left out (blocked, not a detector miss).

The 3 remaining misses are real limits, not bugs: python.org (Django), php.net (PHP) leave no visible trace; tailwindcss.com serves a hashed stylesheet name.

Read this number carefully: 20 sites chosen by me, mostly well-known developer sites that tend to be easy to recognise; only things I could label with confidence; no measure of false positives beyond reviewing the extras by hand (extras such as Alpine.js on gohugo.io and Svelte on astro.build were not verified). It shows the detector works and where it fails. It is not an accuracy guarantee for any random website.


## Phase 13 - whole-site crawl, every page analysed, exact places, pictures
Why: the crawler stopped at 12 pages and only the entered page was checked for headers, cookies, mixed content and speed. Findings named the issue but not the exact place.

What changed
* Crawl: pages are fetched 5 at a time (`SAFE_SCAN_WORKERS`), up to `SAFE_SCAN_MAX_PAGES` (default 200, hard ceiling 1000 in code) within `SAFE_SCAN_CRAWL_SECONDS` (default 420). A site whose robots.txt sets a crawl delay is read one page at a time with that pause. Still read-only, GET only, robots.txt obeyed, SSRF guard on every hop. When a limit stops the crawl, the report says how many pages were left and why.
* Every page is now checked (not only the first): security headers, cookies, mixed content, forms, scripts without integrity check, keys in the page source, error messages, and the speed items (slow first byte, no compression, large HTML, many redirects, blocking scripts, caching). Up to 30 same-site script files are read for key-shaped strings.
* Exact place: each finding has `locations` - page, kind (header, cookie, element, source, page), a plain sentence, the source line number, a short quote of the real line or header list, and a CSS selector when the thing is an element. Secret values and cookie values are hidden in the quote. Capped at 60 per finding; `locations_total` keeps the real count.
* Pictures: `POST /v1/safe-scans/{id}/evidence` opens the pages that have visible elements (forms, password boxes, images/frames loaded over http, links), draws a red box and returns the pictures in the response only (nothing stored; text boxes are blanked in the picture). At most 20 pages and 60 pictures per request. Things with nothing to circle (a missing header, a cookie, a line inside a script file) keep their written place and get no picture.
* Background jobs: `POST /v1/safe-scans/jobs` returns at once, `GET /v1/safe-scans/jobs/{id}` gives progress (pages read / found, current page, phase) and the finished scan, `POST .../cancel` stops it. One running scan per user, 6 overall. Progress lives in server memory only (a restart loses running jobs; several server processes would need a shared store such as Redis).
* The design review (browser, 3 screen sizes) now covers up to 10 pages (was 4).
* The old `POST /v1/safe-scans` (one request, waits for the whole scan) still works.

Real checks: books.toscrape.com, 120 pages in 96 s; demo.testfire.net through the real UI: progress card, pictures, PDF download, no page errors. The password box on /login.jsp (line 119) was found, boxed in a picture and listed with its line.

Limits to remember
* Pages that only appear after JavaScript runs, pages behind a login, and pages the site's robots.txt forbids are not read. A site with more than the page limit is read only up to the limit.
* The picture step opens at most 20 pages; the design review at most 10. Pages beyond that are still analysed from their HTML but are not opened in a browser.
* Headers and cookies are what the server sent to our scanner (one request per page).
* The "exact place" of a finding that comes from a script file is the file and line, not a place on the screen.


## Phase 14 - coverage, new checks, rendered pages, verification, issue viewer
Nothing here is saved beyond the scan's text findings that were already stored; pictures and PDFs stay in the response/in memory.

* **A. Coverage (`crawl.coverage`)**: addresses found, read, waiting, failed, skipped (robots / other), duplicate, JavaScript-required, login/access-blocked, coverage %. `complete` is true only when nothing waits, no limit stopped the crawl and robots.txt hid nothing; otherwise the report says "Partial scan" and why. "JavaScript-required" (almost no text in the HTML but scripts present) and "login-blocked" (401/403 or a redirect to a login address) are estimates from the plain download.
* **C. New checks** (`app/safescan/linkcheck.py`, parser spots in `html_checks.py`): alt text, unlabeled fields, empty buttons/links now list every element with line, tag and selector on every page; JSON-LD structured data (invalid JSON / no @type) with line; redirect chain (3+), https→http redirect, redirect loop, internal links that redirect; links to OTHER sites are requested once each (GET, 1-byte body, same SSRF guard, at most 3 per host, 80 total, 45 s budget; 401/403/429/405/999 are "could not be verified", never "broken").
* **D. Rendered pages** (`app/safescan/browser_check.py`, `POST /v1/safe-scans/{id}/browser-check`): up to 25 pages (JavaScript pages first) opened with JavaScript on through the same read-only browser as the design review. Records console errors, uncaught script errors, files that failed to load, images that did not load (with the network reason), pages empty after render, pages whose content only exists after scripts, and same-site links that only exist after JavaScript (listed, not crawled). Requests our own policy refuses are not blamed on the site.
* **E. Verification agent** (`app/safescan/verify.py`, `POST /v1/safe-scans/{id}/verify`): reads the affected places again. Page rules (headers, cookies, alt text, structured data, redirects) are re-applied to a fresh fetch; broken links are re-requested; quoted source lines must still be in the page; browser findings are re-opened in the browser. Each finding becomes `confirmed`, `suspected` (not reproduced) or `needs_review` (wording, site-wide measurements: no second reading possible). Honest limit: same server, same rules - it shows stability, not an independent expert opinion; timing varies.
* **B. Issue viewer** (`app/safescan/page_view.py`, `POST /v1/safe-scans/{id}/page-view`, `IssueViewer.tsx`): "Show on page" next to every exact place and "N issues · view" per page open a full-page picture (desktop or phone, up to 5000 px, text fields blanked) with numbered boxes MEASURED on the live page from each stored selector, zoom, fit-width, and a side panel with explanation, source line, root cause, impact, fix and a before/after code line. An issue whose element is not found gets no box (listed as "not found on the page"); issues with nothing to circle (headers, cookies, script lines) are listed separately. Max 2 views at once.
* **Advice** (`app/safescan/advice.py`): a written catalogue (no AI model) of root cause / impact / fix for ~70 checks; the code-level fix is built from the quoted source line. A check with no entry says so. Root causes are likely causes, not facts about the site's code.
* **Stop = partial result**: stopping a scan after pages were read ends the crawl and returns the report for those pages, marked partial.
* Report/PDF now also carry the coverage, verification, rendered-page table, and per-finding root cause / impact / fix.

Not done (and why)
* Resume after a restart, saved checkpoints, "download a finished report again later": these need the scan state or pictures to be stored, which contradicts the rule that nothing but the existing text findings is kept. Jobs live in server memory only.
* Before/after screenshots: nothing is changed on the scanned site, so there is no "after".
* Eleven separately named agents: the agents are the analysers that exist (crawler, security, privacy, content, usability, trust, accessibility, performance, design/HCI, rendered-page, verification). They are rule-based programs; no AI model writes findings.
* Pages behind a login or CAPTCHA are not read; JavaScript-only addresses are listed but not crawled further.

## Phase 15 - the AI agent crew inside Simple Scan

Until Phase 14 the "agents" of Simple Scan were rule-based analysers (functions). They are still the evidence layer, but they are not agentic AI.
Phase 15 adds a real crew of four LLM agents (Gemini through the existing `ManagedLLM`) that works on a finished scan: `backend/app/safescan/crew.py`.

| Agent | What it decides | How its output is checked in code |
|---|---|---|
| Planner | which findings matter most, which pages to re-read | only real finding ids and crawled pages are accepted |
| Investigator | a real tool loop: each step the model picks `read_page`, `show_evidence`, `list_pages` or `conclude`; it may not conclude before two tool uses | tools are read-only; `read_page` works only on pages of the scan and goes through the SSRF-guarded fetcher; every result becomes a numbered evidence ref (`no_csp:E1`, `read2`); the write-up must cite offered refs, may not contain guarantees, and numbers in root cause/impact must appear in the evidence |
| Skeptic | accepts / weakens / rejects each analysis (also weakens generic advice) | rejected analyses are kept in the trace and listed as "claims the crew threw away" |
| Reporter | orders the accepted fixes into an action list and a short brief | actions with unknown finding ids or unsupported numbers are dropped |

- API: `POST /v1/safe-scans/{id}/agents` starts a background run, `GET .../agents?since=N` returns agent lanes + new trace lines (live panel), `POST .../agents/cancel`. A finished run is saved with the scan (`report.crew`); each finding in the view gets `ai` (only analyses that survived).
- Safety: all website text is redacted, stripped of instruction-like sentences and wrapped in `<untrusted_data>` before it reaches the model; the model can only choose among tools we offer. Today's date is given to every call (a model cannot judge "expires 2026" without it). Model output is not passed through the redactor (it turned "Basic accessibility" into "[REDACTED]").
- UI: "AI agent crew" card with the four lanes, brief, counts, tokens, thrown-away claims and the full trace; "AI analysis for this site" block under each finding, in the issue viewer and in the PDF/HTML (always labelled as AI, always with its evidence).
- Honest degradation: no model / quota used up / every call failing -> status `unavailable` with the reason; planner failure -> severity-order fallback; some agent failed -> `partial`. The rule-based report is never changed.
- Tests: `tests/test_safescan_crew.py` (7, scripted model + real local web server), API test, frontend +3. Real run: demo.testfire.net with Gemini `gemini-3.1-flash-lite`: 6-8 model calls, ~25-33k tokens, 8 analyses, trace of 34 steps; the Skeptic rejected a claim in one run and accepted all 8 in another.
- Limits (stated, not hidden): model output can be wrong; a small model sometimes writes advice for the wrong server (e.g. Apache directives for Tomcat) and the Skeptic does not always catch it; the Skeptic is the same model family; only the top 8 findings are analysed in depth, the rest keep the catalogue advice; Gemini free-tier quota is per day per model (`gemini-3.5-flash` was used up on 2026-12-06; `gemini-3.1-flash-lite` answered).

### Phase 15b - the crew is now a LangGraph graph, with a revision loop and model fallback
- Orchestration: `safescan/crew.py` builds a LangGraph `StateGraph` (same library as the Deep Scan orchestrator; not CrewAI). Nodes: `plan -> investigate -> review -> (revise -> review) -> report`. Routing is code-decided from the state: nothing survived the code check -> straight to `report`; the Skeptic or the code check objected and the revision budget is left -> `revise`; out of time / stopped -> the Skeptic is skipped and claims are marked NOT reviewed.
- Revision loop (the part a plain pipeline cannot do): a claim that was objected to goes back to the Investigator ONCE (`MAX_REVISIONS = 1`, at most 4 claims), with the objection (wrapped as untrusted data) and the evidence it already collected; the Skeptic then checks the rewrite. A claim that is rejected again stays rejected; the loop cannot run forever. The result carries `graph.path` (the nodes that really ran) and `revised` (first objection and outcome); the UI and PDF show both.
- Model fallback: `llm/fallback.py` `FallbackProvider`. When the main model answers 429 (quota used up) or 404 (model gone), the run switches to the next model of `GEMINI_FALLBACK_MODELS` (default `gemini-3.1-flash-lite`) for the rest of the run and records it in `model_switches`; the UI and PDF say so. Other errors are NOT treated as a model problem and never trigger a switch. Only the crew uses the fallback (`build_provider(settings, fallback=True)`).
- Tests: `tests/test_safescan_crew.py` now 11 (graph path, revision round, bounded revision, fallback, no switch on unrelated errors); frontend asserts on graph line, switch notice and PDF text.
- Real run (demo.testfire.net): main model `gemini-3.5-flash` had no quota, the run moved to `gemini-3.1-flash-lite` by itself and completed (11 requests, 2 of them the refused 429s, 34k tokens, path plan -> investigate -> review -> report). In that run nothing was rejected, so the revision branch was proven by the scripted tests, not by the live run.
