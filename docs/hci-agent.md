# HCI & UX Evaluation Agent (A2) — Phase 6A

Code: `backend/app/hci/` (rubric, probe, checks, browser, vision, engine, fixes, repair_bridge, remeasure, human_review),
`backend/app/agents/hci_agent/agent.py`, `backend/app/api/hci.py`, `backend/app/workers/hci_manager.py`.
Rubric: [hci-rubric.md](hci-rubric.md) (generated from `rubric.py`). Reused unchanged: egress policy proxy / target guard,
EvidenceStore + Redactor, ManagedLLM, orchestrator dispatcher, Phase 5 repair and verification.

> **What A2 is and is not.** Measurable defects are reproducible measurements against a cited rule. Heuristic
> recommendations are expert-style opinions from rules or a vision model. **None of it is the result of human usability
> testing**, and A2 never claims measured user satisfaction or cognitive load.

## 1. Three result classes (kept apart in every finding and report)
| Class | Basis | Confidence | Example |
|---|---|---|---|
| `measurable_defect` | deterministic measurement vs rule (WCAG 2.x or a geometric rule), stable in two consecutive measurements | 0.9 | contrast 2.32:1 < 4.5:1; page 716px wide in a 390px viewport; control covered by another element |
| `heuristic_recommendation` | rule metric (e.g. 4 button styles) or the vision model, tied to a Nielsen heuristic | <= 0.6 | "no dominant primary action above the fold (N8)" |
| `uncertain` | evidence insufficient: text over image/gradient, not reproducible across two measurements, viewport failed to load, truncated probe, model says evidence_sufficient=false | 0.3 | "contrast of gradient text could not be measured" |

All are `Finding`s with category `ux`, source `a2_hci`, `repair_eligible=false`, `validation_status` unvalidated (uncertain: inconclusive),
and a `reproduction.environment.hci` block: check id, rule + source, heuristics (id + name), viewports, selector, affected elements,
measurement, notes, basis, fix suggestion, `human_usability_test: false`.

## 2. Evidence collection
Playwright/Chromium at desktop 1280x800, tablet 820x1180, mobile 390x844 (mobile emulation, touch). Per page/viewport:
viewport screenshot (+ capped full-page for desktop and mobile), a DOM/computed-style snapshot (`hci_snapshot`: element boxes, font sizes,
colours, positions, visibility, interactive flags), measured twice 350 ms apart. Text inputs/textareas are masked in screenshots.
Everything is stored in the shared `EvidenceStore`; an existing screenshot of the same URL and viewport size (A1 desktop capture or an earlier A2
run in the same scan) is reused instead of recaptured. Sample images: `experiments/phase6a/screenshots/`.

Safety is inherited: policy egress proxy, authorized origin only, GET/HEAD only. A2 never clicks, types or submits; it reads layout, presses Tab and
takes screenshots.

## 3. Measurable checks and the legitimate cases they must not flag
See [hci-rubric.md](hci-rubric.md) §3 for rule, source, exclusions and limitations of each check. Not counted as defects: dialog/modal/tooltip/menu
overlays, fixed/sticky bars over content (counted separately), ellipsis and line-clamp truncation, scroll containers, text over images, notification
badges (descendants), visually-hidden patterns, disabled controls, inline links, native checkboxes.

## 4. Vision (Gemini) assessment — optional, explicit consent
`use_vision` + `send_screenshots` must both be set (screenshots may show personal data). The model gets the screenshots, a sanitized element table with
refs (`E#`, page text is wrapped as untrusted data, injection phrases removed, secrets redacted) and the already-measured defects. It must return, per item:
heuristic id, viewport, `screenshot_ref` (S#), `element_ref` (E# or `page`), observation, justification, recommendation, severity, confidence.
Code rejects: unknown heuristics, refs that were not offered, viewport mismatches, claims about real users/usability tests/measured cognitive load,
thin justifications; caps confidence at 0.6; marks `evidence_sufficient=false` as uncertain; vision items can never become measurable defects or
repair candidates. Without a provider the vision step reports `blocked`; the measurable results are unaffected.

## 5. Repair integration (Phase 5 reuse)
* Every finding carries a concrete suggestion (contrast fixes include a computed colour that meets the ratio).
* `repair_bridge.route_to_repair` produces a `RepairRequest` **only** for measurable defects whose fix can be re-measured
  (layout overflow/clipping/overlap/occlusion, contrast, touch target, focus, labels, names, mobile nav), **with explicit `developer_approved=true`**
  and an authorized source repository. Heuristic/vision/uncertain items are never routed: they stay suggestions for a human.
* Verification (A7) uses A2 as the independent reproduction: it re-measures the same check (same viewport and selectors) on the app started in the
  sandbox, twice at baseline and twice after the patch, and also compares ALL measurable defects before/after: a patch that merely hides the symptom
  (e.g. `overflow-x:hidden`, which clips the table) is rejected because it introduces a new `layout.clipped_content` defect.
* `.css` and `.html` were added to the editable file types; the whole Phase 5 workflow (3 attempts, rollback, developer review, branch/PR only
  after approval, no merge/deploy) is unchanged. UI verification needs the process sandbox (loopback access); it is refused with the Docker backend.

## 6. API and orchestrator
`POST /api/hci/runs` (target_url, attestation, pages, max_pages, viewports, use_vision, send_screenshots), `GET /api/hci/runs/{id}`, `.../report`,
`.../evidence/{evidence_id}` (screenshots), `POST .../cancel`, `GET /api/hci/rubric`. Orchestrator: select `a2_hci` to add an advisory A2 pass over the
visited pages (typed tool `a2_hci.assess_pages`, bounded args); its findings are held as advisory, never sent to AIBV, never auto-confirmed.
No vision in orchestrated runs (needs explicit per-run consent).

## 7. Running it
```powershell
cd backend
.\.venv\Scripts\python scripts\run_hci_demo.py --vision none        # measurable + rule metrics on the benchmark pages
.\.venv\Scripts\python scripts\run_hci_demo.py --vision scripted    # MOCK vision model (exercises the vision path + validation)
.\.venv\Scripts\python scripts\run_hci_demo.py --vision gemini      # real Gemini Vision; BLOCKED without GEMINI_API_KEY
.\.venv\Scripts\python scripts\generate_hci_rubric.py               # regenerate docs/hci-rubric.md
```
Reports: `experiments/phase6a/` (per page JSON, `evaluation_*.json`, human-review worksheet). Benchmark: `benchmark/hci/server.py`
(`/good`, `/good?modal=1`, `/faulty`, `/responsive`, `/inconsistent`, `/forms`, `/inject`), ground truth `benchmark/ground_truth/hci_faults.json`.

## 8. Results so far (honest)
* Seeded-fault benchmark: 13/13 expected measurable defects found, 0 unexpected on the correct pages (precision 1.0, recall 1.0). **The pages and the
  checks were written by the same author**, so this shows the checks work on faults they were designed for, not general accuracy. The correct `/good`
  page still receives one heuristic observation (button style variants), reported as such.
* Real Gemini Vision (`gemini-3.5-flash`) WAS run on the benchmark pages (experiments/phase6a/page_*_gemini.json). All items passed the grounding validation (heuristic id, S#/E# refs). Quality is mixed:
  the first run misread A2's own privacy mask (solid magenta over text inputs) as a design defect and reported legitimate tooltips/modals as overlaps; the prompt now names the masks and the legitimate
  patterns, which removed those items (16 -> 9 items), but remaining items are still debatable (e.g. an intentional ellipsis called "severely truncated"). That is why they stay `heuristic_recommendation`
  (confidence <= 0.6, never repair-eligible) and need human review. No agreement with human reviewers was measured (worksheet still unreviewed).
* **Comparison with independent human review is NOT done.** `export_worksheet` writes the AI's heuristic findings with empty reviewer fields;
  `compare` reports an agreement figure only after >= 5 completed rows. The demo produced 3 rows, so no agreement figure exists.

## 9. Limitations
* Three fixed viewports, Chromium only; real devices and other browsers can differ.
* No interaction: error messages, feedback after actions, flows behind clicks/login and dynamic states are not evaluated (N1/N3/N9 are only partly covered).
* Occlusion is hit-tested only inside the initial viewport; focus visibility only for the first 10 Tab stops (desktop); touch targets use the strict 24px size
  without WCAG spacing exceptions; contrast uses solid ancestor backgrounds only; overlap uses bounding boxes.
* Up to 700 elements per viewport are measured; larger pages produce an `uncertain` partial-measurement finding.
* Heuristic metrics (button variants, font variety, heading structure, complexity) use convention thresholds, not standards, and are structural proxies.
* UI repair verification re-measures A2's own checks; it cannot judge visual quality beyond them, so developer review of the diff remains mandatory.
