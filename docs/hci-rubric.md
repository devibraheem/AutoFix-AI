# HCI evaluation rubric (generated from backend/app/hci/rubric.py)

> Automated HCI assessment. Measurable defects are reproducible measurements against the cited rule. Heuristic recommendations are expert-style opinions generated from rules or a vision model; they are NOT the results of human usability testing and say nothing about measured user satisfaction or cognitive load.

## 1. Nielsen's 10 usability heuristics
### N1 — Visibility of system status
- **Criterion:** The interface keeps users informed about what is going on through timely, visible feedback after an action.
- **Required evidence:** screenshot before/after an action; DOM text near the control; list of visible status/progress/live regions
- **Automated checks:** feedback.focus_not_visible
- **Vision-assessable:** yes (advisory, confidence <= 0.6)
- **Severity guide:** major if an action with consequences gives no visible response; minor if the response is easy to miss.
- **Limitations:** A static capture cannot show transient feedback (toasts, spinners) that disappears quickly; absence of evidence is reported as uncertain.

### N2 — Match between system and the real world
- **Criterion:** Words, phrases and concepts are familiar to the target users rather than system-oriented jargon.
- **Required evidence:** visible UI text; page language
- **Automated checks:** nav.ambiguous_link_text
- **Vision-assessable:** yes (advisory, confidence <= 0.6)
- **Severity guide:** minor/cosmetic; major only when jargon blocks a primary task.
- **Limitations:** Who the target users are is unknown to the agent; a judgement on wording is an opinion without user research.

### N3 — User control and freedom
- **Criterion:** Users can leave unwanted states: undo, cancel, back, close.
- **Required evidence:** screenshot of dialogs/flows; visible close/cancel/back controls
- **Automated checks:** none (vision/human judgement only)
- **Vision-assessable:** yes (advisory, confidence <= 0.6)
- **Severity guide:** major if a modal/flow has no visible exit; minor otherwise.
- **Limitations:** Only visible controls on loaded pages are inspected; flows behind interaction are not explored by A2.

### N4 — Consistency and standards
- **Criterion:** Same things look and behave the same; platform and web conventions are followed.
- **Required evidence:** computed style tuples of same-role components across the page set
- **Automated checks:** consistency.component_variants, typography.font_families
- **Vision-assessable:** yes (advisory, confidence <= 0.6)
- **Severity guide:** minor; major if the same control type looks different in a way that hides its role.
- **Limitations:** Measured variance shows differences, not that users are confused; intentional variants (primary/secondary) exist.

### N5 — Error prevention
- **Criterion:** Design prevents problems: constraints, sensible defaults, confirmations for destructive actions, clear labels.
- **Required evidence:** form field DOM attributes; labels; input types
- **Automated checks:** prevention.unlabeled_input
- **Vision-assessable:** yes (advisory, confidence <= 0.6)
- **Severity guide:** major if a field has no accessible label; minor for missing hints/constraints.
- **Limitations:** Server-side validation and confirmation logic are invisible to a static capture.

### N6 — Recognition rather than recall
- **Criterion:** Options, actions and information are visible or easily retrievable; users do not have to remember.
- **Required evidence:** screenshot; visible navigation and control labels
- **Automated checks:** nav.empty_control_name
- **Vision-assessable:** yes (advisory, confidence <= 0.6)
- **Severity guide:** minor; major for icon-only primary actions without text or accessible name.
- **Limitations:** Whether users recall something depends on their experience; only the presence of cues is observable.

### N7 — Flexibility and efficiency of use
- **Criterion:** Accelerators (shortcuts, search, defaults) serve experts without burdening novices.
- **Required evidence:** screenshot; presence of search/shortcut affordances
- **Automated checks:** none (vision/human judgement only)
- **Vision-assessable:** yes (advisory, confidence <= 0.6)
- **Severity guide:** cosmetic/minor in most cases.
- **Limitations:** Efficiency can only be measured with timed tasks; the agent only observes the existence of affordances.

### N8 — Aesthetic and minimalist design
- **Criterion:** Interfaces do not contain irrelevant information; visual hierarchy makes important content prominent.
- **Required evidence:** screenshot; heading sizes; interactive element density; text amount above the fold
- **Automated checks:** hierarchy.heading_structure, cognitive.complexity_metrics
- **Vision-assessable:** yes (advisory, confidence <= 0.6)
- **Severity guide:** minor; major only if the primary content/action is not identifiable.
- **Limitations:** Structural density metrics are proxies. They are not measured cognitive load or user satisfaction.

### N9 — Help users recognize, diagnose and recover from errors
- **Criterion:** Error messages are in plain language, state the problem and suggest a solution.
- **Required evidence:** visible error message text and its DOM relationship to the field; screenshot of the error state
- **Automated checks:** none (vision/human judgement only)
- **Vision-assessable:** yes (advisory, confidence <= 0.6)
- **Severity guide:** major if an error state gives no indication of how to recover.
- **Limitations:** Error states are only evaluated if they appear on the loaded page; A2 does not provoke errors by submitting forms.

### N10 — Help and documentation
- **Criterion:** Help is easy to find, task-focused and concise when needed.
- **Required evidence:** screenshot; navigation labels pointing to help/support
- **Automated checks:** none (vision/human judgement only)
- **Vision-assessable:** yes (advisory, confidence <= 0.6)
- **Severity guide:** cosmetic/minor.
- **Limitations:** Absence of a help link is not necessarily a defect; the agent cannot know whether help is needed.

## 2. Evaluation parameters
| Parameter | Measurable / metric checks | Heuristics |
|---|---|---|
| layout | layout.horizontal_scroll, layout.clipped_content, layout.overlap, layout.occluded_interactive | N4, N8 |
| responsiveness | layout.horizontal_scroll, responsive.nav_unreachable, interaction.touch_target | N4, N7 |
| typography | typography.small_text, typography.font_families | N4, N8 |
| colors | color.contrast | N8 |
| navigation | responsive.nav_unreachable, nav.ambiguous_link_text, nav.empty_control_name, nav.page_title | N6, N2 |
| feedback | feedback.focus_not_visible | N1 |
| error_prevention | prevention.unlabeled_input | N5 |
| error_recovery | — (vision/human only) | N9, N3 |
| visual_hierarchy | hierarchy.heading_structure | N8 |
| cognitive_load | cognitive.complexity_metrics | N8 |

## 3. Checks
| Check | Class | Rule | Source | Exclusions | Limitation |
|---|---|---|---|---|---|
| `layout.horizontal_scroll` | measurable_defect | document scrollWidth exceeds the viewport width by more than 2 px at a viewport where the page is meant to fit | WCAG 1.4.10 Reflow (no 2-D scrolling at 320 CSS px for vertically scrolling content) | Content inside an element with its own horizontal scroll (overflow-x:auto|scroll) is not counted; position:fixed off-canvas panels are not counted. | Pages that legitimately need 2-D scrolling (maps, data grids) would be flagged at the page level; the measurement lists the offending elements so a human can judge. |
| `layout.clipped_content` | measurable_defect | text-bearing element whose content box is smaller than its content (scrollWidth/Height > clientWidth/Height by > 2 px) while overflow is hidden/clip | geometric rule (content larger than its clipping box) | text-overflow:ellipsis and -webkit-line-clamp are intentional truncation and not defects; scroll containers are not clipped. | Cannot know whether the cut-off text is also available elsewhere (e.g. a title attribute) beyond what the DOM shows. |
| `layout.overlap` | measurable_defect | two visible text-bearing or interactive elements, neither an ancestor of the other, intersect by more than 20 % of the smaller one | geometric rule (bounding boxes) | Legitimate overlays (dialog/modal/tooltip/menu semantics, scroll containers, ellipsis truncation) are not defects. Images/video/svg/canvas under text are treated as decorative backgrounds. | Bounding boxes are rectangles; rotated or clipped content can produce false positives and rounded/irregular shapes false negatives. |
| `layout.occluded_interactive` | measurable_defect | hit-test at the centre of a visible, in-viewport control returns an unrelated element | geometric rule (document.elementFromPoint) | Occlusion by dialog/modal semantics is legitimate. Fixed/sticky bars with visible text or controls are reported as a note, not a defect; transparent fixed layers over controls are defects. | Only controls inside the initial viewport are hit-tested (no scrolling, to avoid altering sticky layouts). |
| `responsive.nav_unreachable` | measurable_defect | a <nav>/header with several links on desktop has no visible link and no visible menu toggle on mobile | responsive comparison across viewports | A visible menu button (aria-expanded/aria-controls/aria-label menu) counts as reachable. | The menu is not opened by A2, so the contents of an existing menu are not verified. |
| `color.contrast` | measurable_defect | contrast ratio below 4.5:1 (normal text) or 3:1 (large text >= 24 px, or >= 18.66 px bold) using computed foreground and effective background | WCAG 1.4.3 Contrast (Minimum) | Disabled controls and decorative/hidden text are exempt. Text over images/gradients cannot be measured and is reported as uncertain. | The effective background is composited from solid ancestor colors only; opacity/filters/blend modes outside that are not modelled. |
| `interaction.touch_target` | measurable_defect | visible interactive element smaller than 24 x 24 CSS px at the mobile viewport | WCAG 2.5.8 Target Size (Minimum) | Inline links inside running text are exempt; elements with sufficient spacing are not modelled (strict size only). | Spacing-based exceptions of WCAG 2.5.8 are not modelled, so this can over-report densely spaced small controls. |
| `feedback.focus_not_visible` | measurable_defect | after Tab focus, none of outline, box-shadow, border colour, background or text-decoration changed | WCAG 2.4.7 Focus Visible | Browser default focus rings (outline: auto) count as visible. | Only the first controls reached by Tab are tested (desktop viewport). |
| `prevention.unlabeled_input` | measurable_defect | visible input/select/textarea (not hidden/submit/button) has no <label>, aria-label, aria-labelledby or title; placeholder alone does not count | WCAG 1.3.1 / 3.3.2 / 4.1.2 | Controls hidden from users are exempt. | Labels injected after load by scripts that run late are not seen. |
| `nav.empty_control_name` | measurable_defect | visible link/button with no text, aria-label, aria-labelledby, title or labelled image | WCAG 4.1.2 Name, Role, Value / 2.4.4 | Decorative controls hidden from assistive technology are exempt. | Names provided only via CSS pseudo-element content are not seen. |
| `nav.page_title` | measurable_defect | empty or missing <title> | WCAG 2.4.2 Page Titled | none | none |
| `nav.ambiguous_link_text` | heuristic_metric | visible link text such as 'click here', 'here', 'read more', 'more' without context | heuristic (WCAG 2.4.4 technique advice) | Links with an aria-label or surrounding context are not flagged. | Context may exist visually that the DOM does not expose. |
| `typography.small_text` | heuristic_metric | visible text with computed font size below 12 px (body-like content) | convention (no normative minimum exists) | Legal/footnote text is commonly small by design. | The threshold is a convention, not a standard. |
| `typography.font_families` | heuristic_metric | more than 3 distinct font families or more than 8 distinct font sizes among visible text | convention (design-system practice) | Icon fonts and monospace code blocks are excluded. | Variety is not proof of poor design. |
| `consistency.component_variants` | heuristic_metric | four or more buttons on one page with at least four distinct style tuples (font size, radius, colors, padding) | convention (consistency and standards) | Deliberate primary/secondary/danger/icon variants account for up to three styles. | Cannot know which variants are intentional. |
| `hierarchy.heading_structure` | heuristic_metric | no <h1>, several <h1>, skipped heading levels, or headings not larger than body text | WCAG 1.3.1 / 2.4.6 advice + convention | Component libraries sometimes use visual styling independent of semantics. | Semantic structure is not the same as visual prominence. |
| `cognitive.complexity_metrics` | heuristic_metric | many visible interactive controls or links (> 40) or navigation items (> 9) in the first viewport | convention (Hick/Miller-style rules of thumb) | Dense but purposeful tools (dashboards) are expected to be complex. | A structural proxy only. It is NOT a measurement of cognitive load or user effort. |

## 4. Viewports
- desktop: 1280x800 (mobile emulation: False)
- tablet: 820x1180 (mobile emulation: True)
- mobile: 390x844 (mobile emulation: True)
