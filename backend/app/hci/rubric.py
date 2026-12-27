"""Documented HCI evaluation rubric: Nielsen's 10 usability heuristics + the measurable evaluation parameters.

Single source of truth. `docs/hci-rubric.md` is generated from this module (`scripts/generate_hci_rubric.py`), the
vision prompt takes its heuristic ids from it, and findings must cite an id from it.

Honesty rules baked into the rubric:
* `MEASURABLE_CHECKS` are deterministic measurements against a stated, citable rule (WCAG 2.x success criteria or an
  explicit geometric rule). They are reproducible; they are NOT user-research results.
* Heuristic assessments (rule metrics or the vision model) are expert-style opinions. They are labelled as such,
  carry a confidence <= 0.6 and must never be described as usability-test results, user satisfaction or measured
  cognitive load.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Heuristic:
    id: str  # N1..N10
    name: str
    criterion: str
    required_evidence: tuple[str, ...]
    automated_checks: tuple[str, ...]
    vision_assessable: bool
    severity_guide: str
    limitations: str


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    classification: str  # measurable_defect | heuristic_metric
    rule: str
    rule_source: str
    heuristics: tuple[str, ...]
    parameter: str
    default_severity: str
    legit_exclusions: str
    limitation: str


HEURISTICS: tuple[Heuristic, ...] = (
    Heuristic(
        "N1",
        "Visibility of system status",
        "The interface keeps users informed about what is going on through timely, visible feedback after an action.",
        (
            "screenshot before/after an action",
            "DOM text near the control",
            "list of visible status/progress/live regions",
        ),
        ("feedback.focus_not_visible",),
        True,
        "major if an action with consequences gives no visible response; minor if the response is easy to miss.",
        "A static capture cannot show transient feedback (toasts, spinners) that disappears quickly; absence of evidence is reported as uncertain.",
    ),
    Heuristic(
        "N2",
        "Match between system and the real world",
        "Words, phrases and concepts are familiar to the target users rather than system-oriented jargon.",
        ("visible UI text", "page language"),
        ("nav.ambiguous_link_text",),
        True,
        "minor/cosmetic; major only when jargon blocks a primary task.",
        "Who the target users are is unknown to the agent; a judgement on wording is an opinion without user research.",
    ),
    Heuristic(
        "N3",
        "User control and freedom",
        "Users can leave unwanted states: undo, cancel, back, close.",
        ("screenshot of dialogs/flows", "visible close/cancel/back controls"),
        (),
        True,
        "major if a modal/flow has no visible exit; minor otherwise.",
        "Only visible controls on loaded pages are inspected; flows behind interaction are not explored by A2.",
    ),
    Heuristic(
        "N4",
        "Consistency and standards",
        "Same things look and behave the same; platform and web conventions are followed.",
        ("computed style tuples of same-role components across the page set",),
        ("consistency.component_variants", "typography.font_families"),
        True,
        "minor; major if the same control type looks different in a way that hides its role.",
        "Measured variance shows differences, not that users are confused; intentional variants (primary/secondary) exist.",
    ),
    Heuristic(
        "N5",
        "Error prevention",
        "Design prevents problems: constraints, sensible defaults, confirmations for destructive actions, clear labels.",
        ("form field DOM attributes", "labels", "input types"),
        ("prevention.unlabeled_input",),
        True,
        "major if a field has no accessible label; minor for missing hints/constraints.",
        "Server-side validation and confirmation logic are invisible to a static capture.",
    ),
    Heuristic(
        "N6",
        "Recognition rather than recall",
        "Options, actions and information are visible or easily retrievable; users do not have to remember.",
        ("screenshot", "visible navigation and control labels"),
        ("nav.empty_control_name",),
        True,
        "minor; major for icon-only primary actions without text or accessible name.",
        "Whether users recall something depends on their experience; only the presence of cues is observable.",
    ),
    Heuristic(
        "N7",
        "Flexibility and efficiency of use",
        "Accelerators (shortcuts, search, defaults) serve experts without burdening novices.",
        ("screenshot", "presence of search/shortcut affordances"),
        (),
        True,
        "cosmetic/minor in most cases.",
        "Efficiency can only be measured with timed tasks; the agent only observes the existence of affordances.",
    ),
    Heuristic(
        "N8",
        "Aesthetic and minimalist design",
        "Interfaces do not contain irrelevant information; visual hierarchy makes important content prominent.",
        ("screenshot", "heading sizes", "interactive element density", "text amount above the fold"),
        ("hierarchy.heading_structure", "cognitive.complexity_metrics"),
        True,
        "minor; major only if the primary content/action is not identifiable.",
        "Structural density metrics are proxies. They are not measured cognitive load or user satisfaction.",
    ),
    Heuristic(
        "N9",
        "Help users recognize, diagnose and recover from errors",
        "Error messages are in plain language, state the problem and suggest a solution.",
        ("visible error message text and its DOM relationship to the field", "screenshot of the error state"),
        (),
        True,
        "major if an error state gives no indication of how to recover.",
        "Error states are only evaluated if they appear on the loaded page; A2 does not provoke errors by submitting forms.",
    ),
    Heuristic(
        "N10",
        "Help and documentation",
        "Help is easy to find, task-focused and concise when needed.",
        ("screenshot", "navigation labels pointing to help/support"),
        (),
        True,
        "cosmetic/minor.",
        "Absence of a help link is not necessarily a defect; the agent cannot know whether help is needed.",
    ),
)

# Evaluation parameters from the product specification, mapped to measurable checks and heuristics.
PARAMETERS: dict[str, dict[str, object]] = {
    "layout": {
        "checks": (
            "layout.horizontal_scroll",
            "layout.clipped_content",
            "layout.overlap",
            "layout.occluded_interactive",
        ),
        "heuristics": ("N4", "N8"),
    },
    "responsiveness": {
        "checks": ("layout.horizontal_scroll", "responsive.nav_unreachable", "interaction.touch_target"),
        "heuristics": ("N4", "N7"),
    },
    "typography": {
        "checks": ("typography.small_text", "typography.font_families"),
        "heuristics": ("N4", "N8"),
    },
    "colors": {"checks": ("color.contrast",), "heuristics": ("N8",)},
    "navigation": {
        "checks": (
            "responsive.nav_unreachable",
            "nav.ambiguous_link_text",
            "nav.empty_control_name",
            "nav.page_title",
        ),
        "heuristics": ("N6", "N2"),
    },
    "feedback": {"checks": ("feedback.focus_not_visible",), "heuristics": ("N1",)},
    "error_prevention": {"checks": ("prevention.unlabeled_input",), "heuristics": ("N5",)},
    "error_recovery": {"checks": (), "heuristics": ("N9", "N3")},
    "visual_hierarchy": {"checks": ("hierarchy.heading_structure",), "heuristics": ("N8",)},
    "cognitive_load": {"checks": ("cognitive.complexity_metrics",), "heuristics": ("N8",)},
}

_NOTE_LEGIT = "Legitimate overlays (dialog/modal/tooltip/menu semantics, scroll containers, ellipsis truncation) are not defects."

CHECKS: tuple[Check, ...] = (
    Check(
        "layout.horizontal_scroll",
        "Unintended horizontal scrolling",
        "measurable_defect",
        "document scrollWidth exceeds the viewport width by more than 2 px at a viewport where the page is meant to fit",
        "WCAG 1.4.10 Reflow (no 2-D scrolling at 320 CSS px for vertically scrolling content)",
        ("N4",),
        "responsiveness",
        "major (mobile/tablet) / minor (desktop)",
        "Content inside an element with its own horizontal scroll (overflow-x:auto|scroll) is not counted; position:fixed off-canvas panels are not counted.",
        "Pages that legitimately need 2-D scrolling (maps, data grids) would be flagged at the page level; the measurement lists the offending elements so a human can judge.",
    ),
    Check(
        "layout.clipped_content",
        "Clipped / cut-off content",
        "measurable_defect",
        "text-bearing element whose content box is smaller than its content (scrollWidth/Height > clientWidth/Height by > 2 px) while overflow is hidden/clip",
        "geometric rule (content larger than its clipping box)",
        ("N8",),
        "layout",
        "major",
        "text-overflow:ellipsis and -webkit-line-clamp are intentional truncation and not defects; scroll containers are not clipped.",
        "Cannot know whether the cut-off text is also available elsewhere (e.g. a title attribute) beyond what the DOM shows.",
    ),
    Check(
        "layout.overlap",
        "Overlapping text/interactive elements",
        "measurable_defect",
        "two visible text-bearing or interactive elements, neither an ancestor of the other, intersect by more than 20 % of the smaller one",
        "geometric rule (bounding boxes)",
        ("N4", "N8"),
        "layout",
        "major if an interactive element is involved, otherwise minor",
        _NOTE_LEGIT + " Images/video/svg/canvas under text are treated as decorative backgrounds.",
        "Bounding boxes are rectangles; rotated or clipped content can produce false positives and rounded/irregular shapes false negatives.",
    ),
    Check(
        "layout.occluded_interactive",
        "Interactive element covered by another element",
        "measurable_defect",
        "hit-test at the centre of a visible, in-viewport control returns an unrelated element",
        "geometric rule (document.elementFromPoint)",
        ("N7",),
        "layout",
        "major",
        "Occlusion by dialog/modal semantics is legitimate. Fixed/sticky bars with visible text or controls are reported as a note, not a defect; transparent fixed layers over controls are defects.",
        "Only controls inside the initial viewport are hit-tested (no scrolling, to avoid altering sticky layouts).",
    ),
    Check(
        "responsive.nav_unreachable",
        "Navigation unreachable on a small viewport",
        "measurable_defect",
        "a <nav>/header with several links on desktop has no visible link and no visible menu toggle on mobile",
        "responsive comparison across viewports",
        ("N6", "N7"),
        "navigation",
        "major",
        "A visible menu button (aria-expanded/aria-controls/aria-label menu) counts as reachable.",
        "The menu is not opened by A2, so the contents of an existing menu are not verified.",
    ),
    Check(
        "color.contrast",
        "Insufficient text contrast",
        "measurable_defect",
        "contrast ratio below 4.5:1 (normal text) or 3:1 (large text >= 24 px, or >= 18.66 px bold) using computed foreground and effective background",
        "WCAG 1.4.3 Contrast (Minimum)",
        ("N8",),
        "colors",
        "major below 3:1, minor otherwise",
        "Disabled controls and decorative/hidden text are exempt. Text over images/gradients cannot be measured and is reported as uncertain.",
        "The effective background is composited from solid ancestor colors only; opacity/filters/blend modes outside that are not modelled.",
    ),
    Check(
        "interaction.touch_target",
        "Touch target too small",
        "measurable_defect",
        "visible interactive element smaller than 24 x 24 CSS px at the mobile viewport",
        "WCAG 2.5.8 Target Size (Minimum)",
        ("N7",),
        "responsiveness",
        "minor",
        "Inline links inside running text are exempt; elements with sufficient spacing are not modelled (strict size only).",
        "Spacing-based exceptions of WCAG 2.5.8 are not modelled, so this can over-report densely spaced small controls.",
    ),
    Check(
        "feedback.focus_not_visible",
        "Keyboard focus not visible",
        "measurable_defect",
        "after Tab focus, none of outline, box-shadow, border colour, background or text-decoration changed",
        "WCAG 2.4.7 Focus Visible",
        ("N1",),
        "feedback",
        "major",
        "Browser default focus rings (outline: auto) count as visible.",
        "Only the first controls reached by Tab are tested (desktop viewport).",
    ),
    Check(
        "prevention.unlabeled_input",
        "Form control without an accessible label",
        "measurable_defect",
        "visible input/select/textarea (not hidden/submit/button) has no <label>, aria-label, aria-labelledby or title; placeholder alone does not count",
        "WCAG 1.3.1 / 3.3.2 / 4.1.2",
        ("N5",),
        "error_prevention",
        "major",
        "Controls hidden from users are exempt.",
        "Labels injected after load by scripts that run late are not seen.",
    ),
    Check(
        "nav.empty_control_name",
        "Link or button without accessible name",
        "measurable_defect",
        "visible link/button with no text, aria-label, aria-labelledby, title or labelled image",
        "WCAG 4.1.2 Name, Role, Value / 2.4.4",
        ("N6",),
        "navigation",
        "major",
        "Decorative controls hidden from assistive technology are exempt.",
        "Names provided only via CSS pseudo-element content are not seen.",
    ),
    Check(
        "nav.page_title",
        "Page without a title",
        "measurable_defect",
        "empty or missing <title>",
        "WCAG 2.4.2 Page Titled",
        ("N6",),
        "navigation",
        "minor",
        "none",
        "none",
    ),
    Check(
        "nav.ambiguous_link_text",
        "Ambiguous link text",
        "heuristic_metric",
        "visible link text such as 'click here', 'here', 'read more', 'more' without context",
        "heuristic (WCAG 2.4.4 technique advice)",
        ("N2", "N6"),
        "navigation",
        "cosmetic",
        "Links with an aria-label or surrounding context are not flagged.",
        "Context may exist visually that the DOM does not expose.",
    ),
    Check(
        "typography.small_text",
        "Very small text",
        "heuristic_metric",
        "visible text with computed font size below 12 px (body-like content)",
        "convention (no normative minimum exists)",
        ("N8",),
        "typography",
        "minor",
        "Legal/footnote text is commonly small by design.",
        "The threshold is a convention, not a standard.",
    ),
    Check(
        "typography.font_families",
        "Many font families / sizes on one page",
        "heuristic_metric",
        "more than 3 distinct font families or more than 8 distinct font sizes among visible text",
        "convention (design-system practice)",
        ("N4",),
        "typography",
        "cosmetic",
        "Icon fonts and monospace code blocks are excluded.",
        "Variety is not proof of poor design.",
    ),
    Check(
        "consistency.component_variants",
        "Inconsistent styling of the same component type",
        "heuristic_metric",
        "four or more buttons on one page with at least four distinct style tuples (font size, radius, colors, padding)",
        "convention (consistency and standards)",
        ("N4",),
        "layout",
        "minor",
        "Deliberate primary/secondary/danger/icon variants account for up to three styles.",
        "Cannot know which variants are intentional.",
    ),
    Check(
        "hierarchy.heading_structure",
        "Heading structure / visual hierarchy",
        "heuristic_metric",
        "no <h1>, several <h1>, skipped heading levels, or headings not larger than body text",
        "WCAG 1.3.1 / 2.4.6 advice + convention",
        ("N8",),
        "visual_hierarchy",
        "minor",
        "Component libraries sometimes use visual styling independent of semantics.",
        "Semantic structure is not the same as visual prominence.",
    ),
    Check(
        "cognitive.complexity_metrics",
        "Interface complexity (structural proxy)",
        "heuristic_metric",
        "many visible interactive controls or links (> 40) or navigation items (> 9) in the first viewport",
        "convention (Hick/Miller-style rules of thumb)",
        ("N8",),
        "cognitive_load",
        "cosmetic",
        "Dense but purposeful tools (dashboards) are expected to be complex.",
        "A structural proxy only. It is NOT a measurement of cognitive load or user effort.",
    ),
)

CHECK_BY_ID: dict[str, Check] = {c.id: c for c in CHECKS}
HEURISTIC_IDS: tuple[str, ...] = tuple(h.id for h in HEURISTICS)
HEURISTIC_BY_ID: dict[str, Heuristic] = {h.id: h for h in HEURISTICS}

VIEWPORTS: dict[str, dict[str, object]] = {
    "desktop": {"width": 1280, "height": 800, "mobile": False},
    "tablet": {"width": 820, "height": 1180, "mobile": True},
    "mobile": {"width": 390, "height": 844, "mobile": True},
}

DISCLAIMER = (
    "Automated HCI assessment. Measurable defects are reproducible measurements against the cited rule. Heuristic "
    "recommendations are expert-style opinions generated from rules or a vision model; they are NOT the results of "
    "human usability testing and say nothing about measured user satisfaction or cognitive load."
)

BANNED_CLAIMS = (
    "users reported",
    "users said",
    "participants",
    "user satisfaction",
    "usability test",
    "usability testing showed",
    "measured cognitive load",
    "cognitive load was measured",
    "eye-tracking",
    "eye tracking",
    "a/b test",
    "survey",
    "statistically significant",
    "users will be frustrated",
    "users are confused",
    "users struggle",
    "conversion rate",
    "bounce rate",
)


def rubric_markdown() -> str:
    out = ["# HCI evaluation rubric (generated from backend/app/hci/rubric.py)", "", f"> {DISCLAIMER}", ""]
    out.append("## 1. Nielsen's 10 usability heuristics")
    for h in HEURISTICS:
        out += [
            f"### {h.id} — {h.name}",
            f"- **Criterion:** {h.criterion}",
            f"- **Required evidence:** {'; '.join(h.required_evidence)}",
            f"- **Automated checks:** {', '.join(h.automated_checks) or 'none (vision/human judgement only)'}",
            f"- **Vision-assessable:** {'yes' if h.vision_assessable else 'no'} (advisory, confidence <= 0.6)",
            f"- **Severity guide:** {h.severity_guide}",
            f"- **Limitations:** {h.limitations}",
            "",
        ]
    out.append("## 2. Evaluation parameters")
    out += ["| Parameter | Measurable / metric checks | Heuristics |", "|---|---|---|"]
    for p, d in PARAMETERS.items():
        out.append(
            f"| {p} | {', '.join(d['checks']) or '— (vision/human only)'} | {', '.join(d['heuristics'])} |"  # type: ignore[arg-type]
        )
    out.append("")
    out.append("## 3. Checks")
    out += ["| Check | Class | Rule | Source | Exclusions | Limitation |", "|---|---|---|---|---|---|"]
    for c in CHECKS:
        out.append(
            f"| `{c.id}` | {c.classification} | {c.rule} | {c.rule_source} | {c.legit_exclusions} | {c.limitation} |"
        )
    out.append("")
    out.append("## 4. Viewports")
    out += [
        f"- {n}: {v['width']}x{v['height']} (mobile emulation: {v['mobile']})" for n, v in VIEWPORTS.items()
    ]
    return "\n".join(out) + "\n"
