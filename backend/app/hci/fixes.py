"""Practical, concrete design-improvement suggestions per finding (advice, never applied automatically)."""

from __future__ import annotations

from typing import Any

from app.hci.checks import contrast_ratio

# measurable defects whose fix can be verified by re-measuring the patched page (A7 `ui` reproduction)
REPAIR_VERIFIABLE = {
    "layout.horizontal_scroll",
    "layout.clipped_content",
    "layout.overlap",
    "layout.occluded_interactive",
    "color.contrast",
    "interaction.touch_target",
    "feedback.focus_not_visible",
    "prevention.unlabeled_input",
    "nav.empty_control_name",
    "responsive.nav_unreachable",
}


def _hex(rgb: list[float] | tuple[float, ...]) -> str:
    return "#" + "".join(f"{max(0, min(255, round(c))):02x}" for c in rgb[:3])


def suggest_color(fg: list[float], bg: list[float], need: float) -> str | None:
    """Move the foreground toward black or white (whichever reaches the target) until the ratio is met."""
    for target in ([0, 0, 0], [255, 255, 255]):
        for step in range(0, 101, 2):
            t = step / 100
            cand = [fg[i] + (target[i] - fg[i]) * t for i in range(3)]
            if contrast_ratio(cand, bg) >= need + 0.05:
                return _hex(cand)
    return None


def fix_for(check_id: str, measurement: dict[str, Any], selector: str) -> dict[str, Any]:
    s = selector
    text: str
    if check_id == "layout.horizontal_scroll":
        text = (
            'Add <meta name="viewport" content="width=device-width, initial-scale=1"> if it is missing; replace fixed pixel widths '
            f"(start with '{s}') by max-width:100% / relative units / flex-grid wrapping; wrap genuinely wide tables in a container with "
            "overflow-x:auto."
        )
    elif check_id == "layout.clipped_content":
        text = (
            f"For '{s}': use min-height instead of a fixed height (or overflow:visible/auto). If truncation is intended, make it explicit with "
            "text-overflow:ellipsis or -webkit-line-clamp and expose the full text (title attribute or a 'more' control)."
        )
    elif check_id == "layout.overlap":
        text = (
            f"Stop elements from covering each other ({s}): remove negative margins and absolute positioning for in-flow content; use flex/grid "
            "with gap; if one element is meant to float over another, give it dialog/tooltip semantics or move it out of the text."
        )
    elif check_id == "layout.occluded_interactive":
        text = (
            f"The control is covered by '{s}'. Remove or resize the covering element, set pointer-events:none if it is decorative, "
            "or fix the stacking order (z-index / DOM order)."
        )
    elif check_id == "color.contrast":
        fg, bg, need = (
            measurement.get("foreground"),
            measurement.get("background"),
            measurement.get("required", 4.5),
        )
        hint = suggest_color(fg, bg, need) if fg and bg else None
        text = f"Raise the contrast of '{s}' to at least {need}:1 (now {measurement.get('ratio')}:1)." + (
            f" For example use color {hint} on the current background {_hex(bg)}." if hint and bg else ""
        )
        return {
            "suggestion": text,
            "css_hint": f"color: {hint};" if hint else None,
            "auto_repair_candidate": True,
            "scope": "measurable_fix",
        }
    elif check_id == "interaction.touch_target":
        text = f"Give '{s}' a hit area of at least 24x24 CSS px (prefer 44x44): min-width/min-height or padding, keeping the icon size."
    elif check_id == "feedback.focus_not_visible":
        text = (
            f"Do not remove the focus outline of '{s}' without a replacement: add :focus-visible {{ outline: 3px solid #005fcc; outline-offset: 2px; }} "
            "(or an equally visible box-shadow/border change)."
        )
    elif check_id == "prevention.unlabeled_input":
        text = f"Give '{s}' a visible <label for=...> (preferred) or aria-label; keep the placeholder only as an example, not as the label."
    elif check_id == "nav.empty_control_name":
        text = f"Give '{s}' a text label or aria-label that states its purpose; add a visible text next to icon-only controls where space allows."
    elif check_id == "responsive.nav_unreachable":
        text = (
            "Provide a visible menu button on small viewports (aria-expanded, aria-controls, accessible name) that reveals the navigation links, "
            f"instead of hiding '{s}' without alternative."
        )
    elif check_id == "nav.page_title":
        text = "Add a descriptive <title> that names the page and the site."
    elif check_id == "nav.ambiguous_link_text":
        text = "Make link text describe its destination ('Read the pricing guide'), or add an aria-label that does."
    elif check_id == "typography.small_text":
        text = "Use at least 12px (ideally 14-16px) for readable content; reserve very small sizes for non-essential legal text."
    elif check_id == "typography.font_families":
        text = (
            "Reduce to one or two font families and a type scale of about 5-6 sizes defined as design tokens."
        )
    elif check_id == "consistency.component_variants":
        text = "Define button variants (primary/secondary/danger) once as a component or CSS class and reuse them so the same role looks the same everywhere."
    elif check_id == "hierarchy.heading_structure":
        text = "Use one h1, do not skip heading levels, and make headings visibly larger/bolder than body text so the page structure is scannable."
    elif check_id == "cognitive.complexity_metrics":
        text = "Group related controls, move secondary actions into menus or progressive disclosure, and make the primary action visually dominant."
    else:
        text = "Review the evidence and adjust the design."
    return {
        "suggestion": text,
        "css_hint": None,
        "auto_repair_candidate": check_id in REPAIR_VERIFIABLE,
        "scope": "measurable_fix" if check_id in REPAIR_VERIFIABLE else "design_recommendation",
    }
