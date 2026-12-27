"""A2 for Android: objective UI checks on the UI hierarchy (+ screenshot) and separate, clearly labelled heuristic recommendations.

measurable_defect  - a number from the device (bounds in dp, pixel contrast, label presence) against a published guideline (48 dp touch target, WCAG 4.5:1).
heuristic_recommendation - judgement about usability; never presented as a defect and never sent to automatic repair.
uncertain          - the measurement was not possible (e.g. no Pillow, no screenshot).
"""

from __future__ import annotations

import io
import statistics
from dataclasses import dataclass, field
from typing import Any

from app.android.hierarchy import UiNode, px_to_dp, screen_size
from app.schemas import AgentId, Finding, FindingCategory, ReproductionInfo, Severity

MIN_TOUCH_DP = 48.0  # Android accessibility guideline
MIN_CONTRAST = 4.5  # WCAG AA for normal text
FIELD_HEIGHT_TOLERANCE_DP = 4.0
MIN_GAP_DP = 8.0
DENSE_SCREEN = 12


@dataclass
class HciIssue:
    wtype: str
    classification: str  # measurable_defect | heuristic_recommendation | uncertain
    severity: Severity
    title: str
    detail: str
    target: str
    screen: str
    measured: dict[str, Any] = field(default_factory=dict)
    guideline: str = ""


def luminance(rgb: tuple[int, int, int]) -> float:
    def ch(v: int) -> float:
        c = v / 255.0
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    r, g, b = (ch(x) for x in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast_ratio(a: tuple[int, int, int], b: tuple[int, int, int]) -> float:
    la, lb = sorted((luminance(a), luminance(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def region_contrast(png: bytes, bounds: tuple[int, int, int, int]) -> float | None:
    """Contrast between the dominant (background) colour and the colour farthest from it inside the box. None if it cannot be measured."""
    try:
        from PIL import Image
    except ImportError:
        return None
    im = Image.open(io.BytesIO(png)).convert("RGB")
    left, t, r, b = (
        max(0, bounds[0]),
        max(0, bounds[1]),
        min(im.width, bounds[2]),
        min(im.height, bounds[3]),
    )
    if r - left < 4 or b - t < 4:
        return None
    px = list(im.crop((left, t, r, b)).getdata())
    counts: dict[tuple[int, int, int], int] = {}
    for p in px:
        counts[p] = counts.get(p, 0) + 1
    bg = max(counts, key=lambda k: counts[k])
    fg = max(counts, key=lambda k: abs(luminance(k) - luminance(bg)))
    if abs(luminance(fg) - luminance(bg)) < 0.005 and fg == bg:
        return None  # nothing but background: the text could not be located in the pixels
    return contrast_ratio(fg, bg)


def _descendant_label(nodes: list[UiNode], n: UiNode) -> bool:
    stack = list(n.children)
    while stack:
        c = nodes[stack.pop()]
        if c.text or c.desc:
            return True
        stack += c.children
    return False


def analyze_screen(
    nodes: list[UiNode],
    density: int,
    screen: str,
    *,
    package: str = "",
    screenshot: bytes | None = None,
    landscape: bool = False,
) -> list[HciIssue]:
    out: list[HciIssue] = []
    sw, sh = screen_size(nodes)
    tag = " (landscape)" if landscape else ""
    app_nodes = [n for n in nodes if not package or n.package == package]
    for n in app_nodes:
        if n.clickable and n.enabled and n.width and n.height:
            w, h = px_to_dp(n.width, density), px_to_dp(n.height, density)
            if min(w, h) < MIN_TOUCH_DP - 0.5:
                out.append(
                    HciIssue(
                        "touch_target_small",
                        "measurable_defect",
                        Severity.MEDIUM,
                        f"Touch target below 48 dp: {n.testid or n.label or n.cls}{tag}",
                        f"Bounds are {w:.0f} x {h:.0f} dp; the Android guideline minimum is 48 x 48 dp.",
                        n.testid or n.label,
                        screen,
                        {"width_dp": round(w, 1), "height_dp": round(h, 1), "min_dp": MIN_TOUCH_DP},
                        "Android accessibility: touch targets at least 48dp",
                    )
                )
        if (
            n.width
            and n.height
            and (n.bounds[0] < -1 or n.bounds[1] < -1 or n.bounds[2] > sw + 1 or n.bounds[3] > sh + 1)
            and n is not nodes[0]
        ):
            out.append(
                HciIssue(
                    "clipped_offscreen",
                    "measurable_defect",
                    Severity.MEDIUM,
                    f"Element extends beyond the screen: {n.testid or n.label or n.cls}{tag}",
                    f"Bounds {n.bounds} exceed the display {sw}x{sh}px.",
                    n.testid or n.label,
                    screen,
                    {"bounds": list(n.bounds), "display": [sw, sh]},
                    "content must stay inside the display",
                )
            )
        if n.clickable and n.enabled and not n.label and not _descendant_label(nodes, n) and not n.is_input:
            out.append(
                HciIssue(
                    "missing_label",
                    "measurable_defect",
                    Severity.MEDIUM,
                    f"Clickable control without a text or content description{tag}",
                    f"{n.cls} at {n.bounds} has no label for screen readers.",
                    n.testid or n.cls,
                    screen,
                    {"class": n.cls},
                    "Android accessibility: label every actionable element",
                )
            )
    singles = [n for n in app_nodes if n.is_input and n.width and px_to_dp(n.height, density) < 80]
    if len(singles) >= 2:
        hs = {n.testid or n.cls: round(px_to_dp(n.height, density), 1) for n in singles}
        med = statistics.median(hs.values())
        odd = {k: v for k, v in hs.items() if abs(v - med) > FIELD_HEIGHT_TOLERANCE_DP}
        for k, v in odd.items():
            out.append(
                HciIssue(
                    "inconsistent_field_height",
                    "measurable_defect",
                    Severity.LOW,
                    f"Text field {k} differs in height from its siblings{tag}",
                    f"{k} is {v} dp high, the other fields have a median of {med} dp.",
                    k,
                    screen,
                    {"heights_dp": hs, "median_dp": med},
                    "consistent control sizing within a form",
                )
            )
    clickable = sorted(
        (n for n in app_nodes if n.clickable and n.enabled and n.height),
        key=lambda n: (n.bounds[1], n.bounds[0]),
    )
    for a, b in zip(clickable, clickable[1:], strict=False):
        gap = px_to_dp(b.bounds[1] - a.bounds[3], density)
        if 0 <= gap < MIN_GAP_DP and a.bounds[1] != b.bounds[1]:
            out.append(
                HciIssue(
                    "tight_spacing",
                    "heuristic_recommendation",
                    Severity.INFO,
                    f"Adjacent controls {a.testid or a.label} / {b.testid or b.label} are only {gap:.0f} dp apart{tag}",
                    "Material guidance recommends at least 8 dp between touch targets to avoid mis-taps.",
                    a.testid or a.label,
                    screen,
                    {"gap_dp": round(gap, 1)},
                    "Material: 8dp spacing",
                )
            )
    if len(clickable) > DENSE_SCREEN:
        out.append(
            HciIssue(
                "dense_screen",
                "heuristic_recommendation",
                Severity.INFO,
                f"{len(clickable)} actionable controls on one screen{tag}",
                "A dense screen can slow decisions; consider grouping or progressive disclosure.",
                "",
                screen,
                {"controls": len(clickable)},
                "usability heuristic (judgement, not measured user behaviour)",
            )
        )
    if screenshot is not None:
        for n in app_nodes:
            if n.text and not n.is_input and n.width and n.height and n.clickable is not None:
                c = region_contrast(screenshot, n.bounds)
                if c is not None and c < MIN_CONTRAST:
                    out.append(
                        HciIssue(
                            "low_contrast_text",
                            "measurable_defect",
                            Severity.MEDIUM,
                            f"Low text contrast ({c:.1f}:1): {n.testid or n.text[:30]}{tag}",
                            f"Measured from the screenshot; WCAG AA asks for {MIN_CONTRAST}:1 for normal text (large text 3:1: not distinguished here).",
                            n.testid or n.text[:30],
                            screen,
                            {
                                "contrast": round(c, 2),
                                "required": MIN_CONTRAST,
                                "method": "dominant colour vs farthest colour inside the text bounds",
                            },
                            "WCAG 2.x 1.4.3",
                        )
                    )
    elif any(n.text for n in app_nodes):
        out.append(
            HciIssue(
                "contrast_not_measured",
                "uncertain",
                Severity.INFO,
                "Text contrast could not be measured",
                "No screenshot was available for this screen.",
                "",
                screen,
                {},
                "",
            )
        )
    return out


def dedupe(issues: list[HciIssue]) -> list[HciIssue]:
    seen: set[tuple[str, str, str]] = set()
    out: list[HciIssue] = []
    for i in issues:
        k = (i.wtype, i.target, i.title.split(":")[0] if i.wtype == "tight_spacing" else i.screen)
        if k not in seen:
            seen.add(k)
            out.append(i)
    return out


def to_findings(
    issues: list[HciIssue], scan_id: str, package: str, device: dict[str, str], evidence: dict[str, list[str]]
) -> list[Finding]:
    out: list[Finding] = []
    for i in issues:
        if i.classification == "uncertain":
            continue
        measurable = i.classification == "measurable_defect"
        out.append(
            Finding(
                scan_id=scan_id,
                title=i.title,
                description=i.detail,
                category=FindingCategory.UX,
                source_agent=AgentId.A2_HCI,
                severity=i.severity if measurable else Severity.INFO,
                confidence=0.8 if measurable else 0.4,
                affected_resource=f"{package}:{i.target or i.screen}",
                evidence_ids=evidence.get(i.screen, []),
                reproduction=ReproductionInfo(
                    steps=[f"Open screen {i.screen}"],
                    expected=i.guideline,
                    actual=i.detail,
                    environment={
                        "platform": "android",
                        "device": {
                            k: device.get(k, "") for k in ("model", "android_version", "kind", "density_dpi")
                        },
                        "hci": {
                            "wtype": i.wtype,
                            "classification": i.classification,
                            "measured": i.measured,
                            "guideline": i.guideline,
                        },
                    },
                ),
            )
        )
    return out
