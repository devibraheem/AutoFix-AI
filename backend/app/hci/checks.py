"""Deterministic UI checks over a probe snapshot (pure Python, no browser). Every check cites a rule from
hci/rubric.py and excludes the legitimate cases listed there. Output: `UIDefect` records."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from pydantic import BaseModel, Field

from app.hci.rubric import CHECK_BY_ID

TEXTISH = ("textLen",)
CLIP_VALUES = ("hidden", "clip")
AMBIGUOUS = {
    "click here",
    "here",
    "read more",
    "more",
    "link",
    "this",
    "learn more",
    "details",
    "more info",
    "click",
}
MAX_ITEMS = 6


class UIDefect(BaseModel):
    check_id: str
    classification: str  # measurable_defect | heuristic_metric | uncertain
    viewport: str
    severity: str  # major | minor | cosmetic
    title: str
    explanation: str
    selector: str = ""
    elements: list[dict[str, Any]] = Field(default_factory=list)
    measurement: dict[str, Any] = Field(default_factory=dict)
    notes: list[str] = Field(default_factory=list)

    def key(self) -> tuple:
        return (self.check_id, self.viewport, self.selector)


def _srgb(c: float) -> float:
    c /= 255
    return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4


def luminance(rgb: tuple[float, float, float] | list[float]) -> float:
    r, g, b = (_srgb(x) for x in rgb[:3])
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast_ratio(fg: list[float], bg: list[float]) -> float:
    a, b = luminance(fg), luminance(bg)
    hi, lo = max(a, b), min(a, b)
    return (hi + 0.05) / (lo + 0.05)


def _short(e: dict[str, Any], **extra: Any) -> dict[str, Any]:
    b = e["box"]
    return {
        "selector": e["sel"],
        "text": e.get("text", "")[:50],
        "x": round(b["l"]),
        "y": round(b["t"]),
        "w": round(b["w"]),
        "h": round(b["h"]),
        **extra,
    }


def _defect(check_id: str, viewport: str, severity: str, title: str, explanation: str, **kw: Any) -> UIDefect:
    return UIDefect(
        check_id=check_id,
        classification=CHECK_BY_ID[check_id].classification,
        viewport=viewport,
        severity=severity,
        title=title,
        explanation=explanation,
        **kw,
    )


def _is_layer(e: dict[str, Any]) -> bool:
    return bool(e["inFixed"] or e["style"]["pos"] in ("fixed", "sticky"))


def _text_els(els: list[dict]) -> list[dict]:
    return [e for e in els if e["textLen"] > 0 and e["onscreen"] and not e["vis"]["empty"]]


# ---------------------------------------------------------------------------------------------- layout
def check_horizontal_scroll(vp: str, spec_w: int, probe: dict) -> list[UIDefect]:
    d = probe["doc"]
    width = max(d["scrollW"], d["innerW"], d.get("bodyScrollW", 0))
    if width <= spec_w + 2:
        return []
    offenders = []
    for e in probe["elements"]:
        right = e["box"]["l"] + e["box"]["w"]
        if (
            right > spec_w + 2
            and not e["clippedX"]
            and not e["inFixed"]
            and e["style"]["pos"] != "fixed"
            and not e["ariaHidden"]
        ):
            offenders.append((right - spec_w, e))
    offenders.sort(key=lambda t: (-round(t[0]), -t[1]["box"]["w"]))
    cause = []
    if d["innerW"] > spec_w + 2:
        cause.append(
            f"the layout viewport is {d['innerW']}px on a {spec_w}px device"
            + (
                " (no <meta name=viewport>)"
                if not d.get("viewportMeta")
                else f" (viewport meta: {d['viewportMeta']!r})"
            )
        )
    sev = "minor" if vp == "desktop" else "major"
    return [
        _defect(
            "layout.horizontal_scroll",
            vp,
            sev,
            f"Horizontal scrolling at {vp} width ({spec_w}px)",
            f"The page is {width}px wide in a {spec_w}px viewport, so users must scroll sideways."
            + (" " + "; ".join(cause) if cause else ""),
            selector=offenders[0][1]["sel"] if offenders else "document",
            elements=[_short(e, overflow_px=round(o)) for o, e in offenders[:MAX_ITEMS]],
            measurement={
                "page_width": width,
                "viewport_width": spec_w,
                "overflow_px": width - spec_w,
                "viewport_meta": d.get("viewportMeta"),
                "layout_viewport_width": d["innerW"],
            },
            notes=cause,
        )
    ]


def check_clipped(vp: str, probe: dict) -> list[UIDefect]:
    els = probe["elements"]
    has_text_inside: set[int] = set()
    for e in els:
        if e["textLen"] > 0:
            has_text_inside.update(e["anc"])
            has_text_inside.add(e["i"])
    out: list[tuple[dict, dict]] = []
    for e in els:
        if (
            e["media"]
            or e["tag"] in ("input", "textarea", "select", "html", "body")
            or e["i"] not in has_text_inside
        ):
            continue
        s, sc = e["style"], e["scroll"]
        if sc["cw"] <= 2 or sc["ch"] <= 2:  # visually-hidden (sr-only) patterns
            continue
        dx = sc["sw"] - sc["cw"] if s["ox"] in CLIP_VALUES else 0
        dy = sc["sh"] - sc["ch"] if s["oy"] in CLIP_VALUES else 0
        if dx <= 2 and dy <= 2:
            continue
        if s["to"] == "ellipsis" and dy <= 2:
            continue  # intentional single-line truncation
        if s["clamp"] not in ("none", "") and dx <= 2:
            continue  # intentional -webkit-line-clamp
        out.append((e, {"hidden_x_px": max(dx, 0), "hidden_y_px": max(dy, 0)}))
    if not out:
        return []
    return [
        _defect(
            "layout.clipped_content",
            vp,
            "major",
            f"Content is clipped in {len(out)} element(s) at {vp}",
            "Text is larger than the box that clips it (overflow hidden) without ellipsis/line-clamp, so part of it cannot be read.",
            selector=out[0][0]["sel"],
            elements=[_short(e, **m) for e, m in out[:MAX_ITEMS]],
            measurement={"count": len(out), **out[0][1]},
        )
    ]


def _rect(e: dict) -> tuple[float, float, float, float] | None:
    if e["interactive"]:
        v = e["vis"]
        return (v["l"], v["t"], v["r"], v["b"]) if not v["empty"] else None
    t = e.get("trect")
    if not t:
        return None
    v = e["vis"]
    x0, y0, x1, y1 = max(t["l"], v["l"]), max(t["t"], v["t"]), min(t["r"], v["r"]), min(t["b"], v["b"])
    return (x0, y0, x1, y1) if x1 > x0 and y1 > y0 else None


def check_overlap(vp: str, probe: dict) -> tuple[list[UIDefect], dict]:
    cand = []
    for e in probe["elements"]:
        if (
            e["media"]
            or e["ariaHidden"]
            or e["inDialog"]
            or e["role"] in ("dialog", "alertdialog", "tooltip", "menu", "listbox", "status", "alert")
            or e["style"]["pe"] == "none"
            or not e["onscreen"]
        ):
            continue
        if not (e["interactive"] or e["textLen"] > 0):
            continue
        r = _rect(e)
        if r and (r[2] - r[0]) * (r[3] - r[1]) >= 64:
            cand.append((e, r))
    pairs, seen, skipped_layers = [], set(), 0
    for ai in range(len(cand)):
        a, ra = cand[ai]
        for bi in range(ai + 1, len(cand)):
            b, rb = cand[bi]
            if a["i"] in b["anc"] or b["i"] in a["anc"]:
                continue
            w = min(ra[2], rb[2]) - max(ra[0], rb[0])
            h = min(ra[3], rb[3]) - max(ra[1], rb[1])
            if w <= 3 or h <= 3:
                continue
            smaller = min((ra[2] - ra[0]) * (ra[3] - ra[1]), (rb[2] - rb[0]) * (rb[3] - rb[1]))
            frac = (w * h) / smaller
            if frac <= 0.2:
                continue
            if _is_layer(a) != _is_layer(b):
                skipped_layers += 1  # a fixed/sticky bar over content is layered UI, not an overlap defect
                continue
            k = tuple(sorted((a["sel"], b["sel"])))
            if k in seen:
                continue
            seen.add(k)
            pairs.append((frac, a, b))
    info = {"legitimate_layer_overlaps_ignored": skipped_layers}
    if not pairs:
        return [], info
    pairs.sort(key=lambda t: -t[0])
    inter = any(a["interactive"] or b["interactive"] for _, a, b in pairs)
    return [
        _defect(
            "layout.overlap",
            vp,
            "major" if inter else "minor",
            f"{len(pairs)} overlapping element pair(s) at {vp}",
            "Text or interactive elements cover each other so content/controls are partly hidden.",
            selector=f"{pairs[0][1]['sel']} x {pairs[0][2]['sel']}",
            elements=[
                {"a": _short(a), "b": _short(b), "overlap_fraction_of_smaller": round(f, 2)}
                for f, a, b in pairs[:MAX_ITEMS]
            ],
            measurement={"pairs": len(pairs), "max_overlap_fraction": round(pairs[0][0], 2)},
        )
    ], info


def check_occlusion(vp: str, probe: dict) -> tuple[list[UIDefect], list[str]]:
    bad: dict[str, list[dict]] = defaultdict(list)
    notes: list[str] = []
    for e in probe["elements"]:
        o = e.get("occ")
        if not o or e["ariaHidden"]:
            continue
        if o["modal"]:
            continue  # dialog/modal semantics: legitimate overlay
        if o["fixed"] and (o["textLen"] > 0 or o["hasControls"]):
            notes.append(f"fixed/sticky bar '{o['sel']}' covers {e['sel']} (layered UI, not counted)")
            continue
        bad[o["sel"]].append(e)
    if not bad:
        return [], notes
    out = []
    for occ_sel, els in bad.items():
        out.append(
            _defect(
                "layout.occluded_interactive",
                vp,
                "major",
                f"{len(els)} control(s) covered by '{occ_sel}' at {vp}",
                "A hit-test at the centre of the control reaches a different element, so clicks/taps will not activate the control.",
                selector=occ_sel,
                elements=[_short(e, covered_by=occ_sel) for e in els[:MAX_ITEMS]],
                measurement={"occluder": occ_sel, "controls_affected": len(els)},
            )
        )
    return out, notes


# ---------------------------------------------------------------------------------------------- colour / type
def check_contrast(vp: str, probe: dict) -> tuple[list[UIDefect], int]:
    groups: dict[tuple, list[dict]] = defaultdict(list)
    unknown = 0
    for e in _text_els(probe["elements"]):
        if e["disabled"] or not re.search(r"[A-Za-z0-9]", e["text"]):
            continue
        s = e["style"]
        if s["fg"] is None:
            continue
        if s["bgUnknown"] or s["bg"] is None:
            unknown += 1
            continue
        alpha = s["fg"][3] * s["op"]
        bg = s["bg"]
        fg = [s["fg"][k] * alpha + bg[k] * (1 - alpha) for k in range(3)]
        ratio = contrast_ratio(fg, bg)
        large = s["fs"] >= 24 or (s["fs"] >= 18.66 and s["fw"] >= 700)
        need = 3.0 if large else 4.5
        if ratio + 1e-9 < need:
            groups[(tuple(round(x) for x in fg), tuple(bg), large)].append((ratio, e))  # type: ignore[arg-type]
    out = []
    for (fg, bg, large), items in groups.items():
        ratio = items[0][0]
        need = 3.0 if large else 4.5
        out.append(
            _defect(
                "color.contrast",
                vp,
                "major" if ratio < 3.0 else "minor",
                f"Low text contrast {ratio:.2f}:1 (needs {need}:1) on {len(items)} element(s)",
                f"Text colour rgb{fg} on background rgb{bg} measures {ratio:.2f}:1; WCAG 1.4.3 requires {need}:1 for {'large' if large else 'normal'} text.",
                selector=items[0][1]["sel"],
                elements=[_short(e, ratio=round(r, 2)) for r, e in items[:MAX_ITEMS]],
                measurement={
                    "ratio": round(ratio, 2),
                    "required": need,
                    "foreground": list(fg),
                    "background": list(bg),
                    "large_text": large,
                    "elements": len(items),
                },
            )
        )
    return out, unknown


def check_small_text(vp: str, probe: dict) -> list[UIDefect]:
    small = [
        e
        for e in _text_els(probe["elements"])
        if e["style"]["fs"] < 12 and e["textLen"] >= 8 and not e["ariaHidden"]
    ]
    if not small:
        return []
    return [
        _defect(
            "typography.small_text",
            vp,
            "minor",
            f"{len(small)} text element(s) below 12px",
            f"Smallest text is {min(e['style']['fs'] for e in small):g}px. 12px is a convention threshold, not a standard.",
            selector=small[0]["sel"],
            elements=[_short(e, font_px=e["style"]["fs"]) for e in small[:MAX_ITEMS]],
            measurement={"count": len(small), "min_px": min(e["style"]["fs"] for e in small)},
        )
    ]


_ICONFONT = re.compile(r"(?i)(awesome|icon|material|glyph|symbol|mono|courier|consolas|menlo)")


def check_font_variety(vp: str, probe: dict) -> list[UIDefect]:
    t = [e for e in _text_els(probe["elements"]) if e["textLen"] >= 3]
    fams = {e["style"]["ff"] for e in t if not _ICONFONT.search(e["style"]["ff"])}
    sizes = {round(e["style"]["fs"]) for e in t}
    if len(fams) <= 3 and len(sizes) <= 8:
        return []
    return [
        _defect(
            "typography.font_families",
            vp,
            "cosmetic",
            "Many font families or sizes on one page",
            f"{len(fams)} font families and {len(sizes)} distinct font sizes are used; design systems typically use fewer.",
            selector="document",
            measurement={"font_families": sorted(fams), "font_sizes": sorted(sizes)},
        )
    ]


def check_touch_targets(vp: str, probe: dict) -> list[UIDefect]:
    small = []
    for e in probe["elements"]:
        if not e["interactive"] or not e["onscreen"] or e["disabled"] or e["inlineLink"] or e["ariaHidden"]:
            continue
        if e["type"] in ("hidden", "checkbox", "radio"):
            continue
        b = e["box"]
        if b["w"] < 24 - 0.5 or b["h"] < 24 - 0.5:
            small.append(e)
    if not small:
        return []
    return [
        _defect(
            "interaction.touch_target",
            vp,
            "minor",
            f"{len(small)} touch target(s) smaller than 24x24px at {vp}",
            "WCAG 2.5.8 sets 24x24 CSS px as the minimum target size (spacing exceptions are not modelled).",
            selector=small[0]["sel"],
            elements=[_short(e) for e in small[:MAX_ITEMS]],
            measurement={"count": len(small)},
        )
    ]


# ---------------------------------------------------------------------------------------------- semantics
def check_unlabeled(vp: str, probe: dict) -> list[UIDefect]:
    bad = [
        e
        for e in probe["elements"]
        if e.get("labelTag")
        and not e["labelTag"]["hidden"]
        and not e["labelTag"]["hasLabel"]
        and e["type"] not in ("hidden", "submit", "button", "reset", "image")
        and not e["ariaHidden"]
    ]
    if not bad:
        return []
    return [
        _defect(
            "prevention.unlabeled_input",
            vp,
            "major",
            f"{len(bad)} form control(s) without an accessible label",
            "No <label>, aria-label, aria-labelledby or title: users (and assistive technology) cannot tell what to enter; a placeholder disappears on input.",
            selector=bad[0]["sel"],
            elements=[_short(e, placeholder_only=e["labelTag"]["placeholder"]) for e in bad[:MAX_ITEMS]],
            measurement={"count": len(bad)},
        )
    ]


def check_empty_names(vp: str, probe: dict) -> list[UIDefect]:
    bad = [
        e
        for e in probe["elements"]
        if e["interactive"]
        and e["tag"] != "input"
        and e["tag"] != "select"
        and e["tag"] != "textarea"
        and not e.get("name")
        and not e["ariaHidden"]
        and e["onscreen"]
    ]
    if not bad:
        return []
    return [
        _defect(
            "nav.empty_control_name",
            vp,
            "major",
            f"{len(bad)} link/button(s) without an accessible name",
            "The control has no text, aria-label or title, so its purpose is unknown to screen readers and unclear if icon-only.",
            selector=bad[0]["sel"],
            elements=[_short(e) for e in bad[:MAX_ITEMS]],
            measurement={"count": len(bad)},
        )
    ]


def check_title(vp: str, probe: dict) -> list[UIDefect]:
    if probe["doc"]["title"]:
        return []
    return [
        _defect(
            "nav.page_title",
            vp,
            "minor",
            "Page has no title",
            "WCAG 2.4.2 requires a descriptive page title.",
            selector="title",
        )
    ]


def check_ambiguous_links(vp: str, probe: dict) -> list[UIDefect]:
    bad = [
        e
        for e in probe["elements"]
        if e["tag"] == "a"
        and e["interactive"]
        and e["text"].lower().strip(" .!>›»→") in AMBIGUOUS
        and e.get("name", "").lower().strip(" .!>›»→") in AMBIGUOUS
    ]
    if not bad:
        return []
    return [
        _defect(
            "nav.ambiguous_link_text",
            vp,
            "cosmetic",
            f"{len(bad)} link(s) with ambiguous text",
            "Link text such as 'click here' gives no destination on its own (e.g. in a list of links).",
            selector=bad[0]["sel"],
            elements=[_short(e) for e in bad[:MAX_ITEMS]],
            measurement={"count": len(bad)},
        )
    ]


def check_focus(vp: str, probe: dict, focus: list[dict]) -> list[UIDefect]:
    tested = [f for f in focus if f]
    bad = [f for f in tested if f["visible"] and not f["changed"]]
    if not bad:
        return []
    by_i = {e["i"]: e for e in probe["elements"]}
    els = [_short(by_i[f["i"]], outline=f["outline"]) for f in bad if f["i"] in by_i]
    return [
        _defect(
            "feedback.focus_not_visible",
            vp,
            "major",
            f"{len(bad)} of {len(tested)} tabbed control(s) show no focus indicator",
            "After pressing Tab the focused control's outline, shadow, border, background and text decoration did not change (WCAG 2.4.7).",
            selector=els[0]["selector"] if els else "",
            elements=els[:MAX_ITEMS],
            measurement={"tested": len(tested), "failing": len(bad)},
        )
    ]


# ---------------------------------------------------------------------------------------------- responsive
def check_nav_reachable(desktop: dict, other: dict, vp: str) -> list[UIDefect]:
    d_navs = {n["sel"]: n for n in desktop["navs"]}
    out = []
    for n in other["navs"]:
        dn = d_navs.get(n["sel"])
        if dn and dn["visibleLinks"] >= 3 and n["visibleLinks"] == 0 and not other["menuToggleVisible"]:
            out.append(
                _defect(
                    "responsive.nav_unreachable",
                    vp,
                    "major",
                    f"Navigation '{n['sel']}' disappears at {vp} with no menu button",
                    f"{dn['visibleLinks']} links are visible on desktop but none are visible at {vp}, and no visible menu toggle was found.",
                    selector=n["sel"],
                    measurement={
                        "desktop_links": dn["visibleLinks"],
                        "links_here": 0,
                        "toggle_visible": False,
                    },
                )
            )
    return out


# ---------------------------------------------------------------------------------------------- heuristic metrics
def check_button_variants(vp: str, probe: dict) -> list[UIDefect]:
    btns = [
        e
        for e in probe["elements"]
        if e["onscreen"]
        and (
            e["tag"] == "button"
            or e["role"] == "button"
            or (e["tag"] == "input" and e["type"] in ("button", "submit"))
            or (e["tag"] == "a" and re.search(r"(?i)\bbtn|button", e["sel"]))
        )
    ]
    if len(btns) < 4:
        return []
    tuples = defaultdict(list)
    for e in btns:
        s = e["style"]
        tuples[
            (round(s["fs"]), s["radius"], s["bgc"], tuple(round(x) for x in (s["fg"] or [])[:3]), s["pad"])
        ].append(e)
    if len(tuples) < 4:
        return []
    return [
        _defect(
            "consistency.component_variants",
            vp,
            "minor",
            f"{len(btns)} buttons use {len(tuples)} different visual styles",
            "Buttons differ in font size, corner radius, colour or padding. Deliberate primary/secondary/danger variants explain up to two styles.",
            selector=btns[0]["sel"],
            elements=[_short(v[0], variant_count=len(v)) for v in list(tuples.values())[:MAX_ITEMS]],
            measurement={"buttons": len(btns), "distinct_styles": len(tuples)},
        )
    ]


def check_headings(vp: str, probe: dict) -> list[UIDefect]:
    h = probe["headings"]
    problems = []
    if not h:
        problems.append("no headings")
    else:
        lv = [x["level"] for x in h]
        if lv.count(1) == 0:
            problems.append("no <h1>")
        if lv.count(1) > 1:
            problems.append(f"{lv.count(1)} <h1> elements")
        for a, b in zip(lv, lv[1:], strict=False):
            if b - a > 1:
                problems.append(f"heading level jumps h{a}->h{b}")
                break
        if any(x["fs"] <= probe["bodyFs"] for x in h):
            problems.append("a heading is not larger than body text")
    if not problems:
        return []
    return [
        _defect(
            "hierarchy.heading_structure",
            vp,
            "minor",
            "Heading structure issues: " + "; ".join(problems),
            "A clear heading hierarchy helps users find the main content; these are structural observations, not user-tested findings.",
            selector="document",
            measurement={"headings": h[:12], "body_font_px": probe["bodyFs"], "problems": problems},
        )
    ]


def check_complexity(vp: str, probe: dict) -> list[UIDefect]:
    first = [
        e
        for e in probe["elements"]
        if e["interactive"] and e["onscreen"] and e["box"]["t"] < probe["doc"]["innerH"]
    ]
    nav_max = max([n["visibleLinks"] for n in probe["navs"]] or [0])
    if len(first) <= 40 and nav_max <= 9:
        return []
    return [
        _defect(
            "cognitive.complexity_metrics",
            vp,
            "cosmetic",
            f"{len(first)} interactive controls in the first viewport (largest nav: {nav_max} links)",
            "Many simultaneous choices can make a page harder to scan. This is a structural proxy, NOT a measurement of cognitive load.",
            selector="document",
            measurement={"controls_first_viewport": len(first), "largest_nav_links": nav_max},
        )
    ]


# ---------------------------------------------------------------------------------------------- driver
def run_checks(
    vp: str, spec_w: int, probe: dict, focus: list[dict], desktop_probe: dict | None
) -> tuple[list[UIDefect], dict]:
    """All checks for one viewport. Returns (defects, extras: notes/uncertainty counters)."""
    out: list[UIDefect] = []
    extras: dict[str, Any] = {"notes": []}
    out += check_horizontal_scroll(vp, spec_w, probe)
    out += check_clipped(vp, probe)
    ov, info = check_overlap(vp, probe)
    out += ov
    extras.update(info)
    oc, notes = check_occlusion(vp, probe)
    out += oc
    extras["notes"] += notes
    ct, unknown_bg = check_contrast(vp, probe)
    out += ct
    extras["contrast_unmeasurable_elements"] = unknown_bg
    out += check_small_text(vp, probe) + check_font_variety(vp, probe)
    if vp == "mobile":
        out += check_touch_targets(vp, probe)
    out += (
        check_unlabeled(vp, probe)
        + check_empty_names(vp, probe)
        + check_title(vp, probe)
        + check_ambiguous_links(vp, probe)
    )
    out += check_focus(vp, probe, focus)
    if desktop_probe is not None and vp != "desktop":
        out += check_nav_reachable(desktop_probe, probe, vp)
    out += check_button_variants(vp, probe) + check_headings(vp, probe) + check_complexity(vp, probe)
    extras["probe_truncated"] = bool(probe.get("truncated"))
    return out, extras


def split_stable(first: list[UIDefect], second: list[UIDefect]) -> tuple[list[UIDefect], list[UIDefect]]:
    """Defects present in BOTH consecutive measurements are stable; the rest are downgraded to `uncertain`."""
    k1, k2 = {d.key() for d in first}, {d.key() for d in second}
    stable = [d for d in second if d.key() in k1]
    unstable = [d for d in second if d.key() not in k1] + [d for d in first if d.key() not in k2]
    for d in unstable:
        d.classification = "uncertain"
        d.notes.append(
            "not reproduced in two consecutive measurements 350 ms apart (unstable, e.g. animation/loading)"
        )
    return stable, unstable
