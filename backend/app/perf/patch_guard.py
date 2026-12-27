"""Extra static guards for patches that answer a PERFORMANCE finding (Phase 5 patch pipeline, category == performance).

An optimization must make the page cheaper, not emptier: deleting scripts/images/stylesheets or hiding them would "fix" a metric by removing content.
Like all static guards these are explainable heuristics; the behavioural checks are the before/after Lighthouse measurement, the new-regression comparison and
the project's own tests, and a human still reviews the diff.
"""

from __future__ import annotations

import re

_TAGS = {
    "script": re.compile(r"<script\b", re.I),
    "img": re.compile(r"<img\b", re.I),
    "link": re.compile(r"<link\b", re.I),
}
_HIDING = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|<[^>]*\shidden[\s>=]|content-visibility\s*:\s*hidden", re.I
)


def performance_violations(
    rel: str, before: str, after: str, added: list[str], removed: list[str]
) -> list[str]:
    out: list[str] = []
    if rel.lower().endswith((".html", ".htm")):
        for name, rx in _TAGS.items():
            b, a = len(rx.findall(before)), len(rx.findall(after))
            if a < b:
                out.append(
                    f"{rel}: performance patch removes {b - a} <{name}> element(s) instead of optimizing them"
                )
    if _HIDING.search("\n".join(added)):
        out.append(
            f"{rel}: performance patch hides content (display:none / visibility:hidden / hidden) instead of optimizing it"
        )
    return out
