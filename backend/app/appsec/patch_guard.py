"""Extra static guards for patches that answer a SECURITY finding (used by the Phase 5 patch pipeline when category == security).

A security fix must not weaken security elsewhere or remove an existing control to "make the scanner quiet". Like all static guards
these are explainable heuristics, not proof; the behavioural check is the A7 re-observation + new-weakness comparison + existing tests,
and a human still reviews the diff.
"""

from __future__ import annotations

import re

_WEAKENING_ADDED = [
    (
        re.compile(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED"),
        "disables TLS certificate verification",
    ),
    (
        re.compile(
            r"""Access-Control-Allow-Origin['"]?\s*[,:]\s*['"]\*|origin\s*:\s*['"]\*['"]|\bcors\(\s*\)""",
            re.I,
        ),
        "introduces a wildcard CORS policy",
    ),
    (
        re.compile(r"unsafe-inline|unsafe-eval|default-src\s+\*|script-src\s+\*", re.I),
        "adds a weakening CSP source",
    ),
    (
        re.compile(r"""\b(httpOnly|secure)\s*:\s*false|sameSite\s*:\s*['"]?none""", re.I),
        "weakens a cookie attribute",
    ),
    (
        re.compile(r"\beval\s*\(|new\s+Function\s*\(|child_process|\bexecSync?\s*\("),
        "introduces dynamic code execution",
    ),
    (re.compile(r"""x-frame-options['"]?\s*[,:]\s*['"]?allow""", re.I), "weakens clickjacking protection"),
]
_CONTROL = re.compile(
    r"""helmet|setHeader\(\s*['"](Content-Security-Policy|X-Frame-Options|X-Content-Type-Options|Strict-Transport-Security|Referrer-Policy|Permissions-Policy)['"]|"""
    r"""\bhttpOnly\s*:\s*true|\bsecure\s*:\s*true|\bsameSite\b|csrf|csurf""",
    re.I,
)


def security_violations(rel: str, before: str, after: str, added: list[str], removed: list[str]) -> list[str]:
    out: list[str] = []
    added_text = "\n".join(added)
    for rx, why in _WEAKENING_ADDED:
        if rx.search(added_text):
            out.append(f"{rel}: security patch {why}")
    if len(_CONTROL.findall(after)) < len(_CONTROL.findall(before)):
        out.append(
            f"{rel}: security patch removes an existing security control (header/cookie flag/helmet/CSRF)"
        )
    return out
