"""Patterns shared by the crawler (which records where they occur) and the analyzers (which judge them)."""

from __future__ import annotations

SECRET_PATTERNS: list[tuple[str, str, str]] = [
    ("aws_access_key", r"\bAKIA[0-9A-Z]{16}\b", "high"),
    ("private_key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", "high"),
    ("stripe_secret", r"\bsk_live_[0-9a-zA-Z]{20,}\b", "high"),
    ("github_token", r"\bgh[pousr]_[0-9A-Za-z]{36,}\b", "high"),
    ("slack_token", r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b", "high"),
    ("google_api_key", r"\bAIza[0-9A-Za-z_\-]{35}\b", "low"),
]
ERROR_PATTERNS = [
    r"Traceback \(most recent call last\)",
    r"You have an error in your SQL syntax",
    r"SQLSTATE\[",
    r"Warning: (?:mysqli?|pg|include|require)",
    r"Fatal error: ",
    r"Stack trace:",
    r"ORA-\d{5}",
    r"java\.lang\.\w+Exception",
    r"System\.(?:NullReference|Data)\w*Exception",
    r"Server Error in '/' Application",
]


def _mask(line: str, start: int, end: int) -> str:
    """The source line around a match with the secret value hidden, so the report can show WHERE it is without repeating the key."""
    shown = line[:start] + "[" + line[start : start + 4] + "… hidden]" + line[end:]
    if len(shown) > 200:
        cut = max(0, start - 70)
        shown = ("…" if cut else "") + shown[cut : cut + 200] + "…"
    return shown.strip()


def find_in_source(text: str, patterns: list[tuple[str, str, str]], *, limit: int = 8) -> list[dict]:
    """Each match as {kind, severity, line, snippet} (line numbers start at 1). Secret values are masked in the snippet."""
    import re

    out: list[dict] = []
    lines = text.splitlines() or [text]
    for name, rx, sev in patterns:
        compiled = re.compile(rx)
        for n, ln in enumerate(lines, 1):
            m = compiled.search(ln)
            if m:
                out.append(
                    {
                        "kind": name,
                        "severity": sev,
                        "line": n,
                        "snippet": _mask(ln, m.start(), m.end()),
                        "sample": m.group(0)[:6] + "…",
                    }
                )
                if len(out) >= limit:
                    return out
                break  # one place per kind per file keeps the list short
    return out


def find_error_text(raw_html: str, patterns: list[str]) -> dict | None:
    import re

    lines = raw_html.splitlines() or [raw_html]
    for rx in patterns:
        compiled = re.compile(rx)
        for n, ln in enumerate(lines, 1):
            m = compiled.search(ln)
            if m:
                s = max(0, m.start() - 40)
                return {"line": n, "snippet": ln[s : m.end() + 60].strip()[:200], "text": m.group(0)[:80]}
    return None
