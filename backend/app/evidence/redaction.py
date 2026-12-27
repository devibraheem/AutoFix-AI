"""Redaction of secrets and personal data before anything is persisted as evidence."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

REDACTED = "[REDACTED]"

SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "apikey",
}
_SENSITIVE_KEY = r"(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|auth|session(?:id)?|sid|csrf|xsrf|jwt|credential|access[_-]?key|otp|pin)"

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"), REDACTED),  # JWT
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer " + REDACTED),
    (re.compile(r"(?i)\bbasic\s+[A-Za-z0-9+/=]{8,}"), "Basic " + REDACTED),
    # key=value / key: value / "key":"value" with sensitive key names
    (
        re.compile(rf"(?i)(\"?[\w-]*{_SENSITIVE_KEY}[\w-]*\"?\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s&;,<>\"']+)"),
        r"\1" + REDACTED,
    ),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED-EMAIL]"),
    (re.compile(r"\b(?:\d[ -]?){13,19}\b"), "[REDACTED-NUMBER]"),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), REDACTED),
    (re.compile(r"\b(?:sk|pk|sbp|ghp|gho|xox[bap])[-_][A-Za-z0-9_-]{16,}\b"), REDACTED),
]
_INPUT_VALUE = re.compile(r"(?is)(<input\b[^>]*?)\bvalue\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s>]+)")


class Redactor:
    """Redacts patterns plus any literal secrets registered at runtime (e.g. test-account password)."""

    def __init__(self, literals: Iterable[str] = ()) -> None:
        self._literals: list[str] = []
        for lit in literals:
            self.add_literal(lit)

    def add_literal(self, value: str | None) -> None:
        if value and len(value) >= 3 and value not in self._literals:
            self._literals.append(value)
            self._literals.sort(key=len, reverse=True)

    def text(self, s: str | None) -> str:
        if not s:
            return s or ""
        for lit in self._literals:
            s = s.replace(lit, REDACTED)
        for pat, repl in _PATTERNS:
            s = pat.sub(repl, s)
        return s

    def url(self, u: str) -> str:
        return self.text(u)

    def headers(self, headers: Mapping[str, str]) -> dict[str, str]:
        out = {}
        for k, v in headers.items():
            out[k] = REDACTED if k.lower() in SENSITIVE_HEADERS else self.text(v)
        return out

    def html(self, html: str) -> str:
        """Strip all <input value="..."> values (not only passwords: we cannot know what is personal)."""
        html = _INPUT_VALUE.sub(lambda m: f'{m.group(1)}value="{REDACTED}"', html)
        return self.text(html)

    def obj(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, Mapping):
            return {
                k: (
                    REDACTED
                    if re.search(_SENSITIVE_KEY, str(k), re.I) and isinstance(v, str)
                    else self.obj(v)
                )
                for k, v in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [self.obj(v) for v in value]
        return value
