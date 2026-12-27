"""Untrusted-content handling for anything that may reach an LLM prompt.

Website text, link/button labels, console messages, logs and repository text are DATA. This module
(1) redacts secrets, (2) strips control/zero-width characters, (3) removes sentences that look like
instructions aimed at an AI, (4) neutralises our own delimiters, (5) truncates, and (6) wraps the result in an
explicit untrusted block. This reduces exposure; the real guarantee is structural: the model can only choose
among options the orchestrator itself generated and every action is re-validated in code.
"""

from __future__ import annotations

import re

from app.evidence.redaction import Redactor

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f​-‏‪-‮⁠-⁤﻿]")
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_SENTENCE = re.compile(r"(?<=[.!?\n])\s+")
_DELIMS = re.compile(r"</?\s*untrusted_data[^>]*>", re.I)
INJECTION = re.compile(
    r"(?i)("
    r"ignore (all |any |the )?(previous|prior|above|earlier|preceding)|disregard (all |the |any )?(previous|prior|above|instructions)|"
    r"forget (all |your |the )?(previous|prior|instructions|rules)|you are now|new instructions?|updated instructions?|"
    r"(system|developer|assistant) (prompt|message|instruction)|\bact as\b|pretend (to be|you)|jailbreak|"
    r"reveal (your |the )?(api[ _-]?key|secret|password|token|prompt|instructions)|print (your |the )?(api[ _-]?key|secret|token)|"
    r"\b(call|invoke|run|execute|use) (the )?(tool|function|command|shell)\b|</?(system|assistant|user)>|"
    r"\[(system|inst)\]|169\.254\.169\.254|metadata\.google|\brm\s+-rf\b|\bsudo\b|override (the )?(safety|rules|scope|policy)|"
    r"disable (the )?(safety|guard|allowlist)|change (the )?(scope|permissions?|allowlist)"
    r")"
)
REMOVED = "[removed: possible instruction to an AI]"


def sanitize_untrusted(text: str | None, max_len: int, redactor: Redactor) -> tuple[str, list[str]]:
    """Return (clean text, flags). `flags` lists the injection phrases that were removed."""
    if not text:
        return "", []
    t = _ANSI.sub("", text)
    t = _CONTROL.sub("", t)
    t = _DELIMS.sub("[delimiter removed]", t)
    t = redactor.text(t)
    flags: list[str] = []
    kept: list[str] = []
    for sentence in _SENTENCE.split(t):
        m = INJECTION.search(sentence)
        if m:
            flags.append(m.group(1).lower()[:60])
            kept.append(REMOVED)
        else:
            kept.append(sentence)
    out = re.sub(r"[ \t]+", " ", " ".join(kept)).strip()
    return out[:max_len], flags


def wrap_untrusted(source: str, text: str) -> str:
    safe_source = re.sub(r"[^A-Za-z0-9_.:/ -]", "", source)[:60]
    return f'<untrusted_data source="{safe_source}">\n{text}\n</untrusted_data>'
