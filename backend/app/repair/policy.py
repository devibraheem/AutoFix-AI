"""Patch safety policy: which files may change, and which patch shapes are rejected outright.

These are static guards (fast, deterministic, explainable). They are NOT a proof of correctness: the real
check is behavioural (A7 verification). They exist to refuse patches that are unsafe or that "fix" a failure by
hiding it, disabling tests or deleting functionality.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from app.evidence.redaction import REDACTED, Redactor

ALLOWED_SUFFIXES = {
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".css",
    ".html",
}  # css/html: measurable UI fixes (Phase 6A)
MAX_FILES = 4
MAX_CHANGED_LINES = 80
MAX_FILE_BYTES = 200_000
OVERLAY_DIR = ".autofix-verify"

_DENY_DIRS = {
    ".git",
    "node_modules",
    ".github",
    ".husky",
    ".vscode",
    "dist",
    "build",
    "coverage",
    "tests",
    "test",
    "__tests__",
    "__mocks__",
    "e2e",
    "cypress",
    OVERLAY_DIR,
    ".autofix",
}
_DENY_NAMES = {
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "npm-shrinkwrap.json",
    "dockerfile",
    ".npmrc",
    ".yarnrc",
    ".env",
    ".gitignore",
    ".gitattributes",
    "tsconfig.json",
    "jest.config.js",
    "vitest.config.ts",
    "vite.config.ts",
    "vite.config.js",
    "webpack.config.js",
    "eslint.config.js",
}
_TEST_FILE = re.compile(r"(?i)(\.|-|_)(test|spec)\.[a-z]+$")


def normalize_path(raw: str) -> tuple[str | None, str | None]:
    """Return (clean posix relative path, error)."""
    if not raw or "\x00" in raw:
        return None, "empty or NUL path"
    p = raw.replace("\\", "/")
    if p.startswith("/") or re.match(r"^[A-Za-z]:", p) or p.startswith("~"):
        return None, f"absolute path not allowed: {raw!r}"
    norm = posixpath.normpath(p)
    if norm == ".." or norm.startswith("../") or "/../" in f"/{norm}/" or norm == ".":
        return None, f"path traversal: {raw!r}"
    return norm, None


def path_violation(rel: str, allowed: set[str]) -> str | None:
    """Why `rel` (already normalized) may not be edited, or None."""
    parts = PurePosixPath(rel).parts
    name = parts[-1].lower()
    if any(p.lower() in _DENY_DIRS for p in parts[:-1]):
        return f"{rel}: inside a protected directory"
    if any(p.startswith(".") and p not in (".",) for p in parts):
        return f"{rel}: hidden/config path"
    if name in _DENY_NAMES or name.startswith(".env"):
        return f"{rel}: protected configuration/secret/manifest file"
    if _TEST_FILE.search(name):
        return f"{rel}: test files may not be modified by the repair agent"
    if PurePosixPath(rel).suffix.lower() not in ALLOWED_SUFFIXES:
        return f"{rel}: file type not allowed (only JS/TS/CSS/HTML sources)"
    if rel not in allowed:
        return f"{rel}: not one of the localized candidate files {sorted(allowed)}"
    return None


# --------------------------------------------------------------------------- content rules
_SWALLOW = [
    (re.compile(r"catch\s*(\(\s*\w*\s*\))?\s*\{\s*(//[^\n]*)?\s*\}"), "empty catch block (hides errors)"),
    (re.compile(r"catch\s*(\(\s*\w*\s*\))?\s*\{\s*return\s*;?\s*\}"), "catch that silently returns"),
    (
        re.compile(r"\.catch\(\s*(\(\s*\w*\s*\)|\w+)?\s*=>\s*(\{\s*\}|null|undefined|void 0)\s*\)"),
        "promise rejection swallowed",
    ),
    (
        re.compile(r"process\.on\(\s*['\"](uncaughtException|unhandledRejection)['\"]"),
        "global error handler installed (hides crashes)",
    ),
    (re.compile(r"console\.(error|warn)\s*=(?!=)"), "console.error/warn overridden"),
    (
        re.compile(r"(window|self|globalThis)\.(onerror|onunhandledrejection)\s*="),
        "global browser error handler (hides errors)",
    ),
    (
        re.compile(r"addEventListener\(\s*['\"](error|unhandledrejection)['\"]"),
        "global error listener (hides errors)",
    ),
    (re.compile(r"@ts-(ignore|nocheck)|eslint-disable"), "type/lint checks suppressed"),
]
_TEST_DISABLE = re.compile(
    r"\b(it|test|describe)\.(skip|todo)\b|\b(xit|xtest|xdescribe)\s*\(|process\.exit\(\s*0\s*\)|"
    r"\b(it|test|describe)\.only\b"
)
_SECRET = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\b(?:ghp|gho|sbp|sk|pk)[-_][A-Za-z0-9_-]{16,}\b|"
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.|"
    r"(?i:(password|passwd|secret|api[_-]?key|token))\s*[:=]\s*['\"][^'\"\s]{6,}['\"]"
)
_DECL = [
    re.compile(
        r"\b(?:app|router|server|api)\.(get|post|put|patch|delete|use|all)\s*\(\s*(['\"`][^'\"`]*['\"`])"
    ),
    re.compile(r"\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)"),
    re.compile(
        r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>"
    ),
    re.compile(r"\bclass\s+([A-Za-z_$][\w$]*)"),
    re.compile(r"\bexport\s+(?:default\s+)?(?:async\s+)?(?:function|const|class)\s+([A-Za-z_$][\w$]*)"),
    re.compile(r"\bmodule\.exports(?:\.(\w+))?\s*="),
]


def _decls(text: str) -> set[str]:
    out: set[str] = set()
    for rx in _DECL:
        for m in rx.finditer(text):
            out.add("|".join(g or "" for g in m.groups()) or m.group(0))
    return out


@dataclass
class ContentCheck:
    violations: list[str] = field(default_factory=list)
    added_lines: int = 0
    removed_lines: int = 0


def check_change(rel: str, before: str, after: str, added: list[str], removed: list[str]) -> ContentCheck:
    """Static checks for one changed file. `added`/`removed` are the changed lines of the diff."""
    res = ContentCheck(added_lines=len(added), removed_lines=len(removed))
    added_text = "\n".join(added)
    # (a) hiding errors: only flag constructs that the patch introduces
    for rx, why in _SWALLOW:
        if len(rx.findall(after)) > len(rx.findall(before)):
            res.violations.append(f"{rel}: {why}")
    if _TEST_DISABLE.search(added_text):
        res.violations.append(f"{rel}: patch disables or short-circuits tests")
    # (b) secrets
    if _SECRET.search(added_text) or REDACTED in added_text or Redactor().text(added_text) != added_text:
        res.violations.append(f"{rel}: added text looks like a secret/credential/personal data")
    # (c) removing functionality: a route/function/class/export present before must still be there
    lost = _decls(before) - _decls(after)
    if lost:
        res.violations.append(f"{rel}: removes existing declarations/routes: {sorted(lost)[:4]}")
    meaningful_removed = [ln for ln in removed if ln.strip() and not ln.strip().startswith(("//", "*", "/*"))]
    meaningful_added = [ln for ln in added if ln.strip() and not ln.strip().startswith(("//", "*", "/*"))]
    if len(meaningful_removed) > len(meaningful_added) + 6:
        res.violations.append(
            f"{rel}: removes {len(meaningful_removed)} lines but adds only {len(meaningful_added)} (functionality removal?)"
        )
    return res


def check_overlay_paths(files: dict[str, str]) -> list[str]:
    bad = []
    for p in files:
        norm, err = normalize_path(p)
        if err or not norm or not norm.startswith(OVERLAY_DIR + "/"):
            bad.append(f"overlay file must live under {OVERLAY_DIR}/: {p!r}")
    return bad
