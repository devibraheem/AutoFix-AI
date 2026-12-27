"""Code localization: which source files most likely contain the defect? Deterministic, explainable scoring.

Signals (all derived from the finding/evidence, never executed): the failing URL path and API route literal,
stack-frame file names, quoted error messages, identifiers. If the evidence does not single out a file the result
is marked unreliable and the engine asks for manual review instead of letting a model guess.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from app.repair.policy import ALLOWED_SUFFIXES, MAX_FILE_BYTES, path_violation

_SKIP_DIRS = {
    ".git",
    "node_modules",
    "dist",
    "build",
    "coverage",
    ".next",
    ".autofix-verify",
    "tests",
    "test",
    "__tests__",
}
_STACK = re.compile(r"([\w@./\\-]+\.(?:js|jsx|ts|tsx|mjs|cjs)):(\d+)(?::\d+)?")
_QUOTED = re.compile(r"[\"'`]([^\"'`\n]{6,90})[\"'`]")
_STOP = {
    "error",
    "failed",
    "undefined",
    "cannot",
    "request",
    "status",
    "server",
    "internal",
    "response",
    "http",
    "the",
    "with",
    "from",
}


@dataclass
class Candidate:
    path: str
    score: float
    reasons: list[str] = field(default_factory=list)


@dataclass
class Localization:
    framework: str
    candidates: list[Candidate]
    reliable: bool
    note: str

    def top_files(self, n: int = 3) -> list[str]:
        return [c.path for c in self.candidates[:n]]


def detect_framework(root: Path) -> str:
    try:
        pkg = json.loads((root / "package.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "unknown"
    deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
    fw = []
    if "express" in deps:
        fw.append("express")
    if "react" in deps:
        fw.append("react")
    return "+".join(fw) or "node"


def _source_files(root: Path) -> list[Path]:
    out: list[Path] = []
    for p in root.rglob("*"):
        rel = p.relative_to(root)
        if any(part in _SKIP_DIRS for part in rel.parts[:-1]) or p.is_symlink() or not p.is_file():
            continue
        if p.suffix.lower() in ALLOWED_SUFFIXES and p.stat().st_size <= MAX_FILE_BYTES:
            out.append(p)
    return sorted(out)


def _signals(finding: dict, excerpts: list[str]) -> dict:
    resource = str(finding.get("affected_resource", ""))
    path = urlparse(resource).path if "://" in resource else resource
    text = " ".join(
        [str(finding.get("title", "")), str(finding.get("description", ""))]
        + [str(finding.get("reproduction", {}).get("actual", ""))]
        + excerpts
    )
    stack_files = {Path(m.group(1).replace("\\", "/")).name for m in _STACK.finditer(text)}
    quoted = {q.strip() for q in _QUOTED.findall(text) if not q.strip().startswith(("http", "/"))}
    words = {w for w in re.findall(r"[A-Za-z_]{5,}", text) if w.lower() not in _STOP}
    hci = ((finding.get("reproduction") or {}).get("environment") or {}).get("hci") or {}
    sels: list[str] = [str(hci.get("selector", ""))]
    for el in hci.get("elements") or []:
        sels += (
            [str(el.get("selector", ""))]
            if "selector" in el
            else [str(el.get("a", {}).get("selector", "")), str(el.get("b", {}).get("selector", ""))]
        )
    classes: set[str] = set()
    ids: set[str] = set()
    for sel in sels:
        for part in re.split(r"\s+x\s+", sel):
            classes.update(re.findall(r"\.([A-Za-z_][\w-]*)", part))
            ids.update(re.findall(r"#([A-Za-z_][\w-]*)", part))
    sec = ((finding.get("reproduction") or {}).get("environment") or {}).get("security") or {}
    return {
        "path": path if path.startswith("/") and path != "/" else "",
        "stack": stack_files,
        "quoted": quoted,
        "words": words,
        "classes": classes,
        "ids": ids,
        "sec_wtype": str(sec.get("wtype", "")),
        "perf_wtype": str(
            (((finding.get("reproduction") or {}).get("environment") or {}).get("performance") or {}).get(
                "wtype", ""
            )
        ),
    }


def localize(root: Path, finding: dict, excerpts: list[str], allowed_for_edit: bool = True) -> Localization:
    sig = _signals(finding, excerpts)
    cands: list[Candidate] = []
    for f in _source_files(root):
        rel = f.relative_to(root).as_posix()
        if allowed_for_edit and path_violation(rel, {rel}):
            continue
        try:
            text = f.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        c = Candidate(rel, 0.0)
        if f.name in sig["stack"]:
            c.score += 6
            c.reasons.append("named in a stack frame / log")
        p = sig["path"]
        if p:
            p_nq = p.split("?")[0].rstrip("/") or p
            regs = re.findall(
                r"""\b\w+\.(?:get|post|put|patch|delete|all|use|route)\s*\(\s*['"`]([^'"`]+)['"`]""", text
            )
            best = 0.0
            why = ""
            for lit in regs:
                lit_n = re.sub(r"/:\w+", "", lit).rstrip("/")
                if lit_n and lit_n != "/" and p_nq == lit_n:
                    best, why = max(best, 8.0), f"route registration {lit!r} equals the failing path"
                elif lit_n and lit_n != "/" and p_nq.endswith(lit_n) and p_nq.count("/") >= lit_n.count("/"):
                    if best < 6.0:
                        best, why = (
                            6.0,
                            f"route registration {lit!r} is the tail of the failing path (mounted under a prefix)",
                        )
            if best == 0 and re.search(rf"""['"`]{re.escape(p_nq)}['"`]""", text):
                best, why = 4.0, f"string literal {p_nq!r}"
            if best == 0:
                segs = [s_ for s_ in p_nq.split("/") if s_]
                if segs and re.search(rf"""['"`]/?{re.escape(segs[-1])}['"`]""", text):
                    best, why = 2.0, f"mentions last path segment {segs[-1]!r}"
            if best:
                c.score += best
                c.reasons.append(why)
        for q in sig["quoted"]:
            if q in text:
                c.score += 3
                c.reasons.append(f"contains quoted message {q[:40]!r}")
                break
        ui_hits = [
            c
            for c in sig["classes"]
            if re.search(rf"\.{re.escape(c)}\b|class(?:Name)?\s*=\s*[\"'][^\"']*\b{re.escape(c)}\b", text)
        ]
        ui_hits += [
            i
            for i in sig["ids"]
            if re.search(rf"#{re.escape(i)}\b|\bid\s*=\s*[\"']{re.escape(i)}[\"']", text)
        ]
        if f.suffix.lower() == ".css":
            defined = [
                k for k in sig["classes"] | sig["ids"] if re.search(rf"[.#]{re.escape(k)}\b[^{{}}]*\{{", text)
            ]
            if defined:
                c.score += 6.0
                c.reasons.append(f"defines a CSS rule for {sorted(defined)[:3]}")
        if ui_hits:
            c.score += min(8.0, 4.0 * len(ui_hits))
            c.reasons.append(f"defines/uses the failing element's selector(s) {sorted(ui_hits)[:4]}")
        overlap = [w for w in sig["words"] if re.search(rf"\b{re.escape(w)}\b", text)]
        if overlap:
            c.score += min(2.0, 0.4 * len(overlap))
            c.reasons.append(f"shares identifiers {sorted(overlap)[:4]}")
        wt = sig[
            "sec_wtype"
        ]  # security findings (A3): the configuration lives where the app, cookies or CORS are set up
        if wt:
            if wt.startswith("cookie."):
                hit = re.search(r"res\.cookie\s*\(|set-cookie|cookie-session|express-session", text, re.I)
                why = "sets cookies (cookie attributes are configured here)"
            elif wt.startswith("cors."):
                hit = re.search(r"cors|access-control-allow-origin", text, re.I)
                why = "configures CORS"
            else:
                hit = re.search(r"\bexpress\s*\(\s*\)", text)
                why = "creates the Express app (response headers belong in app-level middleware)"
            if hit:
                c.score += 9.0
                c.reasons.append(why)
            elif re.search(r"setHeader\(|helmet", text):
                c.score += 3.0
                c.reasons.append("already sets security headers")
        pw = sig["perf_wtype"]  # performance findings (A4): where the page markup / static serving is defined
        if pw:
            if pw == "perf.opp.caching":
                hit = re.search(r"express\.static\s*\(|Cache-Control", text)
                why = "serves static files (cache headers are configured here)"
            elif pw in (
                "perf.opp.render_blocking",
                "perf.opp.unsized_images",
                "perf.opp.lcp_discovery",
            ) and f.suffix.lower() in (".html", ".htm"):
                hit = re.search(r"<script\b|<img\b|<link\b", text, re.I)
                why = "contains the script/image/link tags of the page"
            else:
                hit, why = None, ""
            if hit:
                c.score += 9.0
                c.reasons.append(why)
        if c.score > 0:
            cands.append(c)
    cands.sort(key=lambda c: (-c.score, c.path))
    fw = detect_framework(root)
    if not cands:
        return Localization(fw, [], False, "no source file matches the evidence")
    top = cands[0].score
    second = cands[1].score if len(cands) > 1 else 0.0
    reliable = top >= 5 and (top - second >= 2 or len(cands) == 1)
    note = (
        "top candidate is clearly ahead of the others"
        if reliable
        else f"ambiguous or weak localization (top score {top:.1f}, runner-up {second:.1f})"
    )
    return Localization(fw, cands[:6], reliable, note)
