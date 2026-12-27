"""Apply a validated PatchProposal to a workspace, producing a real unified diff. All-or-nothing."""

from __future__ import annotations

import difflib
from dataclasses import dataclass, field
from pathlib import Path

from app.repair.models import PatchProposal
from app.repair.policy import (
    MAX_CHANGED_LINES,
    MAX_FILE_BYTES,
    MAX_FILES,
    check_change,
    normalize_path,
    path_violation,
)


@dataclass
class PatchResult:
    ok: bool
    violations: list[str] = field(default_factory=list)
    diff: str = ""
    changed_files: list[str] = field(default_factory=list)
    before: dict[str, str] = field(default_factory=dict)
    after: dict[str, str] = field(default_factory=dict)


def _read(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def apply_proposal(
    root: Path,
    proposal: PatchProposal,
    allowed_files: set[str],
    *,
    security_mode: bool = False,
    perf_mode: bool = False,
) -> PatchResult:
    """Validate and apply. Nothing is written unless every edit is valid (atomic)."""
    root = root.resolve()
    res = PatchResult(ok=False)
    if not proposal.edits:
        res.violations.append("patch contains no edits")
        return res
    paths: list[str] = []
    for e in proposal.edits:
        rel, err = normalize_path(e.path)
        if err or rel is None:
            res.violations.append(err or "bad path")
            continue
        v = path_violation(rel, allowed_files)
        if v:
            res.violations.append(v)
            continue
        target = root / rel
        # defence in depth: resolved path must stay inside the workspace and must not be/cross a symlink
        try:
            resolved = target.resolve(strict=True)
        except OSError:
            res.violations.append(f"{rel}: file does not exist (creating/renaming files is not allowed)")
            continue
        if root not in resolved.parents or any(
            (root / Path(*Path(rel).parts[: i + 1])).is_symlink() for i in range(len(Path(rel).parts))
        ):
            res.violations.append(f"{rel}: resolves outside the workspace or is a symlink")
            continue
        paths.append(rel)
    if res.violations:
        return res
    if len(set(paths)) > MAX_FILES:
        res.violations.append(f"patch touches {len(set(paths))} files (max {MAX_FILES})")
        return res

    working: dict[str, str] = {}
    for e in proposal.edits:
        rel = normalize_path(e.path)[0]
        assert rel
        if rel not in working:
            text = _read(root / rel)
            if text is None:
                res.violations.append(f"{rel}: unreadable or too large")
                continue
            res.before[rel] = text
            working[rel] = text
        n = working[rel].count(e.search)
        if n != 1:
            res.violations.append(
                f"{rel}: 'search' text must occur exactly once (found {n}); the edit was not applied"
            )
            continue
        if e.search == e.replace:
            res.violations.append(f"{rel}: edit changes nothing")
            continue
        working[rel] = working[rel].replace(e.search, e.replace, 1)
    if res.violations:
        return res

    diffs: list[str] = []
    total = 0
    for rel, after in working.items():
        before = res.before[rel]
        if before == after:
            res.violations.append(f"{rel}: no net change")
            continue
        d = list(
            difflib.unified_diff(
                before.splitlines(keepends=True), after.splitlines(keepends=True), f"a/{rel}", f"b/{rel}"
            )
        )
        added = [ln[1:].rstrip("\n") for ln in d if ln.startswith("+") and not ln.startswith("+++")]
        removed = [ln[1:].rstrip("\n") for ln in d if ln.startswith("-") and not ln.startswith("---")]
        total += len(added) + len(removed)
        chk = check_change(rel, before, after, added, removed)
        res.violations.extend(chk.violations)
        if security_mode:  # security findings: the patch itself must not weaken security (Phase 6B)
            from app.appsec.patch_guard import security_violations

            res.violations.extend(security_violations(rel, before, after, added, removed))
        if perf_mode:  # performance findings: optimize, do not delete or hide resources (Phase 6C)
            from app.perf.patch_guard import performance_violations

            res.violations.extend(performance_violations(rel, before, after, added, removed))
        diffs.append("".join(x if x.endswith("\n") else x + "\n" for x in d))
    if total > MAX_CHANGED_LINES:
        res.violations.append(f"patch changes {total} lines (max {MAX_CHANGED_LINES}): not minimal")
    if res.violations:
        return res

    for rel, after in working.items():  # all checks passed: write
        with open(root / rel, "w", encoding="utf-8", newline="") as fh:
            fh.write(after)
    res.ok, res.diff, res.changed_files, res.after = True, "".join(diffs), sorted(working), working
    return res
