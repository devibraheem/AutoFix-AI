"""A7 - independent verification engine.

Independent = it does not trust the repair model's claim or the repair engine's bookkeeping:
  1. it reproduces the ORIGINAL failure on the untouched checkout (twice, so flaky failures are not "fixed");
     if it cannot, the verdict is UNCERTAIN and nothing is eligible for approval;
  2. it re-derives the list of changed files from git and re-checks the path policy;
  3. it re-runs build, the same reproduction, the project's existing tests and regression probes on the patched
     checkout, in the restricted sandbox, and compares them with the baseline numbers it measured itself;
  4. test files must be byte-identical to the baseline and the number of passing tests must not drop.
The reproduction (HTTP probes / overlay test file) is owned by the verifier and never shown to the repair model.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from app.repair.models import (
    AppSpec,
    CommandResult,
    HttpCheck,
    PerfCheck,
    ProbeResult,
    SecCheck,
    TestCounts,
    UiCheck,
    Verdict,
    VerificationReport,
)
from app.repair.policy import OVERLAY_DIR, check_overlay_paths, path_violation
from app.tools.repo_workspace import Workspace
from app.tools.sandbox import Sandbox, free_port

_TESTLIKE = re.compile(r"(?i)(\.|-|_)(test|spec)\.[a-z]+$|(^|/)(tests?|__tests__)/")
_PASS = re.compile(r"(?im)^\s*(?:#|ℹ)\s*pass\s+(\d+)")
_FAIL = re.compile(r"(?im)^\s*(?:#|ℹ)\s*fail\s+(\d+)")
_JEST = re.compile(r"Tests:\s+(?:(\d+) failed, )?(?:\d+ skipped, )?(\d+) passed")


def parse_counts(text: str, exit_code: int | None) -> TestCounts:
    p, f = _PASS.search(text), _FAIL.search(text)
    if p or f:
        return TestCounts(
            passed=int(p.group(1)) if p else None, failed=int(f.group(1)) if f else 0, exit_code=exit_code
        )
    j = _JEST.search(text)
    if j:
        return TestCounts(passed=int(j.group(2)), failed=int(j.group(1) or 0), exit_code=exit_code)
    return TestCounts(exit_code=exit_code)


def derive_http_repro(finding: dict) -> list[HttpCheck]:
    """Build a reproduction from the finding when the operator gave none. Only for GET-able HTTP failures."""
    env = (finding.get("reproduction") or {}).get("environment") or {}
    sig = env.get("signature") or {}
    kind = env.get("kind") or sig.get("kind")
    if kind not in ("http_error", "api_error", "resource_error"):
        return []
    if (sig.get("method") or "GET").upper() not in ("GET", "HEAD"):
        return []
    url = sig.get("resource_url") or finding.get("affected_resource") or ""
    u = urlparse(url) if "://" in url else urlparse("http://x" + (url if url.startswith("/") else "/" + url))
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    try:
        return [HttpCheck(path=path)]
    except ValueError:
        return []


@dataclass
class Baseline:
    ok: bool
    reasons: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    reproduced: bool = False
    tests: TestCounts | None = None
    probes: list[ProbeResult] = field(default_factory=list)
    regression_ok_paths: list[str] = field(default_factory=list)
    test_hashes: dict[str, str] = field(default_factory=dict)
    ui_keys: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    sec_keys: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    perf_keys: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    commands: list[CommandResult] = field(default_factory=list)


def _hash_tests(root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if "node_modules/" in f"/{rel}" or rel.startswith(".git/") or not p.is_file():
            continue
        if _TESTLIKE.search(rel) or rel.startswith(OVERLAY_DIR + "/"):
            out[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


class VerificationAgent:
    def __init__(
        self,
        sandbox: Sandbox,
        spec: AppSpec,
        repro: list[HttpCheck],
        ui_measure: Callable[[int, UiCheck], tuple[ProbeResult, set[str]]] | None = None,
        sec_measure: Callable[[int, SecCheck], tuple[ProbeResult, set[str]]] | None = None,
        perf_measure: Callable[[int, PerfCheck], tuple[ProbeResult, set[str]]] | None = None,
    ) -> None:
        self.sb, self.spec, self.repro, self.ui_measure, self.sec_measure = (
            sandbox,
            spec,
            repro,
            ui_measure,
            sec_measure,
        )
        self.perf_measure = perf_measure
        self.ui_keys_last: dict[tuple[str, str], set[str]] = {}
        self.sec_keys_last: dict[tuple[str, str], set[str]] = {}
        self.perf_keys_last: dict[tuple[str, str], set[str]] = {}
        self.commands: list[CommandResult] = []

    # ---------------------------------------------------------------- helpers
    def _run(self, ws: Workspace, argv: list[str], *, network: bool = False) -> CommandResult:
        r = self.sb.run(argv, ws.root, network=network)
        self.commands.append(r)
        return r

    def _write_overlay(self, ws: Workspace) -> list[str]:
        bad = check_overlay_paths(self.spec.repro_overlay)
        if bad:
            return bad
        for rel, content in self.spec.repro_overlay.items():
            dest = ws.root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")
        return []

    def prepare(self, ws: Workspace) -> list[str]:
        """Dependency install (lockfile only, scripts disabled). Returns problems."""
        if not (self.spec.install and (ws.root / "package-lock.json").exists()):
            return []
        r = self._run(ws, ["npm", "ci", "--ignore-scripts"], network=True)
        return (
            []
            if r.exit_code == 0
            else [f"dependency install failed: {(r.stderr_tail or r.stdout_tail)[-200:]}"]
        )

    def _with_app(
        self,
        ws: Workspace,
        checks: list[HttpCheck],
        ui: list[UiCheck] | None = None,
        sec: list[SecCheck] | None = None,
        perf: list[PerfCheck] | None = None,
    ) -> tuple[list[ProbeResult], str | None]:
        ui, sec, perf = ui or [], sec or [], perf or []
        if not checks and not ui and not sec and not perf:
            return [], None
        if perf and (self.perf_measure is None or getattr(self.sb, "name", "") != "process"):
            return (
                [],
                "performance re-measurement needs the process sandbox backend (loopback access to the app); it is not available here",
            )
        if ui and (self.ui_measure is None or getattr(self.sb, "name", "") != "process"):
            return (
                [],
                "UI re-measurement needs the process sandbox backend (loopback access to the app); it is not available here",
            )
        if sec and (self.sec_measure is None or getattr(self.sb, "name", "") != "process"):
            return (
                [],
                "security re-measurement needs the process sandbox backend (loopback access to the app); it is not available here",
            )
        if not self.spec.start_command:
            return [], "HTTP checks need an app start_command"
        port = free_port()
        try:
            app = self.sb.start_app(self.spec.start_command, ws.root, port)
        except Exception as exc:  # noqa: BLE001 - sandbox/command problems become an explicit reason
            return [], f"could not start the app: {type(exc).__name__}: {exc}"[:240]
        try:
            ready = HttpCheck(path=self.spec.ready_path)
            deadline = time.monotonic() + self.spec.start_timeout_seconds
            while time.monotonic() < deadline:
                if not app.alive():
                    return [], f"app exited during start: {app.logs()[-200:]}"
                if self.sb.probe(app, ready, 2.0).status is not None:
                    break
                time.sleep(0.25)
            else:
                return [], f"app did not become ready within {self.spec.start_timeout_seconds}s"
            results = [self.sb.probe(app, c) for c in checks]
            for u in ui:
                try:
                    probe, keys = self.ui_measure(app.port, u)  # type: ignore[misc]
                    results.append(probe)
                    self.ui_keys_last[(u.path, u.viewport)] = keys
                except Exception as exc:  # noqa: BLE001 - becomes an explicit reason, never a silent pass
                    return [], f"UI re-measurement failed: {type(exc).__name__}: {exc}"[:240]
            for sc in sec:
                try:
                    probe, keys = self.sec_measure(app.port, sc)  # type: ignore[misc]
                    results.append(probe)
                    self.sec_keys_last[(sc.path, sc.wtype + "|" + sc.name)] = keys
                except Exception as exc:  # noqa: BLE001 - becomes an explicit reason, never a silent pass
                    return [], f"security re-measurement failed: {type(exc).__name__}: {exc}"[:240]
            for pc in perf:
                try:
                    probe, keys = self.perf_measure(app.port, pc)  # type: ignore[misc]
                    results.append(probe)
                    self.perf_keys_last[(pc.path, pc.audit_id)] = keys
                except Exception as exc:  # noqa: BLE001 - becomes an explicit reason, never a silent pass
                    return [], f"performance re-measurement failed: {type(exc).__name__}: {exc}"[:240]
            return results, None
        finally:
            app.stop()

    def _repro_once(self, ws: Workspace) -> tuple[list[bool], list[ProbeResult], str | None]:
        """Run every declared reproduction check once. Returns (per-check 'passes' flags, probes, infra error)."""
        flags: list[bool] = []
        probes, err = self._with_app(
            ws, self.repro, list(self.spec.repro_ui), list(self.spec.repro_sec), list(self.spec.repro_perf)
        )
        if err:
            return [], [], err
        flags += [p.ok for p in probes]
        if self.spec.repro_test_command:
            # the verifier-owned test exists only while the reproduction runs, so it never pollutes the
            # project's own test discovery and is never part of the patch
            self._write_overlay(ws)
            try:
                r = self._run(ws, self.spec.repro_test_command)
            finally:
                shutil.rmtree(ws.root / OVERLAY_DIR, ignore_errors=True)
            if r.timed_out:
                return [], probes, "reproduction test timed out"
            flags.append(r.exit_code == 0)
        return flags, probes, None

    def _tests(self, ws: Workspace) -> tuple[TestCounts | None, CommandResult | None]:
        if not self.spec.test_command:
            return None, None
        r = self._run(ws, self.spec.test_command)
        return parse_counts(r.stdout_tail + "\n" + r.stderr_tail, r.exit_code if not r.timed_out else None), r

    # ---------------------------------------------------------------- baseline
    def baseline(self, ws: Workspace) -> Baseline:
        b = Baseline(ok=False)
        if not (
            self.repro
            or self.spec.repro_test_command
            or self.spec.repro_ui
            or self.spec.repro_sec
            or self.spec.repro_perf
        ):
            b.reasons.append(
                "no automated reproduction is available for this finding; the original failure "
                "cannot be confirmed (provide repro_http or repro_test_command)"
            )
            return b
        for msg in check_overlay_paths(self.spec.repro_overlay) + self.prepare(ws):
            b.reasons.append(msg)
        if b.reasons:
            b.commands = self.commands
            return b
        if self.spec.build_command:
            r = self._run(ws, self.spec.build_command)
            if r.exit_code != 0:
                b.reasons.append("the unmodified project does not build; repair cannot be verified")
                b.commands = self.commands
                return b
        b.tests, tr = self._tests(ws)
        if tr is not None and tr.timed_out:
            b.reasons.append("baseline tests timed out")
            b.commands = self.commands
            return b
        outcomes = []
        for _ in range(2):  # reproduce twice: a flaky failure is not a reliable baseline
            flags, probes, err = self._repro_once(ws)
            if err:
                b.reasons.append(err)
                b.commands = self.commands
                return b
            outcomes.append(not all(flags))
            b.probes = probes or b.probes
        b.reproduced = all(outcomes)
        b.ui_keys = {k: set(v) for k, v in self.ui_keys_last.items()}
        b.sec_keys = {k: set(v) for k, v in self.sec_keys_last.items()}
        b.perf_keys = {k: set(v) for k, v in self.perf_keys_last.items()}
        if not b.reproduced:
            b.reasons.append(
                "original failure did NOT reproduce consistently on the unmodified code "
                f"(reproduced {sum(outcomes)}/2 runs); status stays uncertain"
            )
            b.commands = self.commands
            return b
        reg_probes, err = self._with_app(ws, list(self.spec.regression_http))
        if err:
            b.reasons.append(f"baseline regression probes: {err}")
            b.commands = self.commands
            return b
        b.regression_ok_paths = [p.path for p in reg_probes if p.ok]
        if len(b.regression_ok_paths) < len(reg_probes):
            b.warnings.append("some regression probes already fail at baseline and are not used as guards")
        if not self.spec.test_command:
            b.warnings.append("no existing test command: regression coverage is limited to probes")
        elif b.tests and b.tests.exit_code != 0:
            b.warnings.append(
                f"the project's own test suite already FAILS on the unmodified code (exit {b.tests.exit_code}, "
                f"{b.tests.failed} failing): regression protection is weak"
            )
        elif b.tests and b.tests.passed is None:
            b.warnings.append("test output was not parseable: only exit codes can be compared")
        b.test_hashes = _hash_tests(ws.root)
        b.ok, b.commands = True, self.commands
        return b

    # ---------------------------------------------------------------- after patch
    def verify(
        self, ws: Workspace, base: Baseline, sandbox_info: dict, allowed_files: set[str]
    ) -> VerificationReport:
        rep = VerificationReport(
            verdict=Verdict.FAILED,
            baseline_reproduced=base.reproduced,
            baseline_tests=base.tests,
            probes_before=base.probes,
            sandbox=sandbox_info,
            warnings=list(base.warnings),
        )
        start = len(self.commands)
        try:
            self._verify(ws, base, rep, allowed_files)
        finally:
            rep.commands = self.commands[start:]
        if rep.reasons:
            rep.verdict = Verdict.FAILED
        else:
            rep.verdict = Verdict.VERIFIED
        return rep

    def _verify(self, ws: Workspace, base: Baseline, rep: VerificationReport, allowed: set[str]) -> None:
        # 1) independent re-check of what actually changed on disk
        names = subprocess.run(
            ["git", "diff", "--name-only", "HEAD"], cwd=str(ws.root), capture_output=True, text=True
        ).stdout.split()
        untracked = subprocess.run(
            ["git", "ls-files", "--others", "--exclude-standard"],
            cwd=str(ws.root),
            capture_output=True,
            text=True,
        ).stdout.split()
        for n in names:
            v = path_violation(n, allowed)
            if v:
                rep.reasons.append(f"changed file violates policy: {v}")
        extra = [
            u for u in untracked if not u.startswith(OVERLAY_DIR + "/") and not u.startswith("node_modules/")
        ]
        if extra:
            rep.reasons.append(f"patch created files (not allowed): {extra[:5]}")
        if not names:
            rep.reasons.append("the working tree contains no changes")
        now = _hash_tests(ws.root)
        changed_tests = [k for k, h in base.test_hashes.items() if now.get(k) != h]
        if changed_tests:
            rep.reasons.append(f"test files changed or were removed: {changed_tests[:5]}")
        if rep.reasons:
            return
        # 2) build
        if self.spec.build_command:
            r = self._run(ws, self.spec.build_command)
            rep.build_ok = r.exit_code == 0
            if not rep.build_ok:
                detail = "timed out" if r.timed_out else (r.stderr_tail or r.stdout_tail).strip()[-400:]
                rep.reasons.append(f"build failed after the patch: {detail}")
                return
        # 3) the original failure must be gone, in every run
        fixed: list[bool] = []
        for _ in range(2):
            flags, probes, err = self._repro_once(ws)
            if err:
                rep.reasons.append(f"could not run the reproduction after the patch: {err}")
                return
            fixed.append(all(flags))
            rep.probes_after = probes or rep.probes_after
        rep.original_failure_fixed = all(fixed)
        if not rep.original_failure_fixed:
            bad = [f"{p.path} -> {p.status} ({p.detail})" for p in rep.probes_after if not p.ok]
            rep.reasons.append(
                "the original failure still reproduces after the patch"
                + (f" (still failing: {bad[:3]})" if bad else f" ({sum(fixed)}/2 runs passed)")
            )
            return
        hollow = [p.path for p in rep.probes_after if p.hollow]
        if hollow:  # "fixed" by answering with nothing: the check asked only for a status, so an empty answer proves nothing
            rep.reasons.append(
                "the failing request now answers with an empty or placeholder body ("
                + ", ".join(hollow[:3])
                + "): that hides the failure instead of fixing it. Return the real content. If an empty answer is genuinely correct for this endpoint, the operator must say so with allow_empty=true (or give the reproduction an expect_status / body_contains)."
            )
            return
        if (
            self.spec.repro_ui
        ):  # a UI patch must not introduce NEW measurable defects (e.g. by clipping the symptom away)
            new = sorted(
                {k for pv, keys in self.ui_keys_last.items() for k in keys - base.ui_keys.get(pv, set())}
            )
            if new:
                rep.regression_ok = False
                rep.reasons.append(
                    "regression: the patch introduced new measurable UI defect(s): " + ", ".join(new[:4])
                )
                return
        if self.spec.repro_sec:  # a security patch must not introduce NEW weakness observations (e.g. a fixed header but a new CORS wildcard)
            new_sec = sorted(
                {k for pv, keys in self.sec_keys_last.items() for k in keys - base.sec_keys.get(pv, set())}
            )
            if new_sec:
                rep.regression_ok = False
                rep.reasons.append(
                    "regression: the patch introduced new security weakness observation(s): "
                    + ", ".join(new_sec[:4])
                )
                return
        if (
            self.spec.repro_perf
        ):  # an optimization must not push another metric into the "poor" band or make the page heavy
            new_perf = sorted(
                {k for pv, keys in self.perf_keys_last.items() for k in keys - base.perf_keys.get(pv, set())}
            )
            if new_perf:
                rep.regression_ok = False
                rep.reasons.append(
                    "regression: the patch made other performance measurements worse: "
                    + ", ".join(new_perf[:4])
                )
                return
        # 4) existing tests + regression probes
        rep.patched_tests, tr = self._tests(ws)
        if tr is not None and tr.timed_out:
            rep.reasons.append("existing tests timed out after the patch")
            return
        bt, pt = base.tests, rep.patched_tests
        if pt is not None and bt is not None:
            bf, pf = bt.failed or 0, pt.failed or 0
            if pt.exit_code != 0 and (bt.exit_code == 0 or pf > bf):
                rep.reasons.append(
                    f"regression: existing tests fail after the patch (failed {pf}, baseline {bf})"
                )
            if bt.passed is not None and pt.passed is not None and pt.passed < bt.passed:
                rep.reasons.append(
                    f"fewer passing tests than baseline ({pt.passed} < {bt.passed}): tests removed or broken"
                )
        reg_checks = [c for c in self.spec.regression_http if c.path in set(base.regression_ok_paths)]
        probes, err = self._with_app(ws, reg_checks)
        if err:
            rep.reasons.append(f"regression probes could not run: {err}")
            return
        broken = [p for p in probes if not p.ok]
        rep.regression_ok = not broken and not any("regression" in r for r in rep.reasons)
        if broken:
            rep.reasons.append(
                "regression: endpoints that worked before now fail: "
                + ", ".join(f"{p.path} -> {p.status}" for p in broken[:4])
            )
