"""Re-measure one UI check against an app running in the verification sandbox (used by A7 to verify UI fixes).

The target is OUR OWN sandboxed app on 127.0.0.1:<port>; the policy therefore allows exactly that loopback port, not
the general dev allowlist. Works with the process sandbox only (a Docker container with --network none has no port
reachable from the host)."""

from __future__ import annotations

import asyncio
import tempfile
from collections.abc import Callable

from app.evidence.redaction import Redactor
from app.evidence.store import EvidenceStore
from app.hci.browser import HciBrowser
from app.repair.models import ProbeResult, UiCheck
from app.security.target_guard import TargetPolicy, acheck_url

PAGE_LEVEL = {
    "layout.horizontal_scroll",
    "responsive.nav_unreachable",
    "nav.page_title",
    "typography.font_families",
}


def _matches(defect, selectors: list[str]) -> bool:  # noqa: ANN001
    if not selectors:
        return True
    names = {defect.selector}
    for e in defect.elements:
        for k in ("selector",):
            if k in e:
                names.add(e[k])
        for side in ("a", "b"):
            if side in e:
                names.add(e[side]["selector"])
    return any(s == n or s in n for s in selectors for n in names)


async def _measure(port: int, check: UiCheck) -> tuple[ProbeResult, set[str]]:
    policy = TargetPolicy(dev_local_targets=frozenset({f"127.0.0.1:{port}"}), allow_dev_local=True)
    url = f"http://127.0.0.1:{port}{check.path}"
    target = await acheck_url(url, policy)
    vps = ["desktop", check.viewport] if check.viewport != "desktop" else ["desktop"]
    with tempfile.TemporaryDirectory(prefix="autofix-remeasure-") as tmp:
        async with HciBrowser(
            scan_id="remeasure", target=target, policy=policy, store=EvidenceStore(tmp), redactor=Redactor()
        ) as br:
            pm = await br.measure(url, vps, capture=False)
    vr = pm.viewports[check.viewport]
    if not vr.ok:
        raise RuntimeError(f"UI re-measurement failed at {check.viewport}: {vr.error}")
    present = [
        d
        for d in vr.defects_stable
        if d.check_id == check.check_id and (check.check_id in PAGE_LEVEL or _matches(d, check.selectors))
    ]
    label = f"ui:{check.check_id}@{check.viewport}{check.path}"
    # every stable measurable defect on this page/viewport: lets the verifier detect NEW defects introduced by a patch
    keys = {
        f"{d.check_id}|{d.selector}" for d in vr.defects_stable if d.classification == "measurable_defect"
    }
    if present:
        return ProbeResult(
            path=label, status=None, ok=False, detail=f"still present: {present[0].title}"[:200]
        ), keys
    return ProbeResult(
        path=label, status=200, ok=True, detail="defect not present in two consecutive measurements"
    ), keys


def make_ui_measure() -> Callable[[int, UiCheck], tuple[ProbeResult, set[str]]]:
    def measure(port: int, check: UiCheck) -> tuple[ProbeResult, set[str]]:
        return asyncio.run(_measure(port, check))  # called from a worker thread (no running loop)

    return measure
