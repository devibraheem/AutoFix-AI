"""Re-measure one performance problem on an app running in the verification sandbox (used by A7 to verify optimization patches).

The target is OUR OWN sandboxed app on 127.0.0.1:<port>; the scope proxy allows exactly that loopback port. Real Lighthouse runs, the SAME configuration
(form factor, simulated throttling, headless Chrome behind the same kind of proxy) for the baseline and for the patched code, so the numbers are comparable.
Process sandbox only (a container without network access has no loopback port reachable from the host).
`runs` Lighthouse runs per call; the verifier itself repeats the whole check twice before and twice after the patch.
The returned key set lists every metric in the "poor" band (and heavy payload) so the verifier can detect NEW problems introduced by a patch.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

from app.appsec.egress import ScopedEgressProxy
from app.config.settings import Settings
from app.evidence.redaction import Redactor
from app.perf.catalog import METRICS, TOTAL_BYTES_CONVENTION
from app.perf.extract import extract_run
from app.perf.lighthouse import locate, reduce_report, run_lighthouse
from app.perf.stats import summarize
from app.repair.models import PerfCheck, ProbeResult
from app.security.target_guard import TargetPolicy


def _series(check: PerfCheck, runs: list[dict[str, Any]]) -> tuple[list[float], bool]:
    """(values, fixed?) for the audit condition. kind "metric": no audit condition (the metric condition decides)."""
    if check.kind == "metric":
        return [], True
    if check.kind == "audit_score":
        failing = [
            1.0
            if (o := r["opportunities"].get(check.audit_id)) is not None
            and o["score"] is not None
            and o["score"] < 1
            else 0.0
            for r in runs
        ]
        return failing, not any(failing)
    key = "savings_ms" if check.kind == "audit_savings_ms" else "savings_bytes"
    vals = [float(r["opportunities"].get(check.audit_id, {}).get(key, 0.0)) for r in runs]
    return vals, summarize(vals)["median"] <= check.target


async def _measure(settings: Settings, port: int, check: PerfCheck) -> tuple[ProbeResult, set[str]]:
    tool = locate(settings)
    policy = TargetPolicy(dev_local_targets=frozenset({f"127.0.0.1:{port}"}), allow_dev_local=True)
    proxy = ScopedEgressProxy(policy, {f"127.0.0.1:{port}"})
    eport = await proxy.start()
    redactor = Redactor()
    runs: list[dict[str, Any]] = []
    try:
        for _ in range(check.runs):
            raw = await run_lighthouse(
                tool,
                f"http://127.0.0.1:{port}{check.path}",
                form_factor=check.form_factor,
                proxy_port=eport,
                timeout=settings.perf_run_timeout_seconds,
            )
            runs.append(extract_run(reduce_report(raw), redactor))
    finally:
        await proxy.stop()
    vals, audit_ok = _series(check, runs)
    detail = (
        ""
        if check.kind == "metric"
        else f"{check.audit_id}: "
        + (
            f"failing in {int(sum(vals))}/{len(vals)} runs"
            if check.kind == "audit_score"
            else f"estimated savings runs {[round(v) for v in vals]} (target <= {check.target:g})"
        )
    )
    ok = audit_ok
    if check.metric:
        mv = [r["metrics"][check.metric]["value"] for r in runs if r["metrics"][check.metric]["available"]]
        if not mv:
            raise RuntimeError(f"{check.metric} was not measurable in any run: cannot verify")
        ms = summarize(mv)
        detail += (
            "; " if detail else ""
        ) + f"{check.metric} median {ms['median']:g} (runs {ms['values']}, target <= {check.metric_target:g})"
        ok = ok and check.metric_target is not None and ms["median"] <= check.metric_target
    keys: set[str] = set()
    for m, (_aid, _u, _good, poor, _s) in METRICS.items():
        vs = [r["metrics"][m]["value"] for r in runs if r["metrics"][m]["available"]]
        if vs and summarize(vs)["median"] > poor:
            keys.add(f"{m}:poor")
    tb = [
        float(r["resources"]["total_transfer_bytes"])
        for r in runs
        if r["resources"].get("total_transfer_bytes")
    ]
    if tb and summarize(tb)["median"] > TOTAL_BYTES_CONVENTION:
        keys.add("payload:heavy")
    label = f"perf:{check.audit_id}@{check.form_factor}{check.path}"
    return ProbeResult(
        path=label,
        status=200 if ok else None,
        ok=ok,
        detail=("fixed: " if ok else "still present: ") + detail[:360],
    ), keys


def make_perf_measure(settings: Settings) -> Callable[[int, PerfCheck], tuple[ProbeResult, set[str]]]:
    def measure(port: int, check: PerfCheck) -> tuple[ProbeResult, set[str]]:
        return asyncio.run(_measure(settings, port, check))  # called from a worker thread (no running loop)

    return measure
