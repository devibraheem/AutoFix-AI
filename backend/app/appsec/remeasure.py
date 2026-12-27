"""Re-observe one passive security weakness on an app running in the verification sandbox (used by A7 to verify security fixes).

The target is OUR OWN sandboxed app on 127.0.0.1:<port> (a loopback GET; no proxy, no external host). It uses the same `observe`
rule that confirmed the finding, so "fixed" means the same independent check no longer sees the weakness. The returned key set lists
EVERY weakness observation (supported, observable-on-HTTP types) on that page so A7 can detect weaknesses a patch introduces.
Process sandbox only (a container without network access has no loopback port reachable from the host).
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable

import httpx

from app.appsec.confirm import fetch_record, observe
from app.appsec.egress import USER_AGENT
from app.appsec.native import run_native_checks
from app.repair.models import ProbeResult, SecCheck

# weaknesses that can be re-observed on a plain-HTTP loopback app (Secure cookies / HSTS need HTTPS and are not verifiable here)
SEC_VERIFIABLE = frozenset(
    {
        "hdr.csp_missing",
        "hdr.csp_weak",
        "hdr.xfo_missing",
        "hdr.xcto_missing",
        "hdr.referrer_policy_missing",
        "hdr.permissions_policy_missing",
        "cookie.no_httponly",
        "cookie.no_samesite",
        "cookie.loose_scope",
        "disclosure.x_powered_by",
        "disclosure.server_version",
        "cors.wildcard",
    }
)


def _key(wtype: str, name: str) -> str:
    return f"{wtype}|{name.lower() if wtype.startswith('cookie.') else ''}"


async def _measure(port: int, check: SecCheck) -> tuple[ProbeResult, set[str]]:
    url = f"http://127.0.0.1:{port}{check.path}"
    async with httpx.AsyncClient(
        trust_env=False, timeout=10.0, follow_redirects=False, headers={"User-Agent": USER_AGENT}
    ) as client:
        rec = await fetch_record(client, url)
    if rec.status >= 400:
        raise RuntimeError(
            f"{check.path} answered {rec.status}: the weakness cannot be measured on an error page"
        )
    present, detail = observe(check.wtype, rec, check.name.lower())
    obs, _skipped = run_native_checks([rec], loopback_dev_target=True)
    keys = {_key(o.wtype, o.name) for o in obs if o.wtype in SEC_VERIFIABLE}
    label = f"sec:{check.wtype}{check.path}"
    if present:
        return ProbeResult(
            path=label, status=rec.status, ok=False, detail=f"still observed: {detail}"[:200]
        ), keys
    return ProbeResult(path=label, status=rec.status, ok=True, detail="weakness not observed"), keys


def make_sec_measure() -> Callable[[int, SecCheck], tuple[ProbeResult, set[str]]]:
    def measure(port: int, check: SecCheck) -> tuple[ProbeResult, set[str]]:
        return asyncio.run(_measure(port, check))  # called from a worker thread (no running loop)

    return measure
