"""Authorization gate for security scans. No scan starts unless ALL of these hold:

1. the caller attests that they are authorized (as for every other agent);
2. the target passes the Phase 1 target policy (operator allow-list, public addresses only; loopback only in development);
3. authorization EVIDENCE is supplied and checks out:
   * verified_ownership: the site itself serves the token A3 issued for that host at /.well-known/autofix-security.txt;
   * documented_authorization: reference + approver + exact host names (+ optional expiry) covering the target. A3 records it
     but cannot verify the document; the host must therefore also be in the operator's allow-list (rule 2).
4. every extra host in the approved scope is also allowed by the operator's policy.

The result is the exact set of host names the scan may contact (`scope_hosts`); everything else is blocked by ScopedEgressProxy.
"""

from __future__ import annotations

import hashlib
import hmac
from datetime import UTC, datetime
from typing import Any

from app.appsec.egress import scoped_client
from app.appsec.models import SecurityRequest
from app.security.target_guard import CheckedTarget, TargetNotAllowed, TargetPolicy, acheck_url

OWNERSHIP_PATH = "/.well-known/autofix-security.txt"


class ScanNotAuthorized(Exception):
    def __init__(self, reason: str, kind: str = "forbidden") -> None:
        super().__init__(reason)
        self.reason, self.kind = reason, kind  # kind: "invalid" | "forbidden"


def ownership_token(host: str, secret: str) -> str:
    return hmac.new(
        secret.encode(), f"autofix-ownership:{host.lower()}".encode(), hashlib.sha256
    ).hexdigest()[:32]


def ownership_challenge(host: str, secret: str) -> dict[str, str]:
    tok = ownership_token(host, secret)
    return {
        "host": host.lower(),
        "path": OWNERSHIP_PATH,
        "content": f"autofix-security-verification={tok}",
        "token": tok,
    }


def _policy_allows_host(policy: TargetPolicy, host: str) -> bool:
    if policy.host_authorized(host):
        return True
    return policy.allow_dev_local and any(e.rsplit(":", 1)[0] == host for e in policy.dev_local_targets)


async def authorize_scan(
    req: SecurityRequest, policy: TargetPolicy, secret: str
) -> tuple[CheckedTarget, dict[str, Any]]:
    if not req.attestation:
        raise ScanNotAuthorized(
            "attestation must be true: you must be authorized to test this target", "invalid"
        )
    try:
        target = await acheck_url(req.target_url, policy)
    except TargetNotAllowed as exc:
        raise ScanNotAuthorized(f"target not allowed: {exc.reason}", exc.kind) from exc
    auth = req.authorization
    if auth is None:
        raise ScanNotAuthorized(
            "authorization evidence required: provide verified website ownership or a documented testing authorization",
            "invalid",
        )
    scope: set[str] = {target.host}
    decision: dict[str, Any] = {
        "basis": auth.basis,
        "target_origin": target.origin,
        "dev_local_target": target.dev_local,
    }
    if auth.basis == "documented_authorization":
        if auth.valid_until is not None:
            until = auth.valid_until if auth.valid_until.tzinfo else auth.valid_until.replace(tzinfo=UTC)
            if until <= datetime.now(UTC):
                raise ScanNotAuthorized("the documented authorization has expired")
        if target.host not in auth.scope_domains:
            raise ScanNotAuthorized(
                f"the documented authorization does not list the target host '{target.host}'"
            )
        for h in auth.scope_domains:
            if not _policy_allows_host(policy, h):
                raise ScanNotAuthorized(f"scope domain '{h}' is not in the operator's authorized host list")
        scope |= set(auth.scope_domains)
        decision.update(
            reference=auth.reference,
            authorized_by=auth.authorized_by,
            ownership_verified=False,
            note="documented authorization is recorded, not verified; the operator allow-list is the technical control",
        )
    else:
        expected = ownership_challenge(target.host, secret)["content"]
        blocked: list[dict] = []
        try:
            async with scoped_client(policy, {f"{target.host}:{target.port}"}, blocked, timeout=10.0) as (
                client,
                _proxy,
            ):
                r = await client.get(f"{target.origin}{OWNERSHIP_PATH}")
            body = r.text[:2000] if r.status_code == 200 else ""
        except Exception as exc:  # noqa: BLE001 - becomes a refusal with a reason, never a pass
            raise ScanNotAuthorized(
                f"ownership verification could not fetch {OWNERSHIP_PATH}: {type(exc).__name__}"
            ) from exc
        if expected not in body:
            raise ScanNotAuthorized(
                f"ownership not verified: {target.origin}{OWNERSHIP_PATH} must contain '{expected}' (request a challenge first)"
            )
        decision.update(ownership_verified=True, reference=auth.reference or "well-known file token")
    decision["scope_hosts"] = sorted(scope)
    decision["verified_at"] = datetime.now(UTC).isoformat()
    return target, decision
