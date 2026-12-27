"""Scope-restricted egress for the security scan.

Both ZAP (as its upstream/outgoing proxy) and A3's own HTTP client talk to the target ONLY through `ScopedEgressProxy`, a subclass
of the Phase 1 policy proxy that additionally refuses every host outside the approved scan scope. The base class keeps enforcing
the SSRF rules on every connection (public addresses only, cloud-metadata/private ranges blocked, resolved IP pinning, port allowlist).
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx

from app.security.egress_proxy import EgressProxy
from app.security.target_guard import TargetNotAllowed, TargetPolicy

USER_AGENT = "AutoFix-SecurityScan/0.1 (authorized passive assessment; GET/HEAD only)"


def scope_allows(scope: frozenset[str] | set[str], host: str, port: int) -> bool:
    """Scope entries are `host:port` (exactly that origin port) or a bare `host` (its default web ports 80/443 only)."""
    host = host.strip("[]").lower()
    return f"{host}:{port}" in scope or (host in scope and port in (80, 443))


class ScopedEgressProxy(EgressProxy):
    def __init__(self, policy: TargetPolicy, scope: frozenset[str] | set[str], on_block=None) -> None:  # noqa: ANN001
        super().__init__(policy, on_block)
        self.scope = frozenset(h.lower() for h in scope)

    async def _authorize(self, host: str, port: int) -> str:
        h = host.strip("[]").lower()
        if not scope_allows(self.scope, h, port):
            raise TargetNotAllowed(f"'{h}:{port}' is outside the approved scan scope")
        return await super()._authorize(host, port)


@asynccontextmanager
async def scoped_client(
    policy: TargetPolicy,
    scope_hosts: set[str] | frozenset[str],
    blocked: list[dict],
    *,
    timeout: float = 15.0,
) -> AsyncIterator[tuple[httpx.AsyncClient, ScopedEgressProxy]]:
    """An httpx client whose every connection goes through a ScopedEgressProxy. Certificates are NOT verified here on purpose:
    the client observes configuration; the TLS trust state is assessed separately by transport.py."""
    proxy = ScopedEgressProxy(policy, scope_hosts, on_block=blocked.append)
    port = await proxy.start()
    client = httpx.AsyncClient(
        proxy=f"http://127.0.0.1:{port}",
        trust_env=False,
        verify=False,
        follow_redirects=False,
        timeout=timeout,
        headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"},
    )
    try:
        yield client, proxy
    finally:
        await client.aclose()
        await proxy.stop()
