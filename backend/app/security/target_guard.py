"""Target authorization and SSRF protection.

Rules (all must pass):
1. scheme is http/https, no embedded credentials (user:pass@host).
2. host is explicitly authorized (AUTHORIZED_TARGET_HOSTS) or is an exact host:port in the
   development-only local allowlist (DEV_LOCAL_TARGETS, honored only when APP_ENV=development).
3. port is in the permitted set (production hosts) - arbitrary ports are not scanned.
4. EVERY IP the host resolves to is public. Loopback, private (RFC1918), link-local
   (incl. cloud metadata 169.254.169.254), CGNAT, multicast, reserved, unspecified and
   IPv4-mapped/6to4/NAT64 forms of those are refused. Decimal/hex IP spellings are handled
   because the check runs on resolver output, not on the text of the URL.

Limitations (documented in docs/security-network-isolation.md): the browser performs its own DNS
lookup, so a DNS-rebinding race between our check and Chromium's lookup is narrowed (per-request
re-check) but not eliminated; production must additionally isolate the scanner at network level.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import urlsplit

Resolver = Callable[[str, int], list[str]]

DEFAULT_ALLOWED_PORTS = frozenset({80, 443, 8080, 8443})
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_EXTRA_BLOCKED = (ipaddress.ip_network("169.254.0.0/16"), ipaddress.ip_network("192.0.0.0/24"))


class TargetNotAllowed(Exception):
    """Raised when a URL fails authorization or SSRF checks. `reason` is safe to show users."""

    def __init__(self, reason: str, kind: str = "forbidden") -> None:
        super().__init__(reason)
        self.reason = reason
        self.kind = kind  # "invalid" (malformed input) or "forbidden" (policy)


def system_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return sorted({str(i[4][0]).split("%")[0] for i in infos})


IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def _unwrap(ip: IPAddress) -> IPAddress:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            return ip.ipv4_mapped
        if ip.sixtofour:
            return ip.sixtofour
        # NAT64 64:ff9b::/96
        if ip in ipaddress.ip_network("64:ff9b::/96"):
            return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip


def is_public_ip(raw: str) -> bool:
    try:
        ip = _unwrap(ipaddress.ip_address(raw))
    except ValueError:
        return False
    if not ip.is_global:
        return False
    if ip.is_multicast or ip.is_reserved or ip.is_unspecified or ip.is_loopback or ip.is_link_local:
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in _CGNAT or any(ip in n for n in _EXTRA_BLOCKED):
            return False
    return True


@dataclass(frozen=True)
class TargetPolicy:
    authorized_hosts: frozenset[str] = frozenset()
    dev_local_targets: frozenset[str] = frozenset()  # "host:port"
    allow_dev_local: bool = False
    allowed_ports: frozenset[int] = DEFAULT_ALLOWED_PORTS
    resolver: Resolver = field(default=system_resolver, compare=False)

    @classmethod
    def from_settings(cls, settings) -> TargetPolicy:  # noqa: ANN001
        dev = frozenset(
            t.strip().lower() for t in getattr(settings, "dev_local_targets", "").split(",") if t.strip()
        )
        return cls(
            authorized_hosts=frozenset(h.lower() for h in settings.authorized_hosts),
            dev_local_targets=dev,
            allow_dev_local=settings.app_env == "development",
        )

    def host_authorized(self, host: str) -> bool:
        host = host.lower()
        for entry in self.authorized_hosts:
            if entry == "*":  # operator decision: any host; the public-address, port and scheme checks below still apply
                return True
            if entry.startswith("*."):
                if host.endswith(entry[1:]) and host != entry[2:]:
                    return True
            elif host == entry:
                return True
        return False

    def is_dev_local(self, host: str, port: int) -> bool:
        return self.allow_dev_local and f"{host.lower()}:{port}" in self.dev_local_targets


@dataclass(frozen=True)
class CheckedTarget:
    url: str
    host: str
    port: int
    origin: str
    ips: tuple[str, ...]
    dev_local: bool


def _parse(url: str) -> tuple[str, str, int]:
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError as exc:
        raise TargetNotAllowed("invalid URL", kind="invalid") from exc
    if parts.scheme not in ("http", "https"):
        raise TargetNotAllowed("only http and https URLs are allowed", kind="invalid")
    if parts.username or parts.password:
        raise TargetNotAllowed("URLs with embedded credentials are not allowed", kind="invalid")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise TargetNotAllowed("URL has no host", kind="invalid")
    return parts.scheme, host, port or (443 if parts.scheme == "https" else 80)


def check_url(url: str, policy: TargetPolicy) -> CheckedTarget:
    """Validate that `url` may be scanned. Raises TargetNotAllowed otherwise (blocking I/O: DNS)."""
    scheme, host, port = _parse(url)
    dev_local = policy.is_dev_local(host, port)
    if not dev_local:
        if not policy.host_authorized(host):
            raise TargetNotAllowed(f"host '{host}' is not in the authorized target list")
        if port not in policy.allowed_ports:
            raise TargetNotAllowed(f"port {port} is not permitted")
    try:
        ips = policy.resolver(host, port)
    except (OSError, UnicodeError) as exc:
        raise TargetNotAllowed(f"DNS resolution failed for '{host}'") from exc
    if not ips:
        raise TargetNotAllowed(f"'{host}' did not resolve to any address")
    if not dev_local:
        bad = [ip for ip in ips if not is_public_ip(ip)]
        if bad:
            raise TargetNotAllowed(f"'{host}' resolves to a non-public address ({bad[0]}); blocked")
    else:
        # Dev allowlist only ever permits loopback; anything else means the entry is mis-configured.
        if any(not ipaddress.ip_address(ip).is_loopback for ip in ips):
            raise TargetNotAllowed("dev local target must resolve to loopback only")
    default = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    origin = f"{scheme}://{host}" + ("" if default else f":{port}")
    return CheckedTarget(url=url, host=host, port=port, origin=origin, ips=tuple(ips), dev_local=dev_local)


def check_subresource(url: str, policy: TargetPolicy, scope_origin: str) -> None:
    """Looser check for page subresources: same-origin always allowed (already vetted), any other
    host is allowed only if every resolved IP is public. Never permits private/metadata ranges."""
    scheme, host, port = _parse(url)
    default = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    origin = f"{scheme}://{host}" + ("" if default else f":{port}")
    if origin == scope_origin:
        return
    try:
        ips = policy.resolver(host, port)
    except (OSError, UnicodeError) as exc:
        raise TargetNotAllowed(f"DNS resolution failed for '{host}'") from exc
    if not ips or any(not is_public_ip(ip) for ip in ips):
        raise TargetNotAllowed(f"subresource host '{host}' is not public; blocked")


async def acheck_url(url: str, policy: TargetPolicy) -> CheckedTarget:
    return await asyncio.get_running_loop().run_in_executor(None, check_url, url, policy)


async def acheck_subresource(url: str, policy: TargetPolicy, scope_origin: str) -> None:
    await asyncio.get_running_loop().run_in_executor(None, check_subresource, url, policy, scope_origin)
