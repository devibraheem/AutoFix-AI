"""SSRF guard of the Safe Scan.

Safe Scan inspects ANY public URL, so unlike the Deep scan it has no allow-list of hosts. What replaces the allow-list is a strict
"public internet only" rule that is applied to the URL AND to every redirect hop:

* scheme http/https, no embedded credentials, URL length limit, only the usual web ports;
* EVERY address the host resolves to must be a public one (loopback, private, link-local incl. 169.254.169.254, CGNAT, multicast, reserved,
  unspecified and IPv4-mapped/6to4/NAT64 forms of those are refused; decimal/hex spellings are handled because the check runs on resolver output).

The caller connects to the address that was checked (see fetch.py), so a DNS answer that changes between "check" and "connect" cannot redirect
the request to an internal address. Production must still isolate the worker at network level (egress rules): this is defence in depth, not the only layer.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from app.security.target_guard import Resolver, TargetNotAllowed, _parse, is_public_ip, system_resolver

WEB_PORTS = frozenset({80, 443, 8080, 8443})
MAX_URL_LENGTH = 2048


@dataclass(frozen=True)
class PublicPolicy:
    allowed_ports: frozenset[int] = WEB_PORTS
    resolver: Resolver = field(default=system_resolver, compare=False)
    # Overridable ONLY by tests (a policy object is never built from request data); the API always uses the default.
    is_public: Callable[[str], bool] = field(default=is_public_ip, compare=False)


@dataclass(frozen=True)
class PublicTarget:
    url: str
    scheme: str
    host: str
    port: int
    ips: tuple[str, ...]

    @property
    def default_port(self) -> bool:
        return (self.scheme == "http" and self.port == 80) or (self.scheme == "https" and self.port == 443)

    @property
    def origin(self) -> str:
        return f"{self.scheme}://{self.host}" + ("" if self.default_port else f":{self.port}")


def normalize(url: str) -> str:
    """Adds https:// to a bare host ("example.com") so users can paste what they see in the address bar."""
    u = url.strip()
    if u and "://" not in u:
        u = "https://" + u
    return u


def check_public_url(url: str, policy: PublicPolicy | None = None) -> PublicTarget:
    policy = policy or PublicPolicy()
    if len(url) > MAX_URL_LENGTH:
        raise TargetNotAllowed("URL is too long", kind="invalid")
    scheme, host, port = _parse(url)
    if port not in policy.allowed_ports:
        raise TargetNotAllowed(
            f"port {port} is not permitted (allowed: {', '.join(str(p) for p in sorted(policy.allowed_ports))})"
        )
    try:
        ips = policy.resolver(host, port)
    except (OSError, UnicodeError) as exc:
        raise TargetNotAllowed(f"DNS resolution failed for '{host}'") from exc
    if not ips:
        raise TargetNotAllowed(f"'{host}' did not resolve to any address")
    bad = [ip for ip in ips if not policy.is_public(ip)]
    if bad:
        raise TargetNotAllowed(
            f"'{host}' resolves to a non-public address ({bad[0]}); only public internet hosts can be inspected"
        )
    return PublicTarget(url=url, scheme=scheme, host=host, port=port, ips=tuple(ips))
