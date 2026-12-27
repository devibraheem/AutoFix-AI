"""Read-only page fetch for the Safe Scan.

* GET only; no cookies are sent or kept, no forms are submitted, no JavaScript is executed (the HTML is only parsed as text later).
* Redirects are followed by hand (max 5): every hop goes through the public-internet guard and the request is sent to the IP address that
  passed the check (TLS still verifies the certificate against the real host name via the SNI/host-name override), so DNS rebinding cannot
  reach an internal address.
* The body is read in a stream and cut at a size limit (also bounds decompression bombs); the whole operation has a deadline.
* A certificate that does not verify is itself a finding; the page is then read once more WITHOUT verification (still a plain GET) so the
  other checks can run, and the result is marked `insecure_retry`.
"""

from __future__ import annotations

import socket
import ssl
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urljoin, urlsplit

import certifi
import httpx
from cryptography import x509
from cryptography.x509.oid import NameOID

from app.safescan.guard import PublicPolicy, PublicTarget, check_public_url
from app.security.target_guard import TargetNotAllowed

USER_AGENT = "AutoFix-SafeScan/1.0 (read-only inspection; single GET; no JavaScript)"
MAX_REDIRECTS = 5


def default_ssl_context() -> ssl.SSLContext:
    """Trust store = Mozilla's CA list (certifi), the same on every OS. The operating system store was NOT used: on the Windows development
    machine it lacked a current root and wrongly reported a valid site (example.com) as untrusted."""
    return ssl.create_default_context(cafile=certifi.where())


class Deadline:
    def __init__(self, seconds: float) -> None:
        self.end = time.monotonic() + seconds

    def left(self) -> float:
        return self.end - time.monotonic()

    def expired(self) -> bool:
        return self.left() <= 0.5

    def cap(self, seconds: float) -> float:
        return max(1.0, min(seconds, self.left()))


@dataclass
class Hop:
    url: str
    status: int | None
    location: str | None = None
    ip: str | None = None


@dataclass
class FetchResult:
    ok: bool = False
    error: str | None = None
    blocked: str | None = None  # a guard refusal (the URL or a redirect hop is not public)
    start_url: str = ""
    final_url: str = ""
    final_host: str = ""
    final_ip: str | None = None
    status: int | None = None
    headers: list[tuple[str, str]] = field(
        default_factory=list
    )  # lower-cased names, duplicates kept (Set-Cookie)
    cookies_set: list[str] = field(default_factory=list)  # Set-Cookie values of every hop
    body: bytes = b""
    truncated: bool = False
    transferred_bytes: int = 0
    ttfb_ms: float | None = None
    total_ms: float | None = None
    hops: list[Hop] = field(default_factory=list)
    insecure_retry: bool = False
    tls_verify_error: str | None = None

    def header(self, name: str) -> str | None:
        n = name.lower()
        for k, v in self.headers:
            if k == n:
                return v
        return None


def _host_header(t: PublicTarget) -> str:
    h = f"[{t.host}]" if ":" in t.host else t.host
    return h if t.default_port else f"{h}:{t.port}"


def _pinned_url(t: PublicTarget, ip: str, target_url: str) -> str:
    parts = urlsplit(target_url)
    ip_part = f"[{ip}]" if ":" in ip else ip
    netloc = ip_part if t.default_port else f"{ip_part}:{t.port}"
    path = parts.path or "/"
    return f"{t.scheme}://{netloc}{path}" + (f"?{parts.query}" if parts.query else "")


def _is_cert_error(exc: BaseException) -> bool:
    text = f"{exc!r} {exc}"
    return (
        "CERTIFICATE_VERIFY_FAILED" in text
        or "certificate" in text.lower()
        and "verify" in text.lower()
        or isinstance(exc.__cause__, ssl.SSLCertVerificationError)
    )


def _one_request(
    t: PublicTarget,
    ip: str,
    ctx: ssl.SSLContext | bool,
    timeout: float,
    max_bytes: int,
    want_body: bool = True,
) -> tuple[httpx.Headers, int, bytes, bool, int, float, float]:
    url = _pinned_url(t, ip, t.url)
    headers = {
        "Host": _host_header(t),
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5",
        "Accept-Encoding": "gzip, deflate",
    }
    t0 = time.perf_counter()
    with httpx.Client(
        verify=ctx, timeout=httpx.Timeout(timeout), follow_redirects=False, trust_env=False, headers={}
    ) as client:
        with client.stream("GET", url, headers=headers, extensions={"sni_hostname": t.host}) as r:
            ttfb = (time.perf_counter() - t0) * 1000
            body = b""
            truncated = False
            ctype = r.headers.get("content-type", "").lower()
            if want_body and (
                "html" in ctype or "xml" in ctype or "text/" in ctype or "javascript" in ctype or not ctype
            ):
                for chunk in r.iter_bytes():
                    body += chunk
                    if len(body) >= max_bytes:
                        body, truncated = body[:max_bytes], True
                        break
            total = (time.perf_counter() - t0) * 1000
            return r.headers, r.status_code, body, truncated, r.num_bytes_downloaded, ttfb, total


def fetch_page(
    start_url: str,
    policy: PublicPolicy | None = None,
    *,
    ssl_context: ssl.SSLContext | None = None,
    timeout: float = 10.0,
    max_bytes: int = 1_500_000,
    deadline: Deadline | None = None,
) -> FetchResult:
    policy = policy or PublicPolicy()
    deadline = deadline or Deadline(40.0)
    res = FetchResult(start_url=start_url)
    verify_ctx: ssl.SSLContext | bool = ssl_context or default_ssl_context()
    url = start_url
    for hop_no in range(MAX_REDIRECTS + 1):
        if deadline.expired():
            res.error = "time budget exhausted before the page could be read"
            return res
        try:
            t = check_public_url(url, policy)
        except TargetNotAllowed as exc:
            res.blocked = (
                exc.reason
                if hop_no == 0
                else f"a redirect pointed to a host that cannot be inspected: {exc.reason}"
            )
            res.error = res.blocked
            return res
        ip = t.ips[0]
        timeout_s = deadline.cap(timeout)
        try:
            try:
                hdrs, status, body, trunc, sent, ttfb, total = _one_request(
                    t, ip, verify_ctx, timeout_s, max_bytes
                )
            except (httpx.HTTPError, ssl.SSLError, OSError) as exc:
                if t.scheme == "https" and _is_cert_error(exc) and not res.insecure_retry:
                    res.tls_verify_error = (
                        getattr(exc.__cause__, "verify_message", None) or str(exc.__cause__ or exc)
                    )[:200]
                    res.insecure_retry = True
                    insecure = ssl.create_default_context()
                    insecure.check_hostname = False
                    insecure.verify_mode = ssl.CERT_NONE
                    verify_ctx = insecure
                    hdrs, status, body, trunc, sent, ttfb, total = _one_request(
                        t, ip, verify_ctx, deadline.cap(timeout), max_bytes
                    )
                else:
                    raise
        except httpx.TimeoutException:
            res.error = f"timed out after {timeout_s:.0f}s while reading {t.host}"
            return res
        except (httpx.HTTPError, ssl.SSLError, OSError) as exc:
            res.error = f"could not read {t.host}: {type(exc).__name__}: {str(exc)[:160]}"
            return res
        res.hops.append(Hop(url=url, status=status, location=hdrs.get("location"), ip=ip))
        res.cookies_set.extend(hdrs.get_list("set-cookie"))
        if status in (301, 302, 303, 307, 308) and hdrs.get("location"):
            if hop_no == MAX_REDIRECTS:
                res.error = f"more than {MAX_REDIRECTS} redirects"
                res.final_url, res.final_host, res.status = url, t.host, status
                return res
            url = urljoin(url, hdrs["location"])
            continue
        res.ok = True
        res.final_url, res.final_host, res.final_ip = url, t.host, ip
        res.status = status
        res.headers = [(k.lower(), v) for k, v in hdrs.multi_items()]
        res.body, res.truncated, res.transferred_bytes = body, trunc, sent
        res.ttfb_ms, res.total_ms = round(ttfb, 1), round(total, 1)
        return res
    return res


# ------------------------------------------------------------------------------------------------ TLS
def _name_attr(name: x509.Name, oid: x509.ObjectIdentifier) -> str | None:
    vals = name.get_attributes_for_oid(oid)
    return str(vals[0].value) if vals else None


def tls_probe(
    host: str, ip: str, port: int, *, ssl_context: ssl.SSLContext | None = None, timeout: float = 8.0
) -> dict[str, Any]:
    """Looks at the certificate the server presents. First with normal verification; if that fails the failure reason is recorded and the
    certificate is read once more without verification only to describe it (expiry, issuer, names)."""
    out: dict[str, Any] = {"verified": False, "verify_error": None, "protocol": None, "cipher": None}
    ctx = ssl_context or default_ssl_context()
    der: bytes | None = None
    for verify in (True, False):
        c = ctx
        if not verify:
            c = ssl.create_default_context()
            c.check_hostname = False
            c.verify_mode = ssl.CERT_NONE
        try:
            with (
                socket.create_connection((ip, port), timeout=timeout) as raw,
                c.wrap_socket(raw, server_hostname=host) as s,
            ):
                out["protocol"] = s.version()
                cipher = s.cipher()
                out["cipher"] = cipher[0] if cipher else None
                der = s.getpeercert(binary_form=True)
                out["verified"] = verify
            break
        except ssl.SSLCertVerificationError as exc:
            out["verify_error"] = (exc.verify_message or str(exc))[:200]
        except (ssl.SSLError, OSError) as exc:
            out["verify_error"] = f"{type(exc).__name__}: {str(exc)[:160]}"
            if verify and isinstance(exc, ssl.SSLError):
                continue
            break
    if der:
        cert = x509.load_der_x509_certificate(der)
        now = datetime.now(UTC)
        nb, na = cert.not_valid_before_utc, cert.not_valid_after_utc
        try:
            san = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            san = []
        out.update(
            subject_cn=_name_attr(cert.subject, NameOID.COMMON_NAME),
            issuer=_name_attr(cert.issuer, NameOID.ORGANIZATION_NAME)
            or _name_attr(cert.issuer, NameOID.COMMON_NAME),
            not_before=nb.isoformat(),
            not_after=na.isoformat(),
            days_left=int((na - now).total_seconds() / 86400),
            age_days=int((now - nb).total_seconds() / 86400),
            names=list(san)[:20],
            self_signed=cert.subject == cert.issuer,
        )
    return out
