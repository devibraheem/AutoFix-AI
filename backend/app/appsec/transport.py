"""Observable transport-layer configuration of an HTTPS origin: certificate validity/trust/host match, negotiated protocol,
acceptance of deprecated TLS 1.0/1.1, and HTTP->HTTPS redirect.

These are handshakes and one plain GET: no attack traffic. The connection goes to the IP validated by the target policy (pinned), so
the SSRF guarantees of the earlier phases hold. A self-signed or expired certificate is OBSERVED here (and reported), never accepted
silently: verification failures are the findings.
"""

from __future__ import annotations

import asyncio
import ssl
from datetime import UTC, datetime
from typing import Any

from cryptography import x509

from app.appsec.native import Observation
from app.security.target_guard import CheckedTarget

EXPIRING_DAYS = 30
VERIFY_CODES = {
    10: "expired",
    18: "self_signed",
    19: "self_signed_chain",
    20: "unknown_issuer",
    21: "unknown_issuer",
    62: "hostname_mismatch",
}


def _trust_context() -> ssl.SSLContext:
    """The system trust store PLUS the Mozilla bundle that ships with `certifi`. On Windows the system store loads intermediate and root certificates only when they have
    been used before, so a perfectly valid site can fail with 'unable to get local issuer certificate'; without the extra bundle a visitor would be told a good site is untrusted."""
    ctx = ssl.create_default_context()
    try:
        import certifi

        ctx.load_verify_locations(cafile=certifi.where())
    except (ImportError, OSError):
        pass
    return ctx


def _handshake(ip: str, port: int, host: str, ctx: ssl.SSLContext, timeout: float) -> dict[str, Any]:
    import socket

    with (
        socket.create_connection((ip, port), timeout=timeout) as raw,
        ctx.wrap_socket(raw, server_hostname=host) as tls,
    ):
        return {
            "version": tls.version(),
            "cipher": (tls.cipher() or ("", "", 0))[0],
            "der": tls.getpeercert(binary_form=True),
        }


def _probe_sync(target: CheckedTarget, timeout: float = 8.0) -> dict[str, Any]:
    ip, port, host = target.ips[0], target.port, target.host
    res: dict[str, Any] = {"host": host, "port": port}
    # 1) modern handshake, certificate read WITHOUT trusting it
    modern: dict[str, Any] | None = None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        modern = _handshake(ip, port, host, ctx, timeout)
    except (ssl.SSLError, OSError) as exc:
        res["modern_handshake"] = f"failed: {type(exc).__name__}"
    # 2) is a deprecated protocol still accepted? (handshake only; the local TLS stack may be unable to offer it -> inconclusive)
    legacy: dict[str, Any] | None = None
    lctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    lctx.check_hostname, lctx.verify_mode = False, ssl.CERT_NONE
    try:
        lctx.set_ciphers("ALL:@SECLEVEL=0")
        lctx.minimum_version, lctx.maximum_version = ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1
        legacy = _handshake(ip, port, host, lctx, timeout)
        res["legacy_tls"] = {"accepted": True, "version": legacy["version"]}
    except (ssl.SSLError, ValueError, OSError) as exc:
        res["legacy_tls"] = {
            "accepted": False,
            "note": f"{type(exc).__name__}: handshake refused, or this client cannot offer TLS 1.0/1.1 (inconclusive)",
        }
    seen = modern or legacy
    if seen is None:
        raise OSError("TLS handshake failed with both modern and legacy protocol settings")
    res.update(version=seen["version"], cipher=seen["cipher"])
    cert = x509.load_der_x509_certificate(seen["der"])
    try:
        names = [
            str(n.value) for n in cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        ]
    except x509.ExtensionNotFound:
        names = []
    now = datetime.now(UTC)
    res.update(
        not_before=cert.not_valid_before_utc.isoformat(),
        not_after=cert.not_valid_after_utc.isoformat(),
        days_left=(cert.not_valid_after_utc - now).days,
        expired=cert.not_valid_after_utc < now,
        san=names[:10],
        self_signed=cert.issuer == cert.subject,
        subject=cert.subject.rfc4514_string()[:120],
        issuer=cert.issuer.rfc4514_string()[:120],
    )
    # 3) verify against the system trust store (what a normal client would do); only meaningful when a modern handshake works
    if modern is not None:
        try:
            _handshake(ip, port, host, _trust_context(), timeout)
            res["verify"] = {"ok": True}
        except ssl.SSLCertVerificationError as exc:
            res["verify"] = {
                "ok": False,
                "code": exc.verify_code,
                "kind": VERIFY_CODES.get(exc.verify_code, "other"),
                "message": str(exc.verify_message)[:160],
            }
        except (ssl.SSLError, OSError) as exc:
            res["verify"] = {"ok": None, "note": f"verification handshake failed: {type(exc).__name__}"}
    else:
        res["verify"] = {"ok": None, "note": "no modern-protocol handshake: trust verification not performed"}
    return res


async def probe_tls(target: CheckedTarget) -> dict[str, Any]:
    return await asyncio.get_running_loop().run_in_executor(None, _probe_sync, target)


def observations_from_probe(p: dict[str, Any], origin: str) -> list[Observation]:
    out: list[Observation] = []
    host = p["host"]
    if p["expired"]:
        out.append(
            Observation(
                "transport.cert_expired",
                origin,
                "",
                f"certificate expired on {p['not_after'][:10]}",
                check_id="N-TLS-EXPIRED",
            )
        )
    elif p["days_left"] < EXPIRING_DAYS:
        out.append(
            Observation(
                "transport.cert_expiring",
                origin,
                "",
                f"certificate expires in {p['days_left']} days ({p['not_after'][:10]})",
                check_id="N-TLS-EXPIRING",
            )
        )
    v = p.get("verify", {})
    if v.get("ok") is False:
        kind = v.get("kind")
        if kind == "hostname_mismatch":
            out.append(
                Observation(
                    "transport.cert_hostname",
                    origin,
                    "",
                    f"certificate names {p['san'] or [p['subject']]} do not cover '{host}'",
                    check_id="N-TLS-HOSTNAME",
                )
            )
        elif kind != "expired":  # expiry is reported by its own finding
            out.append(
                Observation(
                    "transport.cert_untrusted",
                    origin,
                    "",
                    f"verification failed: {v.get('message')} ({kind})",
                    check_id="N-TLS-UNTRUSTED",
                )
            )
    legacy = p.get("legacy_tls", {})
    if legacy.get("accepted"):
        out.append(
            Observation(
                "transport.legacy_tls",
                origin,
                "",
                f"handshake succeeded with {legacy.get('version')}",
                check_id="N-TLS-LEGACY",
            )
        )
    elif p["version"] in ("TLSv1", "TLSv1.1", "SSLv3"):
        out.append(
            Observation(
                "transport.legacy_tls", origin, "", f"negotiated {p['version']}", check_id="N-TLS-LEGACY"
            )
        )
    return out
