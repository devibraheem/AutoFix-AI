"""Verification of Supabase access tokens on the backend. The token is checked locally (signature via the project's JWKS, issuer, audience, expiry):
no service-role credential is involved and nothing is trusted from the client except the signed token."""

from __future__ import annotations

import threading
from dataclasses import dataclass

import jwt
from fastapi import Depends, Header, HTTPException
from jwt import PyJWKClient

from app.config.settings import Settings, get_settings

_clients: dict[str, PyJWKClient] = {}
_lock = threading.Lock()


@dataclass(frozen=True)
class AuthUser:
    id: str
    email: str
    token: str  # kept to run user-scoped (RLS-enforced) database reads


def _jwks(settings: Settings) -> PyJWKClient:
    url = settings.supabase_url.rstrip("/") + "/auth/v1/.well-known/jwks.json"
    with _lock:
        if url not in _clients:
            _clients[url] = PyJWKClient(url, cache_keys=True, lifespan=600, timeout=10)
        return _clients[url]


def verify_token(token: str, settings: Settings) -> AuthUser:
    if not settings.supabase_url:
        raise HTTPException(status_code=503, detail="authentication is not configured (SUPABASE_URL)")
    issuer = settings.supabase_url.rstrip("/") + "/auth/v1"
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg", "").startswith("HS"):
            if not settings.supabase_jwt_secret:
                raise jwt.InvalidTokenError("HS256 token but no JWT secret configured")
            key: object = settings.supabase_jwt_secret
            algs = ["HS256"]
        else:
            key = _jwks(settings).get_signing_key_from_jwt(token).key
            algs = ["ES256", "RS256"]
        claims = jwt.decode(
            token,
            key,  # type: ignore[arg-type]
            algorithms=algs,
            audience="authenticated",
            issuer=issuer,
            options={"require": ["exp", "sub", "iss", "aud"]},
        )  # type: ignore[arg-type]
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=401, detail=f"invalid or expired token ({type(exc).__name__})"
        ) from exc
    except jwt.exceptions.PyJWKClientError as exc:  # pragma: no cover - JWKS unreachable
        raise HTTPException(status_code=503, detail="could not fetch the signing keys") from exc
    return AuthUser(id=str(claims["sub"]), email=str(claims.get("email", "")), token=token)


def current_user(
    authorization: str | None = Header(default=None), settings: Settings = Depends(get_settings)
) -> AuthUser:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="missing bearer token")
    return verify_token(authorization[7:].strip(), settings)
