"""Supabase access from the backend over HTTPS (PostgREST + Storage). Two credentials, used differently:
* the USER's access token for every user-facing read: Row Level Security then enforces ownership in the database itself;
* the SERVICE ROLE key only for system writes (scan progress, findings, evidence, reports) after the backend checked ownership. It never leaves the backend."""

from __future__ import annotations

import re
from typing import Any

import httpx

from app.config.settings import Settings

_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


class SupabaseError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"supabase {status}: {message[:300]}")
        self.status, self.message = status, message


def is_uuid(v: str) -> bool:
    return bool(_UUID.match(v or ""))


def eq(v: Any) -> str:
    return f"eq.{v}"


class Supa:
    def __init__(self, settings: Settings, transport: httpx.BaseTransport | None = None) -> None:
        self.base = settings.supabase_url.rstrip("/")
        self.anon, self.service = settings.supabase_anon_key, settings.supabase_service_role_key
        self.http = httpx.Client(timeout=30, transport=transport)

    def _h(self, token: str | None, extra: dict[str, str] | None = None) -> dict[str, str]:
        key = self.service if token is None else self.anon
        return {"apikey": key, "Authorization": f"Bearer {token or self.service}", **(extra or {})}

    def _check(self, r: httpx.Response) -> httpx.Response:
        if r.status_code >= 400:
            raise SupabaseError(r.status_code, r.text)
        return r

    # ---- PostgREST (token=None -> service role, token=<jwt> -> RLS as that user)
    def select(
        self,
        table: str,
        filters: dict[str, str] | None = None,
        *,
        columns: str = "*",
        order: str | None = None,
        limit: int | None = None,
        token: str | None = None,
    ) -> list[dict[str, Any]]:
        params: dict[str, str] = {"select": columns, **(filters or {})}
        if order:
            params["order"] = order
        if limit:
            params["limit"] = str(limit)
        return list(
            self._check(
                self.http.get(f"{self.base}/rest/v1/{table}", params=params, headers=self._h(token))
            ).json()
        )

    def insert(
        self,
        table: str,
        rows: dict[str, Any] | list[dict[str, Any]],
        *,
        token: str | None = None,
        upsert: str | None = None,
    ) -> list[dict[str, Any]]:
        h = self._h(
            token, {"Prefer": "return=representation" + (",resolution=merge-duplicates" if upsert else "")}
        )
        params = {"on_conflict": upsert} if upsert else None
        return list(
            self._check(
                self.http.post(f"{self.base}/rest/v1/{table}", json=rows, headers=h, params=params)
            ).json()
        )

    def update(
        self, table: str, filters: dict[str, str], patch: dict[str, Any], *, token: str | None = None
    ) -> list[dict[str, Any]]:
        return list(
            self._check(
                self.http.patch(
                    f"{self.base}/rest/v1/{table}",
                    params=filters,
                    json=patch,
                    headers=self._h(token, {"Prefer": "return=representation"}),
                )
            ).json()
        )

    def delete(
        self, table: str, filters: dict[str, str], *, token: str | None = None
    ) -> list[dict[str, Any]]:
        return list(
            self._check(
                self.http.delete(
                    f"{self.base}/rest/v1/{table}",
                    params=filters,
                    headers=self._h(token, {"Prefer": "return=representation"}),
                )
            ).json()
        )

    # ---- Storage (private buckets; service role writes, short-lived signed URLs read)
    def upload(
        self, bucket: str, path: str, data: bytes, content_type: str = "application/octet-stream"
    ) -> None:
        self._check(
            self.http.post(
                f"{self.base}/storage/v1/object/{bucket}/{path}",
                content=data,
                headers=self._h(None, {"Content-Type": content_type, "x-upsert": "true"}),
            )
        )

    def signed_url(self, bucket: str, path: str, ttl: int) -> str:
        r = self._check(
            self.http.post(
                f"{self.base}/storage/v1/object/sign/{bucket}/{path}",
                json={"expiresIn": ttl},
                headers=self._h(None),
            )
        )
        return self.base + "/storage/v1" + str(r.json()["signedURL"])

    def remove(self, bucket: str, paths: list[str]) -> None:
        if paths:
            self._check(
                self.http.request(
                    "DELETE",
                    f"{self.base}/storage/v1/object/{bucket}",
                    json={"prefixes": paths},
                    headers=self._h(None),
                )
            )

    def list_prefix(self, bucket: str, prefix: str) -> list[str]:
        r = self._check(
            self.http.post(
                f"{self.base}/storage/v1/object/list/{bucket}",
                json={"prefix": prefix, "limit": 1000},
                headers=self._h(None),
            )
        )
        return [f"{prefix}/{o['name']}" for o in r.json() if o.get("name")]

    # ---- Auth admin (tests / operator tooling only)
    def admin_create_user(self, email: str, password: str) -> str:
        r = self._check(
            self.http.post(
                f"{self.base}/auth/v1/admin/users",
                json={"email": email, "password": password, "email_confirm": True},
                headers=self._h(None),
            )
        )
        return str(r.json()["id"])

    def admin_delete_user(self, user_id: str) -> None:
        self.http.delete(f"{self.base}/auth/v1/admin/users/{user_id}", headers=self._h(None))

    def sign_in(self, email: str, password: str) -> str:
        r = self._check(
            self.http.post(
                f"{self.base}/auth/v1/token",
                params={"grant_type": "password"},
                json={"email": email, "password": password},
                headers={"apikey": self.anon},
            )
        )
        return str(r.json()["access_token"])
