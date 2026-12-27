"""Apply supabase/migrations/*.sql to the linked project via the Supabase Management API.

Reads SUPABASE_ACCESS_TOKEN and SUPABASE_PROJECT_REF from ../.env or the environment.
Tracks applied files in public._migrations so reruns are idempotent.
Usage: python scripts/apply_migrations.py [--dry-run]
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]


def load_env() -> None:
    env = ROOT / ".env"
    if env.exists():
        for line in env.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                os.environ[k.strip()] = v.strip()  # project .env wins over stale shell vars


def query(token: str, ref: str, sql: str):
    r = httpx.post(
        f"https://api.supabase.com/v1/projects/{ref}/database/query",
        headers={"Authorization": f"Bearer {token}"},
        json={"query": sql},
        timeout=60,
    )
    if r.status_code >= 300:
        raise SystemExit(f"SQL failed ({r.status_code}): {r.text[:500]}")
    return r.json()


def main() -> None:
    load_env()
    token, ref = os.environ.get("SUPABASE_ACCESS_TOKEN"), os.environ.get("SUPABASE_PROJECT_REF")
    if not token or not ref:
        raise SystemExit("BLOCKED: SUPABASE_ACCESS_TOKEN / SUPABASE_PROJECT_REF not set")
    files = sorted((ROOT / "supabase" / "migrations").glob("*.sql"))
    if "--dry-run" in sys.argv:
        print("would apply:", [f.name for f in files])
        return
    query(token, ref, "create table if not exists public._migrations (name text primary key, applied_at timestamptz default now())")
    done = {r["name"] for r in query(token, ref, "select name from public._migrations")}
    for f in files:
        if f.name in done:
            print("skip", f.name)
            continue
        # Run migration + bookkeeping in a single request (one transaction).
        query(token, ref, f.read_text(encoding="utf-8") + f"\ninsert into public._migrations(name) values ('{f.name}');")
        print("applied", f.name)


if __name__ == "__main__":
    main()
