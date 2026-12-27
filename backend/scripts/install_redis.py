"""Install a portable Redis 5.0.14.1 for Windows (tporadowski build) into <repo>/tools/redis (no admin rights, no service).

  python scripts/install_redis.py
The release publishes no checksum: the SHA-256 below was computed on the first download made for this project (trust on first use) and is
checked on every later run. Linux/macOS/production: use the distribution's redis-server or a managed Redis and set REDIS_URL instead.
"""

from __future__ import annotations

import hashlib
import sys
import zipfile
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]
URL = "https://github.com/tporadowski/redis/releases/download/v5.0.14.1/Redis-x64-5.0.14.1.zip"
SHA256 = "018ea18a35876383cbb5f4cd0258adfc87747cf9d619bce1cf73a2e36f720ccf"


def main() -> int:
    dl = ROOT / "tools" / "dl"
    dl.mkdir(parents=True, exist_ok=True)
    z = dl / "redis.zip"
    if not z.exists():
        with httpx.stream("GET", URL, follow_redirects=True, timeout=300) as r, z.open("wb") as fh:
            r.raise_for_status()
            for c in r.iter_bytes(1 << 20):
                fh.write(c)
    got = hashlib.sha256(z.read_bytes()).hexdigest()
    if got != SHA256:
        z.unlink()
        print(f"[FAIL] checksum mismatch ({got}); removed", file=sys.stderr)
        return 1
    dest = ROOT / "tools" / "redis"
    dest.mkdir(exist_ok=True)
    with zipfile.ZipFile(z) as zf:
        zf.extractall(dest)
    print("[ok] redis at", dest, "sha256", got)
    return 0


if __name__ == "__main__":
    sys.exit(main())
