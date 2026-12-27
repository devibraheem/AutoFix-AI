"""Start the whole AutoFix stack locally (no terminal juggling): portable Redis, a Celery worker (separate queues), the FastAPI backend and, optionally,
the Vite frontend and a local benchmark website to scan.

  python scripts/run_stack.py                 # redis + celery worker + backend (http://localhost:8000)
  python scripts/run_stack.py --frontend      # + vite dev server (http://localhost:5173)
  python scripts/run_stack.py --demo-site     # + the faulty benchmark website on http://127.0.0.1:8801 (allowed as a development target)
Ctrl+C stops everything. Redis is the portable build from scripts/install_redis.py; use a managed Redis in production (REDIS_URL).
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BACKEND = ROOT / "backend"
REDIS = ROOT / "tools" / "redis" / "redis-server.exe"


def kill_tree(p: subprocess.Popen) -> None:
    if p.poll() is None:
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"], capture_output=True, check=False)  # noqa: S603, S607
        else:
            p.terminate()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--frontend", action="store_true")
    ap.add_argument("--demo-site", action="store_true")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--redis-port", type=int, default=6379)
    a = ap.parse_args()
    env = {**os.environ, "REDIS_URL": f"redis://127.0.0.1:{a.redis_port}/0", "QUEUE_MODE": "celery", "PYTHONPATH": str(BACKEND)}
    if a.demo_site:
        env["APP_ENV"] = "development"
        env["DEV_LOCAL_TARGETS"] = "127.0.0.1:8801"
    # Every component is supervised: one that exits is started again (a crash of the worker or the demo site must never take the API down).
    specs: list[tuple[str, list[str], Path | None, dict[str, str] | None, bool]] = []  # name, argv, cwd, env, quiet
    if REDIS.exists():
        specs.append(("redis", [str(REDIS), "--port", str(a.redis_port), "--save", "", "--appendonly", "no"], None, None, True))
    else:
        print("portable Redis missing: run scripts/install_redis.py (or set REDIS_URL to a running Redis)")
    worker = "import app.repair; from app.product.queueing import celery_app; celery_app.worker_main(['worker','-Q','web,security,performance,repair','-P','threads','-c','3','--loglevel=info','-n','autofix@%h'])"
    specs.append(("worker", [sys.executable, "-c", worker], BACKEND, env, False))
    specs.append(("api", [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(a.port)], BACKEND, env, False))
    if a.demo_site:
        specs.append(("demo-site", [sys.executable, str(ROOT / "benchmark" / "web" / "server.py"), "faulty", "8801"], BACKEND, env, False))
    if a.frontend:
        npm = "npm.cmd" if os.name == "nt" else "npm"
        specs.append(("frontend", [npm, "run", "dev", "--", "--host", "127.0.0.1", "--port", "5173"], ROOT / "frontend", env, False))
    running: dict[str, subprocess.Popen] = {}
    starts: dict[str, list[float]] = {name: [] for name, *_ in specs}
    gave_up: set[str] = set()

    def launch(spec: tuple[str, list[str], Path | None, dict[str, str] | None, bool]) -> None:
        name, argv, cwd, penv, quiet = spec
        running[name] = subprocess.Popen(argv, cwd=cwd, env=penv, stdout=subprocess.DEVNULL if quiet else None)  # noqa: S603
        starts[name] = [t for t in starts[name] if time.time() - t < 120] + [time.time()]

    try:
        for spec in specs:
            launch(spec)
            if spec[0] == "redis":
                time.sleep(1.5)
        print(f"AutoFix stack running: backend http://127.0.0.1:{a.port}" + (" | frontend http://127.0.0.1:5173" if a.frontend else "") + " | Ctrl+C to stop")
        while True:
            for spec in specs:
                name = spec[0]
                p = running.get(name)
                if name in gave_up or p is None or p.poll() is None:
                    continue
                if len(starts[name]) >= 5:  # crashing in a loop: stop restarting THIS component only, keep the rest alive
                    gave_up.add(name)
                    print(f"[stack] {name} exited {len(starts[name])} times within 2 minutes (code {p.returncode}); not restarting it again")
                    continue
                print(f"[stack] {name} exited (code {p.returncode}); restarting it")
                kill_tree(p)
                time.sleep(2)
                launch(spec)
            if "api" in gave_up:
                print("[stack] the API cannot stay up; stopping the stack")
                return 1
            time.sleep(1)
    except KeyboardInterrupt:
        return 0
    finally:
        for p in running.values():
            kill_tree(p)


if __name__ == "__main__":
    sys.exit(main())
