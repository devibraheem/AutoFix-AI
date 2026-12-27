"""Measure the wall-clock cost of the v3 `repeated_retest` test (AIBV v3). Pre-registration: docs/aibv-v3-preregistration.md.

Measured on the held-out-3 research sites (never on held-out-4), 3 repetitions per path.
Usage (from backend/):  python scripts/calibrate_repeated_retest.py
"""

from __future__ import annotations

import asyncio
import datetime as dt
import importlib.util
import json
import platform
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aibv_bench as B  # noqa: E402

from app.config.settings import Settings  # noqa: E402
from app.research.aibv.repeated import CALIBRATION_FILE, RepeatedRetest  # noqa: E402
from app.research.aibv.types import ValidationContext  # noqa: E402
from app.workers.scan_manager import ScanManager  # noqa: E402

_spec = importlib.util.spec_from_file_location("rs", B.ROOT / "benchmark" / "research" / "server.py")
RS = importlib.util.module_from_spec(_spec)  # type: ignore[arg-type]
_spec.loader.exec_module(RS)  # type: ignore[union-attr]

PATHS = [("api4", "/api/orders2", 500), ("api4", "/api/trend", 500), ("api4", "/api/news", 500), ("web4", "/careers-2018", 404), ("web4", "/maintenance", 502)]
RUNTIME = [  # (path, kind, message, trigger text) on the held-out-3 component site
    ("/widget-a", "js_exception", "ReferenceError: settingsStore is not defined", None),
    ("/panel", "console_error", "Panel failed: unexpected token in layout config", None),
    ("/widget-b", "js_exception", "TypeError: window.carousel is undefined", "Advance"),
]
REPS = 3


async def main() -> None:
    servers = {s: RS.ResearchServer(s).start() for s in ("api4", "web4", "comp4")}
    try:
        settings = Settings(app_env="development", dev_local_targets=",".join(f"127.0.0.1:{s.port}" for s in servers.values()))
        mgr = ScanManager(settings)
        tool = RepeatedRetest()
        samples: list[float] = []
        rows = []
        for site, path, status in PATHS:
            origin = servers[site].url
            sig = {"kind": "api_error" if site == "api4" else "http_error", "status": status, "method": "GET", "resource_url": origin + path}
            finding = SimpleNamespace(reproduction=SimpleNamespace(environment={"signature": sig}))
            ctx = ValidationContext(finding, {}, mgr.store, mgr.policy(), origin)  # type: ignore[arg-type]
            for _ in range(REPS):
                res = await tool.run(ctx)
                samples.append(res.duration)
                rows.append({"path": path, "outcome": res.outcome, "seconds": round(res.duration, 4), "sequence": res.details["sequence"]})
        origin = servers["comp4"].url
        for path, kind, msg, trig in RUNTIME:
            sig = {"kind": kind, "message": msg, "page_url": origin + path, "trigger": {"type": "click", "text": trig, "page_url": path} if trig else None}
            finding = SimpleNamespace(reproduction=SimpleNamespace(environment={"signature": sig}))
            ctx = ValidationContext(finding, {}, mgr.store, mgr.policy(), origin)  # type: ignore[arg-type]
            for _ in range(REPS):
                res = await tool.run(ctx)
                samples.append(res.duration)
                rows.append({"path": path, "outcome": res.outcome, "seconds": round(res.duration, 4), "sequence": res.details["sequence"]})
        out = {
            "measured_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
            "provenance": {"python": sys.version.split()[0], "platform": platform.platform(), "sites": "held-out-3 research sites (web4, api4, comp4)"},
            "samples_seconds": [round(x, 4) for x in samples],
            "runs": rows,
        }
        CALIBRATION_FILE.write_text(json.dumps(out, indent=1), encoding="utf-8")
        for r in rows:
            print(r)
    finally:
        for s in servers.values():
            s.stop()


if __name__ == "__main__":
    asyncio.run(main())
