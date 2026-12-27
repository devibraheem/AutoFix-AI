"""Measures tech detection against labelled real sites (read-only GETs of each home page through the normal Simple Scan guard).
Run:  PYTHONPATH=. python evals/tech_eval.py   -> prints a table and writes evals/tech_results.json"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from app.config.settings import Settings
from app.safescan import run_safe_scan

HERE = Path(__file__).parent
labels = json.loads((HERE / "tech_labels.json").read_text(encoding="utf-8"))["sites"]
settings = Settings(safe_scan_max_pages=1)
rows = []
for url, want in labels.items():
    try:
        r = run_safe_scan(url, settings)
    except Exception as exc:  # noqa: BLE001
        rows.append({"url": url, "error": type(exc).__name__})
        print("ERR", url, exc, file=sys.stderr)
        continue
    tech = r.get("technology")
    found = [
        {"name": i["name"], "how": i["how"], "version": i.get("version")}
        for i in (tech or {}).get("items", [])
    ]
    names = {f["name"].lower() for f in found}
    rows.append(
        {
            "url": url,
            "status": r["status"],
            "http": r["page"].get("status_code"),
            "want": want,
            "found": found,
            "hit": [w for w in want if w.lower() in names],
            "miss": [w for w in want if w.lower() not in names],
        }
    )
    print(url, "| want", want, "| miss", rows[-1]["miss"], "| found", sorted(names))
(HERE / "tech_results.json").write_text(json.dumps(rows, indent=1), encoding="utf-8")
blocked = [
    x["url"] for x in rows if "want" in x and (x["http"] or 0) >= 400
]  # the site refused our scanner: not a detector miss
ok = [x for x in rows if "want" in x and x["status"] == "completed" and (x["http"] or 0) < 400]
print("blocked by the site (left out):", blocked)
tot = sum(len(x["want"]) for x in ok)
hit = sum(len(x["hit"]) for x in ok)
print(
    f"\nsites read: {len(ok)}/{len(rows)}  labelled items: {tot}  detected: {hit}  recall: {hit / tot:.0%}"
    if tot
    else "no sites read"
)
