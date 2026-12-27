"""Human-review worksheet for the AI heuristic assessments.

The agent can export a worksheet of its heuristic findings (screenshot reference + AI judgement) with EMPTY reviewer
fields. An independent human fills them in; `compare()` then computes agreement. Nothing here invents reviewer
answers: with fewer than MIN_REVIEWED completed rows no agreement rate is reported."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

MIN_REVIEWED = 5
FIELDS = [
    "finding_id",
    "page",
    "viewport",
    "heuristic",
    "ai_observation",
    "ai_recommendation",
    "ai_confidence",
    "ai_severity",
    "screenshot_evidence_id",
    "reviewer_id",
    "reviewer_agrees",
    "reviewer_severity",
    "reviewer_comment",
]
VALID_AGREES = {"yes", "partly", "no"}


def export_worksheet(
    report: dict[str, Any], json_path: Path, csv_path: Path | None = None
) -> list[dict[str, Any]]:
    rows = []
    for f in report["findings"]:
        h = f["reproduction"]["environment"]["hci"]
        if h["classification"] != "heuristic_recommendation":
            continue
        heur = ", ".join(f"{x['id']} {x['name']}" for x in h["heuristics"])
        rows.append(
            {
                "finding_id": f["finding_id"],
                "page": f["affected_resource"],
                "viewport": ",".join(h["viewports"]),
                "heuristic": heur,
                "ai_observation": (h.get("vision") or {}).get("observation") or f["title"],
                "ai_recommendation": (h.get("fix") or {}).get("suggestion", ""),
                "ai_confidence": f["confidence"],
                "ai_severity": f["severity"],
                "basis": h["basis"],
                "screenshot_evidence_id": (f["evidence_ids"] or [""])[0],
                "reviewer_id": "",
                "reviewer_agrees": "",
                "reviewer_severity": "",
                "reviewer_comment": "",
            }
        )
    json_path.write_text(
        json.dumps(
            {
                "instructions": "Fill reviewer_id and reviewer_agrees (yes|partly|no) for each row after looking at the screenshot. "
                "These are AI opinions, not measurements.",
                "rows": rows,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    if csv_path:
        with csv_path.open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=[*FIELDS, "basis"], extrasaction="ignore")
            w.writeheader()
            w.writerows(rows)
    return rows


def compare(worksheet: dict[str, Any]) -> dict[str, Any]:
    rows = worksheet["rows"]
    done = [
        r
        for r in rows
        if str(r.get("reviewer_agrees", "")).lower() in VALID_AGREES and str(r.get("reviewer_id", "")).strip()
    ]
    out: dict[str, Any] = {
        "rows": len(rows),
        "reviewed": len(done),
        "reviewers": sorted({r["reviewer_id"] for r in done}),
    }
    if len(done) < MIN_REVIEWED:
        out["agreement"] = None
        out["note"] = (
            f"only {len(done)} completed row(s); at least {MIN_REVIEWED} are needed before an agreement figure is reported. "
            "No conclusion about the AI's reliability can be drawn."
        )
        return out
    c = {k: sum(1 for r in done if r["reviewer_agrees"].lower() == k) for k in VALID_AGREES}
    out.update(
        counts=c,
        agreement_strict=round(c["yes"] / len(done), 3),
        agreement_lenient=round((c["yes"] + c["partly"]) / len(done), 3),
        note="Agreement of one or few reviewers on a small sample; not a validated accuracy figure.",
    )
    by_h: dict[str, list[str]] = {}
    for r in done:
        by_h.setdefault(r["heuristic"].split(" ")[0], []).append(r["reviewer_agrees"].lower())
    out["by_heuristic"] = {k: {"n": len(v), "yes": v.count("yes")} for k, v in by_h.items()}
    return out
