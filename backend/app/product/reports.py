"""Finding views, JSON report and PDF report, all generated from the stored scan data (nothing is added that the scan did not produce)."""

from __future__ import annotations

import io
from datetime import UTC, datetime
from typing import Any
from xml.sax.saxutils import escape

from app.product.catalog import solution_for

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
CATEGORY_TITLES = {
    "functional": "Functional defects",
    "runtime_error": "Runtime errors and crashes",
    "ux": "HCI / UX",
    "security": "Security",
    "performance": "Performance",
}


def classification_of(f: dict[str, Any]) -> str | None:
    env = (f.get("reproduction") or {}).get("environment") or {}
    for key in ("hci", "security", "performance"):
        if isinstance(env.get(key), dict) and env[key].get("classification"):
            return str(env[key]["classification"])
    return None


def finding_view(f: dict[str, Any], evidence: list[dict[str, Any]]) -> dict[str, Any]:
    ev = {e["id"]: e for e in evidence}
    rep = f.get("reproduction") or {}
    return {
        "id": f["id"],
        "scan_id": f["scan_id"],
        "title": f["title"],
        "description": f.get("description", ""),
        "category": f["category"],
        "source_agent": f["source_agent"],
        "severity": f["severity"],
        "confidence": float(f["confidence"]),
        "affected_resource": f["affected_resource"],
        "evidence": [
            {"id": i, "kind": ev[i]["kind"], "metadata": ev[i].get("metadata") or {}}
            for i in f.get("evidence_ids", [])
            if i in ev
        ],
        "reproduction": {
            "steps": rep.get("steps", []),
            "expected": rep.get("expected"),
            "actual": rep.get("actual"),
            "environment": rep.get("environment", {}),
        },
        "validation_status": f["validation_status"],
        "repair_eligible": bool(f.get("repair_eligible")),
        "classification": classification_of(f),
        "solution": solution_for(f),
    }


def build_json(
    scan: dict[str, Any],
    findings: list[dict[str, Any]],
    evidence: list[dict[str, Any]],
    repairs: list[dict[str, Any]],
    verifications: list[dict[str, Any]],
) -> dict[str, Any]:
    views = [finding_view(f, evidence) for f in findings]
    rep = scan.get("report") or {}
    return {
        "report_format": "autofix-scan-report/1",
        "generated_at": datetime.now(UTC).isoformat(),
        "scan": {
            k: scan.get(k)
            for k in (
                "id",
                "platform",
                "target",
                "status",
                "enabled_agents",
                "created_at",
                "started_at",
                "finished_at",
                "error",
                "counts",
                "progress",
            )
        },
        "findings": views,
        "validation": rep.get("validation_decisions", []),
        "repairs": repairs,
        "verification_runs": verifications,
        "execution": {
            k: rep.get(k)
            for k in (
                "usage",
                "execution_cost",
                "planner",
                "authorization",
                "device",
                "apk",
                "performance",
                "summary",
            )
            if k in rep
        },
        "limitations": rep.get("limitations", []),
        "notes": [
            "Findings of different classes are never merged: heuristic recommendations (A2), potential weaknesses (A3) and optimization opportunities (A4) are not confirmed defects.",
            "AIBV priority P(t)=G/[C(1+N)] is an experimental heuristic.",
        ],
    }


def build_pdf(report: dict[str, Any]) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    navy = colors.HexColor("#12304D")
    ss = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=ss["Heading1"], textColor=navy, fontSize=18)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], textColor=navy, fontSize=13, spaceBefore=10)
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9, leading=12)
    small = ParagraphStyle("s", parent=body, fontSize=8, textColor=colors.HexColor("#4B5563"))
    p = lambda t, st=body: Paragraph(escape(str(t)), st)  # noqa: E731
    sc = report["scan"]
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=14 * mm,
        bottomMargin=14 * mm,
        title=f"Auto Detect & Fix report {sc['id']}",
    )
    out: list[Any] = [
        p("Auto Detect &amp; Fix - scan report", h1),
        p(f"Generated {report['generated_at']}", small),
        Spacer(1, 4),
    ]
    meta = [
        ["Scan", sc["id"]],
        ["Platform", sc["platform"]],
        ["Target", sc["target"]],
        ["Status", sc["status"]],
        ["Started", sc.get("started_at") or "-"],
        ["Finished", sc.get("finished_at") or "-"],
        ["Agents", ", ".join(sc.get("enabled_agents") or [])],
    ]
    if sc.get("error"):
        meta.append(["Error", sc["error"]])
    t = Table([[p(a, small), p(b)] for a, b in meta], colWidths=[28 * mm, 150 * mm])
    t.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#D1D5DB")),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F3F5F8")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    out += [t, p("Summary", h2)]
    counts = sc.get("counts")
    if counts:
        rows = [["Category / outcome", "Count"]] + [[k.replace("_", " "), str(v)] for k, v in counts.items()]
        tt = Table([[p(a), p(b)] for a, b in rows], colWidths=[70 * mm, 30 * mm])
        tt.setStyle(
            TableStyle(
                [
                    ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#D1D5DB")),
                    ("BACKGROUND", (0, 0), (-1, 0), navy),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ]
            )
        )
        out.append(tt)
    else:
        out.append(p("No counts: the scan produced no results.", small))
    out.append(p("Agent execution", h2))
    ag_rows = [["Agent", "State", "Seconds", "Findings", "Detail"]] + [
        [
            a["agent_id"],
            a["state"],
            str(a.get("duration_seconds") if a.get("duration_seconds") is not None else "-"),
            str(a.get("findings_count") if a.get("findings_count") is not None else "-"),
            a.get("detail") or "",
        ]
        for a in (sc.get("progress") or {}).get("agents", [])
    ]
    ta = Table(
        [[p(c, small) for c in r] for r in ag_rows], colWidths=[34 * mm, 22 * mm, 18 * mm, 18 * mm, 86 * mm]
    )
    ta.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#D1D5DB")),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F3F5F8")),
            ]
        )
    )
    out.append(ta)
    by_cat: dict[str, list[dict[str, Any]]] = {}
    for f in report["findings"]:
        by_cat.setdefault(f["category"], []).append(f)
    for cat, title in CATEGORY_TITLES.items():
        items = sorted(by_cat.get(cat, []), key=lambda f: (SEV_ORDER.get(f["severity"], 9), -f["confidence"]))
        out.append(p(f"{title} ({len(items)})", h2))
        if not items:
            out.append(p("None reported.", small))
        for f in items:
            cls = f.get("classification")
            out.append(
                p(
                    f"[{f['severity'].upper()}] {f['title']}",
                    ParagraphStyle("ft", parent=body, fontName="Helvetica-Bold"),
                )
            )
            out.append(
                p(
                    f"confidence {f['confidence']:.2f} | validation: {f['validation_status']}"
                    + (f" | class: {cls}" if cls else "")
                    + f" | agent: {f['source_agent']} | resource: {f['affected_resource']}",
                    small,
                )
            )
            if f.get("description"):
                out.append(p(f["description"]))
            r = f["reproduction"]
            if r.get("steps"):
                out.append(p("Steps: " + " > ".join(str(s) for s in r["steps"][:12]), small))
            if r.get("expected") or r.get("actual"):
                out.append(
                    p(f"Expected: {r.get('expected') or '-'} | Actual: {r.get('actual') or '-'}", small)
                )
            if f.get("solution"):
                out.append(p("Suggested solution: " + f["solution"]["text"], small))
            out.append(
                p(
                    f"Evidence: {len(f['evidence'])} item(s) stored privately (kinds: {', '.join(sorted({e['kind'] for e in f['evidence']})) or 'none'})",
                    small,
                )
            )
            out.append(Spacer(1, 4))
    if report.get("validation"):
        out.append(p("AIBV decisions (experimental heuristic priority P = G / [C (1 + N)])", h2))
        for d in report["validation"]:
            out.append(
                p(
                    f"{d['finding_id'][:8]}: {d['decision']} - {d.get('stop_reason') or ''} (tests executed: {d.get('tests_executed', len(d.get('tests') or []))})",
                    small,
                )
            )
    out.append(p("Limitations", h2))
    for lim in report.get("limitations") or ["No limitations were recorded for this scan."]:
        out.append(p("- " + lim, small))
    for n in report.get("notes", []):
        out.append(p("- " + n, small))
    doc.build(out)
    return buf.getvalue()
