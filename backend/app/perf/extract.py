"""Turn one raw Lighthouse report into a compact, honest per-run record.

Rules: a metric that Lighthouse did not produce (error / not applicable / no value) is `available: false` with Lighthouse's own reason, NEVER a fake
number. Lab data and real-user field data are kept apart: the Lighthouse CLI returns no field data for local/unpublished origins, so `field` is reported
as unavailable (with the reason) unless the report really carries `loadingExperience`.
"""

from __future__ import annotations

import re
from typing import Any

from app.evidence.redaction import Redactor
from app.perf.catalog import METRICS, OPPORTUNITIES

_ITEM_KEYS = (
    "url",
    "totalBytes",
    "wastedBytes",
    "wastedMs",
    "transferSize",
    "resourceType",
    "label",
    "statistic",
    "node",
)


def _audit(rep: dict[str, Any], aid: str) -> dict[str, Any] | None:
    return rep.get("audits", {}).get(aid)


def metric_value(rep: dict[str, Any], metric: str) -> dict[str, Any]:
    aid, unit, good, poor, _src = METRICS[metric]
    a = _audit(rep, aid)
    if a is None:
        return {"available": False, "reason": "audit missing from the report"}
    mode = a.get("scoreDisplayMode")
    val = a.get("numericValue")
    if mode in ("error", "notApplicable", "manual") or val is None:
        why = a.get("errorMessage") or a.get("explanation") or f"scoreDisplayMode={mode}"
        return {"available": False, "reason": str(why)[:200]}
    return {
        "available": True,
        "value": float(val),
        "unit": a.get("numericUnit") or unit,
        "score": a.get("score"),
        "good": good,
        "poor": poor,
    }


def _top_items(details: dict[str, Any], redactor: Redactor, n: int = 5) -> list[dict[str, Any]]:
    out = []
    items = details.get("items") or []
    if isinstance(items, dict):  # checklist-style insights: {key: {label, value}}
        items = [
            {"label": str(k), "statistic": (v.get("value") if isinstance(v, dict) else v)}
            for k, v in items.items()
        ]
    for it in items[:n]:
        if not isinstance(it, dict):
            continue
        row: dict[str, Any] = {}
        for k in _ITEM_KEYS:
            if k in it and it[k] is not None:
                v = it[k]
                if k == "node" and isinstance(v, dict):
                    v = {"selector": v.get("selector"), "snippet": str(v.get("snippet", ""))[:120]}
                elif isinstance(v, str):
                    v = redactor.text(v)[:200]
                row[k] = v
        if row:
            out.append(row)
    return out


def _to_ms(metric_savings: dict[str, Any] | None) -> float:
    if not metric_savings:
        return 0.0
    return float(max((v for v in metric_savings.values() if isinstance(v, (int, float))), default=0.0))


def opportunities(rep: dict[str, Any], redactor: Redactor) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for aid in OPPORTUNITIES:
        a = _audit(rep, aid)
        if a is None or a.get("scoreDisplayMode") in ("error", "notApplicable", "manual"):
            continue
        det = a.get("details") or {}
        ms = float(det.get("overallSavingsMs") or 0) or _to_ms(a.get("metricSavings"))
        by = float(det.get("overallSavingsBytes") or 0)
        if not by:
            m = re.search(r"([\d,.]+)\s*(KiB|MiB)", str(a.get("displayValue", "")).replace(" ", " "))
            if m:
                by = float(m.group(1).replace(",", "")) * (1024 if m.group(2) == "KiB" else 1024 * 1024)
        out[aid] = {
            "score": a.get("score"),
            "savings_ms": round(ms, 1),
            "savings_bytes": round(by),
            "metric_savings": a.get("metricSavings") or {},
            "display": str(a.get("displayValue") or "")[:120].replace(" ", " "),
            "top_items": _top_items(det, redactor),
            "lighthouse_title": a.get("title", "")[:160],
            "lighthouse_description": re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", str(a.get("description", "")))[
                :300
            ],
        }
    return out


def extract_run(rep: dict[str, Any], redactor: Redactor) -> dict[str, Any]:
    cs = rep.get("configSettings", {})
    env = rep.get("environment", {})
    ns = (_audit(rep, "network-requests") or {}).get("details", {}).get("items", [])
    rs = {
        i.get("resourceType"): i
        for i in (_audit(rep, "resource-summary") or {}).get("details", {}).get("items", [])
    }
    tbw = _audit(rep, "total-byte-weight") or {}
    heavy = sorted(
        ((i.get("url", ""), i.get("totalBytes", 0)) for i in (tbw.get("details") or {}).get("items", [])),
        key=lambda x: -x[1],
    )[:5]
    field = rep.get("loadingExperience")
    return {
        "environment": {
            "lighthouse_version": rep.get("lighthouseVersion"),
            "browser": env.get("hostUserAgent"),
            "emulated_user_agent": cs.get("emulatedUserAgent"),
            "form_factor": cs.get("formFactor"),
            "screen_emulation": cs.get("screenEmulation"),
            "throttling_method": cs.get("throttlingMethod"),
            "throttling": cs.get("throttling"),
            "cpu_benchmark_index": env.get("benchmarkIndex"),
            "measured_at": rep.get("fetchTime"),
            "requested_url": redactor.url(str(rep.get("requestedUrl", ""))),
            "final_url": redactor.url(str(rep.get("finalUrl", ""))),
            "lighthouse_run_warnings": [
                re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", str(w))[:300] for w in rep.get("runWarnings", [])
            ],
            "lighthouse_total_ms": (rep.get("timing") or {}).get("total"),
            "wall_seconds": rep.get("_wall_seconds"),
        },
        "metrics": {m: metric_value(rep, m) for m in METRICS},
        "resources": {
            "total_requests": (rs.get("total") or {}).get("requestCount", len(ns)),
            "total_transfer_bytes": (rs.get("total") or {}).get("transferSize") or tbw.get("numericValue"),
            "by_type": {
                t: {"requests": i.get("requestCount"), "transfer_bytes": i.get("transferSize")}
                for t, i in rs.items()
                if t and t != "total" and i.get("requestCount")
            },
            "largest": [{"url": redactor.url(u)[:200], "bytes": b} for u, b in heavy],
        },
        "opportunities": opportunities(rep, redactor),
        "performance_score": ((rep.get("categories") or {}).get("performance") or {}).get("score"),
        "field_data": (
            {"status": "available", "source": "Lighthouse report loadingExperience (CrUX)", "data": field}
            if field
            else {
                "status": "unavailable",
                "reason": "no real-user (CrUX) data: the Lighthouse CLI returns none for local/unpublished origins and A4 has no field-data source configured",
            }
        ),
    }
