"""Simple Scan design review: runs the existing A2 HCI engine against ANY public page, read-only.

A2 only loads pages (GET/HEAD; every other method is blocked by the browser route and the egress proxy never allows
private addresses). It does not click, type or submit. The only difference from a Deep Scan is that the host does not
have to be on the authorized list, because nothing is attacked or changed. Findings keep A2's classes: measurable
defects, heuristic observations and uncertain items. They are never presented as usability-test results."""

from __future__ import annotations

import asyncio
import base64
import io
import tempfile
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from app.config.settings import Settings
from app.evidence.store import EvidenceStore
from app.hci.engine import HciEngine
from app.hci.models import HciRequest
from app.safescan.guard import normalize
from app.security.target_guard import TargetPolicy


@dataclass(frozen=True)
class PublicWebPolicy(TargetPolicy):
    """Any host is acceptable; the public-address, port and scheme checks in `check_url` still apply to every request."""

    def host_authorized(self, host: str) -> bool:  # noqa: ARG002
        return True


def _policy() -> TargetPolicy:
    return PublicWebPolicy()  # never built from request data; dev-local targets stay off


def _row(f: dict[str, Any]) -> dict[str, Any]:
    h = f["reproduction"]["environment"]["hci"]
    return {
        "title": f["title"].split("] ", 1)[-1],
        "severity": f["severity"],
        "class": h["classification"],
        "check_id": h["check_id"],
        "rule": h["rule"],
        "rule_source": h["rule_source"],
        "viewports": h["viewports"],
        "page": f["affected_resource"],
        "detail": f["description"].split("\n\n")[0],
        "selector": h["selector"],
        "examples": [
            e["text"].strip()
            for e in h.get("elements", [])
            if isinstance(e, dict) and str(e.get("text", "")).strip()
        ][:3],
        "affected": len(h.get("elements", [])),
        "fix": (h.get("fix") or {}).get("suggestion"),
        "heuristics": [x["name"] for x in h["heuristics"]],
    }


def summarize_design(rep: dict[str, Any]) -> dict[str, Any]:
    rows = [_row(f) for f in rep.get("findings", [])]
    order = {"high": 0, "critical": 0, "medium": 1, "low": 2, "info": 3}
    rows.sort(key=lambda r: (order.get(r["severity"], 4), r["class"]))
    return {
        "status": rep["status"],
        "error": rep.get("error"),
        "seconds": rep.get("seconds"),
        "pages": [
            {
                "url": p["url"],
                "title": p["title"],
                "viewports": {k: {"ok": v["ok"], "error": v["error"]} for k, v in p["viewports"].items()},
            }
            for p in rep.get("pages", [])
        ],
        "viewports": rep.get("viewports", {}),
        "counts": rep.get("summary", {}),
        "findings": rows,
        "blocked_requests": len(rep.get("blocked_requests", [])),
        "requests_made": rep.get("requests_made", 0),
        "limitations": rep.get("limitations", []),
        "disclaimer": rep.get("disclaimer"),
        "vision": {"status": (rep.get("vision") or {}).get("status", "not_requested")},
    }


def pick_pages(report: dict[str, Any], limit: int) -> list[str]:
    """Pages the crawler read successfully, in crawl order (different sections first), on the same origin as the first page."""
    rows = [r for r in report.get("pages", []) if r.get("ok") and (r.get("status") or 0) < 400]
    if not rows:
        return []
    origin = urlsplit(rows[0]["url"])
    out: list[str] = []
    for r in rows:
        u = urlsplit(r["url"])
        if (u.scheme, u.netloc) == (origin.scheme, origin.netloc) and r["url"] not in out:
            out.append(r["url"])
    return out[:limit]


_SEV = {"critical": 4, "major": 3, "minor": 2, "cosmetic": 1}
_CROP_MARGIN, _CROP_MAX_H, _OUT_W = 70, 650, 900


def _find_defect(pages: list[Any], page_url: str, check_id: str, selector: str) -> tuple[Any, Any] | None:
    """The measured defect (and its page measurement) that produced a finding row, so its boxes come from the real measurement."""
    best: tuple[int, Any, Any] | None = None
    for pm in pages:
        if pm.url != page_url:
            continue
        for vr in pm.viewports.values():
            for d in [*vr.defects_stable, *vr.defects_unstable]:
                if d.check_id != check_id or not d.elements or (selector and d.selector != selector):
                    continue
                score = _SEV.get(d.severity, 0)
                if best is None or score > best[0]:
                    best = (score, d, vr)
    return (best[1], best[2]) if best else None


def _crop_with_boxes(png: bytes, elements: list[dict[str, Any]]) -> dict[str, Any] | None:
    from PIL import Image, ImageDraw  # Pillow is a declared dependency

    img = Image.open(io.BytesIO(png)).convert("RGB")
    W, H = img.size
    boxes = [
        (max(0, e["x"]), max(0, e["y"]), min(W, e["x"] + e["w"]), min(H, e["y"] + e["h"]))
        for e in elements
        if e["w"] > 0 and e["h"] > 0
    ]
    boxes = [
        b for b in boxes if b[2] > b[0] and b[3] > b[1]
    ]  # elements below the captured area cannot be shown
    if not boxes:
        return None
    top, bottom = min(b[1] for b in boxes), max(b[3] for b in boxes)
    if bottom - top > _CROP_MAX_H - 2 * _CROP_MARGIN:  # too far apart: show the first one only
        boxes = boxes[:1]
        top, bottom = boxes[0][1], boxes[0][3]
    y0 = max(0, top - _CROP_MARGIN)
    y1 = min(H, max(bottom + _CROP_MARGIN, y0 + 1))
    d = ImageDraw.Draw(img)
    for b in boxes:
        d.rectangle(b, outline=(220, 38, 38), width=3)
    img = img.crop((0, y0, W, y1))
    if img.width > _OUT_W:
        img = img.resize((_OUT_W, max(1, round(img.height * _OUT_W / img.width))))
    out = io.BytesIO()
    img.save(out, "JPEG", quality=72)
    return {
        "image": "data:image/jpeg;base64," + base64.b64encode(out.getvalue()).decode(),
        "boxes": len(boxes),
    }


def _make_shots(
    rep: dict[str, Any], rows: list[dict[str, Any]], store: EvidenceStore
) -> list[dict[str, Any] | None]:
    """One cropped, boxed picture per finding where a box is known. Built in memory for this response only."""
    pages = rep.get("_pages_raw", [])
    cache: dict[str, bytes] = {}
    out: list[dict[str, Any] | None] = []
    for row in rows:
        try:
            hit = _find_defect(
                pages,
                row["page"],
                row["check_id"],
                row["selector"] if row["selector"] not in ("", "document") else "",
            )
            if hit is None:
                out.append(None)
                continue
            d, vr = hit
            shot = _crop_with_boxes(_read(store, rep["scan_id"], vr, cache, d.elements), d.elements)
            out.append({**shot, "viewport": d.viewport} if shot else None)
        except Exception:  # noqa: BLE001 - a missing picture must never break the review
            out.append(None)
    return out


def _read(
    store: EvidenceStore, scan_id: str, vr: Any, cache: dict[str, bytes], elements: list[dict[str, Any]]
) -> bytes:
    """Prefer the tall capture when the element lies below the first screen."""
    need = max(e["y"] + e["h"] for e in elements)
    ids = (
        [vr.screenshot_full, vr.screenshot_viewport]
        if need > vr.height
        else [vr.screenshot_viewport, vr.screenshot_full]
    )
    for eid in ids:
        if not eid:
            continue
        if eid not in cache:
            path = store.path_for(scan_id, eid)
            if path is None:
                continue
            cache[eid] = path.read_bytes()
        return cache[eid]
    raise FileNotFoundError("no screenshot")


def run_design_review(
    url: str,
    settings: Settings,
    *,
    pages: list[str] | None = None,
    max_pages: int = 2,
    max_seconds: int = 120,
    with_shots: bool = False,
) -> dict[str, Any]:
    """Synchronous wrapper (the API runs it in a worker thread). A refused URL comes back as a failed report, it never raises.
    With `with_shots`, the result carries `_shots` (cropped pictures with the problem boxed). They live only in a temporary folder
    that is deleted before this returns and are not meant to be stored."""
    chosen = (pages or [])[:10]
    req = HciRequest(
        target_url=normalize(url),
        attestation=True,
        pages=chosen,
        max_pages=len(chosen) or max_pages,
        use_vision=False,
        max_seconds=max_seconds,
    )
    with tempfile.TemporaryDirectory(prefix="autofix-shots-") as tmp:
        store = EvidenceStore(tmp)
        rep = asyncio.run(HciEngine(settings, policy=_policy(), store=store).run(req))
        design = summarize_design(rep)
        if with_shots and design["findings"]:
            design["_shots"] = _make_shots(rep, design["findings"], store)
    return design
