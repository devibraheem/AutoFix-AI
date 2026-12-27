"""A2 engine: measure pages at three viewports, classify results, optionally run the vision assessment, and emit
standard `Finding`s (category UX). Measurable defects, heuristic recommendations and uncertain items stay separate."""

from __future__ import annotations

import json
import re
import time
from collections import defaultdict
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

from app.config.settings import Settings
from app.evidence.redaction import Redactor
from app.evidence.store import EvidenceStore
from app.hci.browser import HciBrowser, PageMeasurement
from app.hci.checks import UIDefect
from app.hci.fixes import fix_for
from app.hci.models import HciRequest
from app.hci.rubric import CHECK_BY_ID, DISCLAIMER, HEURISTIC_BY_ID, HEURISTICS, PARAMETERS, VIEWPORTS
from app.hci.vision import assess_page
from app.llm import LLMConfig, LLMError, LLMProvider, ManagedLLM
from app.schemas import AgentId, Finding, FindingCategory, ReproductionInfo, Severity, ValidationStatus
from app.security.target_guard import TargetNotAllowed, TargetPolicy, acheck_url
from app.tools.exploration import normalize_url

SEVERITY = {"major": Severity.MEDIUM, "minor": Severity.LOW, "cosmetic": Severity.INFO}
PAGE_LEVEL = {
    "layout.horizontal_scroll",
    "typography.font_families",
    "hierarchy.heading_structure",
    "cognitive.complexity_metrics",
    "nav.page_title",
    "consistency.component_variants",
}
_RANK = {"cosmetic": 0, "minor": 1, "major": 2}

LIMITATIONS = [
    "Measurable defects are deterministic measurements against cited rules (mostly WCAG 2.x). They are not usability-test results.",
    "Heuristic recommendations are expert-style opinions from rules or a vision model. They are NOT human usability results and say "
    "nothing about measured user satisfaction or cognitive load.",
    "A2 does not click, type or submit: error states, feedback after actions and flows behind interaction are not evaluated.",
    "Only the first controls reached with Tab (desktop) are focus-tested; only controls in the initial viewport are hit-tested for occlusion.",
    "Text over images/gradients cannot be contrast-measured and is reported as uncertain.",
    "Three fixed viewports (1280x800, 820x1180, 390x844) with Chromium only; real devices/browsers can differ.",
    "The vision assessment has not been compared against independent human review in this phase (worksheet provided).",
]


def _iso() -> str:
    return datetime.now(UTC).isoformat()


def _sev_max(a: str, b: str) -> str:
    return a if _RANK[a] >= _RANK[b] else b


class HciEngine:
    def __init__(
        self,
        settings: Settings,
        *,
        provider: LLMProvider | None = None,
        store: EvidenceStore | None = None,
        policy: TargetPolicy | None = None,
        is_cancelled: Callable[[], bool] = lambda: False,
    ) -> None:
        self.s = settings
        self.provider = provider
        self.store = store or EvidenceStore(settings.evidence_dir)
        self.policy = policy or TargetPolicy.from_settings(settings)
        self.is_cancelled = is_cancelled

    # ------------------------------------------------------------------ run
    async def run(self, req: HciRequest, scan_id: str | None = None) -> dict[str, Any]:
        scan_id = scan_id or str(uuid4())
        t0 = time.monotonic()
        redactor = Redactor()
        rep: dict[str, Any] = {
            "scan_id": scan_id,
            "agent": AgentId.A2_HCI.value,
            "started_at": _iso(),
            "target_url": redactor.url(req.target_url),
            "status": "running",
            "disclaimer": DISCLAIMER,
            "limitations": LIMITATIONS,
            "viewports": {k: VIEWPORTS[k] for k in req.viewports},
        }
        llm = (
            ManagedLLM(self.provider, LLMConfig.from_settings(self.s), is_cancelled=self.is_cancelled)
            if (self.provider and req.use_vision)
            else None
        )
        pages: list[PageMeasurement] = []
        vision: dict[str, Any] = {"requested": req.use_vision, "status": "not_requested", "pages": []}
        try:
            target = await acheck_url(req.target_url, self.policy)
            async with HciBrowser(
                scan_id=scan_id, target=target, policy=self.policy, store=self.store, redactor=redactor
            ) as br:
                queue = [normalize_url(u) for u in req.pages] or [normalize_url(target.url)]
                seen: set[str] = set()
                discover = not req.pages
                while queue and len(pages) < req.max_pages:
                    if self.is_cancelled():
                        rep["status"] = "cancelled"
                        break
                    if time.monotonic() - t0 > req.max_seconds:
                        rep["stop_reason"] = "max_seconds"
                        break
                    url = queue.pop(0)
                    if url in seen:
                        continue
                    seen.add(url)
                    try:
                        pm = await br.measure(
                            url, list(req.viewports), discover_links=discover and len(pages) == 0
                        )
                    except TargetNotAllowed as exc:
                        rep.setdefault("skipped_pages", []).append(
                            {"url": redactor.url(url), "reason": exc.reason}
                        )
                        continue
                    pages.append(pm)
                    if discover and len(pages) == 1:
                        queue += [u for u in pm.links if u not in seen]
                rep["blocked_requests"] = br.blocked[:50]
                rep["requests_made"] = br.requests_made
            if llm is not None and pages and rep["status"] != "cancelled":
                await self._run_vision(llm, req, scan_id, pages, redactor, vision)
            elif req.use_vision and llm is None:
                vision["status"] = (
                    "blocked: no LLM provider configured (set LLM_PROVIDER=gemini and GEMINI_API_KEY)"
                )
        except TargetNotAllowed as exc:
            rep.update(status="failed", error=f"target not allowed: {exc.reason}")
        except Exception as exc:  # noqa: BLE001 - reported, never swallowed silently
            rep.update(status="failed", error=f"{type(exc).__name__}: {exc}"[:300])
        if rep["status"] == "running":
            rep["status"] = "completed"
        findings = self.build_findings(scan_id, pages, vision, req)
        by_class = defaultdict(list)
        for f in findings:
            by_class[f.reproduction.environment["hci"]["classification"]].append(f.finding_id)
        rep.update(
            finished_at=_iso(),
            seconds=round(time.monotonic() - t0, 2),
            pages=[self._page_view(p) for p in pages],
            findings=[json.loads(f.model_dump_json()) for f in findings],
            measurable_defects=by_class["measurable_defect"],
            heuristic_recommendations=by_class["heuristic_recommendation"],
            uncertain=by_class["uncertain"],
            vision=vision,
            coverage=self._coverage(findings, vision, req),
            summary={
                "pages": len(pages),
                "measurable_defects": len(by_class["measurable_defect"]),
                "heuristic_recommendations": len(by_class["heuristic_recommendation"]),
                "uncertain": len(by_class["uncertain"]),
                "screenshots": sum(1 for p in pages for v in p.viewports.values() if v.screenshot_viewport),
                "screenshots_reused": sum(
                    1 for p in pages for v in p.viewports.values() if v.reused_screenshot
                ),
            },
            llm_usage=llm.usage_summary(self.s.llm_price_input_per_mtok, self.s.llm_price_output_per_mtok)
            if llm
            else None,
        )
        rep["_pages_raw"] = pages  # in-memory only (stripped by write_report)
        return rep

    # ------------------------------------------------------------------ vision
    async def _run_vision(
        self,
        llm: ManagedLLM,
        req: HciRequest,
        scan_id: str,
        pages: list[PageMeasurement],
        redactor: Redactor,
        vision: dict[str, Any],
    ) -> None:
        vision["status"] = "ran"
        vision["model"] = f"{llm.provider.name}:{llm.provider.model}"
        vision["images_allowed"] = req.send_screenshots
        failures = 0
        for pm in pages[: req.max_vision_pages]:
            probes = {n: v.probe for n, v in pm.viewports.items() if v.ok and v.probe}
            if not probes:
                continue
            measured = [d.title for v in pm.viewports.values() for d in v.defects_stable]
            shots = {}
            for n, v in pm.viewports.items():
                shots[n] = v.screenshot_viewport
                shots[f"{n}_full"] = v.screenshot_full
            try:
                res = await assess_page(
                    llm,
                    url=pm.url,
                    probes=probes,
                    measured=sorted(set(measured)),
                    screenshot_ids=shots,
                    store=self.store,
                    scan_id=scan_id,
                    redactor=redactor,
                    allow_images=req.send_screenshots,
                )
                vision["pages"].append({"url": pm.url, **res})
            except LLMError as exc:
                failures += 1
                vision["pages"].append(
                    {
                        "url": pm.url,
                        "error": f"{type(exc).__name__}: {exc}"[:200],
                        "accepted": [],
                        "rejected": [],
                    }
                )
                if failures >= 2:
                    vision["status"] = "degraded: repeated LLM failures, remaining pages skipped"
                    break
        if not any(p.get("accepted") is not None and not p.get("error") for p in vision["pages"]):
            vision["status"] = "failed: no page could be assessed" if vision["pages"] else vision["status"]

    # ------------------------------------------------------------------ findings
    def build_findings(
        self, scan_id: str, pages: list[PageMeasurement], vision: dict[str, Any], req: HciRequest
    ) -> list[Finding]:
        groups: dict[tuple, dict[str, Any]] = {}
        for pm in pages:
            for name, vr in pm.viewports.items():
                for d in vr.defects_stable + vr.defects_unstable:
                    sel = "" if d.check_id in PAGE_LEVEL else d.selector
                    key = (d.check_id, pm.url, sel, d.classification == "uncertain")
                    g = groups.setdefault(
                        key,
                        {
                            "defects": [],
                            "viewports": [],
                            "evidence": [],
                            "page": pm.url,
                            "severity": "cosmetic",
                        },
                    )
                    g["defects"].append(d)
                    g["viewports"].append(name)
                    g["severity"] = _sev_max(g["severity"], d.severity)
                    for e in (vr.screenshot_viewport, vr.snapshot_evidence):
                        if e and e not in g["evidence"]:
                            g["evidence"].append(e)
                if vr.extras.get("contrast_unmeasurable_elements"):
                    key = ("color.contrast.unmeasurable", pm.url, "", True)
                    g = groups.setdefault(
                        key,
                        {
                            "defects": [],
                            "viewports": [],
                            "evidence": [],
                            "page": pm.url,
                            "severity": "minor",
                            "unknown": vr.extras["contrast_unmeasurable_elements"],
                        },
                    )
                    g["viewports"].append(name)
                    if vr.screenshot_viewport and vr.screenshot_viewport not in g["evidence"]:
                        g["evidence"].append(vr.screenshot_viewport)
                if not vr.ok:
                    key = ("viewport.unavailable", pm.url, name, True)
                    groups[key] = {
                        "defects": [],
                        "viewports": [name],
                        "evidence": [],
                        "page": pm.url,
                        "severity": "minor",
                        "error": vr.error,
                    }
                if vr.extras.get("probe_truncated"):
                    groups[("probe.truncated", pm.url, name, True)] = {
                        "defects": [],
                        "viewports": [name],
                        "evidence": [],
                        "page": pm.url,
                        "severity": "cosmetic",
                    }
        findings: list[Finding] = []
        for (check_id, page, _sel, uncertain), g in groups.items():
            findings.append(self._finding(scan_id, check_id, page, g, uncertain))
        for pv in vision.get("pages", []):
            for it in pv.get("accepted", []):
                findings.append(self._vision_finding(scan_id, pv["url"], it, vision.get("model", "")))
        return findings

    def _finding(self, scan_id: str, check_id: str, page: str, g: dict[str, Any], uncertain: bool) -> Finding:
        vps = sorted(set(g["viewports"]), key=lambda v: list(VIEWPORTS).index(v))
        if check_id == "color.contrast.unmeasurable":
            return self._mk(
                scan_id,
                "uncertain",
                page,
                "Text over image/gradient: contrast could not be measured",
                f"{g['unknown']} text element(s) sit on an image or gradient background; a contrast ratio needs a solid colour, so "
                "no verdict is given. Check them manually.",
                "minor",
                0.3,
                g["evidence"],
                vps,
                "color.contrast",
                {"uncertain_reason": "background is an image/gradient"},
                "",
                [],
                "non-measurable background",
            )
        if check_id == "viewport.unavailable":
            return self._mk(
                scan_id,
                "uncertain",
                page,
                f"Page could not be evaluated at {vps[0]} width",
                f"The page did not load/measure at this viewport ({g.get('error')}); responsive behaviour is unknown.",
                "minor",
                0.3,
                [],
                vps,
                "layout.horizontal_scroll",
                {"error": g.get("error")},
                "",
                [],
                "evaluation failed",
            )
        if check_id == "probe.truncated":
            return self._mk(
                scan_id,
                "uncertain",
                page,
                f"Large page: only the first 700 elements were measured at {vps[0]}",
                "Defects beyond the measured elements may be missing.",
                "cosmetic",
                0.3,
                [],
                vps,
                "layout.overlap",
                {},
                "",
                [],
                "partial measurement",
            )
        d: UIDefect = max(g["defects"], key=lambda x: _RANK[x.severity])
        rule = CHECK_BY_ID[check_id]
        cls = (
            "uncertain"
            if uncertain
            else (
                "measurable_defect" if d.classification == "measurable_defect" else "heuristic_recommendation"
            )
        )
        conf = {"measurable_defect": 0.9, "heuristic_recommendation": 0.4, "uncertain": 0.3}[cls]
        extra_note = []
        if d.check_id == "layout.horizontal_scroll" and "desktop" not in vps and cls != "uncertain":
            extra_note.append(
                "Responsive layout failure: the page fits at desktop width but not at the listed smaller widths."
            )
        fix = fix_for(check_id, d.measurement, d.selector)
        title = d.title
        if check_id == "layout.horizontal_scroll":
            title = f"Horizontal scrolling at {', '.join(vps)} width"
        elif len(vps) > 1:
            title = re.sub(r" at (desktop|tablet|mobile)$", "", title)
        return self._mk(
            scan_id,
            cls,
            page,
            title,
            d.explanation + (" " + " ".join(extra_note) if extra_note else ""),
            g["severity"],
            conf,
            g["evidence"],
            vps,
            check_id,
            d.measurement,
            d.selector,
            d.elements,
            rule.rule,
            fix=fix,
            notes=d.notes + extra_note,
            basis="deterministic_measurement"
            if cls == "measurable_defect"
            else ("rule_metric" if cls == "heuristic_recommendation" else "unstable_measurement"),
        )

    def _mk(
        self,
        scan_id: str,
        cls: str,
        page: str,
        title: str,
        desc: str,
        sev: str,
        conf: float,
        evidence: list[str],
        vps: list[str],
        check_id: str,
        measurement: dict[str, Any],
        selector: str,
        elements: list[Any],
        rule: str,
        fix: dict[str, Any] | None = None,
        notes: list[str] | None = None,
        basis: str = "deterministic_measurement",
    ) -> Finding:
        chk = CHECK_BY_ID.get(check_id)
        heur = [{"id": h, "name": HEURISTIC_BY_ID[h].name} for h in (chk.heuristics if chk else ())]
        tag = {
            "measurable_defect": "UI defect",
            "heuristic_recommendation": "Heuristic observation",
            "uncertain": "Uncertain",
        }[cls]
        kind = {
            "measurable_defect": "ui_defect",
            "heuristic_recommendation": "heuristic",
            "uncertain": "uncertain",
        }[cls]
        rule_source = chk.rule_source if chk else ""
        return Finding(
            scan_id=scan_id,
            title=f"[{tag}] {title}"[:200],
            description=f"{desc}\n\nViewports: {', '.join(vps)}. Class: {cls.replace('_', ' ')}"
            f"{' (basis: ' + basis.replace('_', ' ') + ')' if basis else ''}. {DISCLAIMER}",
            category=FindingCategory.UX,
            source_agent=AgentId.A2_HCI,
            severity=SEVERITY[sev],
            confidence=conf,
            affected_resource=page,
            evidence_ids=evidence[:8],
            reproduction=ReproductionInfo(
                steps=[
                    f"Open {page} in a {VIEWPORTS[v]['width']}x{VIEWPORTS[v]['height']} viewport"
                    for v in vps[:3]
                ],
                expected=rule or "see rubric",
                actual=json.dumps({k: v for k, v in measurement.items() if k != "headings"}, default=str)[
                    :300
                ],
                environment={
                    "kind": kind,
                    "hci": {
                        "classification": cls,
                        "check_id": check_id,
                        "rule": rule,
                        "rule_source": rule_source,
                        "heuristics": heur,
                        "viewports": vps,
                        "selector": selector,
                        "elements": elements[:6],
                        "measurement": measurement,
                        "notes": notes or [],
                        "basis": basis,
                        "fix": fix,
                        "paths": [urlsplit(page).path or "/"],
                        "disclaimer": DISCLAIMER,
                        "human_usability_test": False,
                    },
                },
            ),
            validation_status=ValidationStatus.INCONCLUSIVE
            if cls == "uncertain"
            else ValidationStatus.UNVALIDATED,
            repair_eligible=False,  # UX findings are never auto-eligible; see repair_bridge for the approved path
        )

    def _vision_finding(self, scan_id: str, page: str, it: dict[str, Any], model: str) -> Finding:
        cls = it["classification"]
        evidence = [it["screenshot_evidence_id"]] if it.get("screenshot_evidence_id") else []
        f = self._mk(
            scan_id,
            cls,
            page,
            f"{it['heuristic_id']} {it['heuristic']}: {it['observation'][:90]}",
            f"{it['observation']}\n\nWhy it matters ({it['heuristic_id']} {it['heuristic']}): {it['justification']}\n\nRecommendation: {it['recommendation']}",
            it["severity"],
            it["confidence"],
            evidence,
            [it["viewport"]],
            "vision." + it["heuristic_id"],
            {},
            it["selector"],
            [],
            "Nielsen heuristic " + it["heuristic_id"],
            fix={
                "suggestion": it["recommendation"],
                "css_hint": None,
                "auto_repair_candidate": False,
                "scope": "design_recommendation",
            },
            basis="vision_model",
        )
        hci = f.reproduction.environment["hci"]
        hci["heuristics"] = [{"id": it["heuristic_id"], "name": it["heuristic"]}]
        hci["vision"] = {
            "model": model,
            "screenshot_ref": it["screenshot_ref"],
            "element_ref": it["element_ref"],
            "justification": it["justification"],
            "observation": it["observation"],
        }
        hci["rule_source"] = (
            "Nielsen's 10 usability heuristics (expert judgement by a vision model; not a usability test)"
        )
        return f

    # ------------------------------------------------------------------ views
    @staticmethod
    def _page_view(p: PageMeasurement) -> dict[str, Any]:
        return {
            "url": p.url,
            "title": p.title,
            "viewports": {
                n: {
                    "ok": v.ok,
                    "error": v.error,
                    "status": v.status,
                    "screenshot_viewport": v.screenshot_viewport,
                    "screenshot_full": v.screenshot_full,
                    "reused_screenshot": v.reused_screenshot,
                    "snapshot": v.snapshot_evidence,
                    "stable_defects": len(v.defects_stable),
                    "unstable_defects": len(v.defects_unstable),
                    "legit_notes": v.extras.get("notes", [])[:6],
                    "legitimate_layer_overlaps_ignored": v.extras.get("legitimate_layer_overlaps_ignored", 0),
                    "focus_tested": len(v.focus),
                }
                for n, v in p.viewports.items()
            },
        }

    @staticmethod
    def _coverage(findings: list[Finding], vision: dict[str, Any], req: HciRequest) -> dict[str, Any]:
        out: dict[str, Any] = {"heuristics": {}, "parameters": {}}
        vision_ran = vision.get("status") == "ran" or str(vision.get("status", "")).startswith("degraded")
        for h in HEURISTICS:
            n_vis = sum(
                1
                for p in vision.get("pages", [])
                for it in p.get("accepted", [])
                if it["heuristic_id"] == h.id
            )
            out["heuristics"][h.id] = {
                "name": h.name,
                "automated_checks": list(h.automated_checks),
                "vision_status": ("assessed" if vision_ran else "not run"),
                "vision_items": n_vis,
                "not_assessable_reported": any(
                    h.id in p.get("not_assessable", []) for p in vision.get("pages", [])
                ),
            }
        for pname, d in PARAMETERS.items():
            out["parameters"][pname] = {"checks": list(d["checks"]), "heuristics": list(d["heuristics"])}  # type: ignore[call-overload]
        return out


def write_report(settings: Settings, rep: dict[str, Any]) -> Path:
    d = Path(settings.reports_dir)
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"hci_{rep['scan_id']}.json"
    clean = {k: v for k, v in rep.items() if not k.startswith("_")}
    p.write_text(json.dumps(clean, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    return p
