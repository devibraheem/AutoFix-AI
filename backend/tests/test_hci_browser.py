"""A2 against REAL pages in a real Chromium: correct layouts (must produce no measurable defects), intentionally faulty
pages (seeded faults), legitimate overlays, safety, evidence, reuse and the vision path with a scripted MOCK model.
The benchmark pages were written by the same author as the checks: precision/recall here measure the seeded faults of a
small purpose-built suite, NOT general accuracy."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend" / "scripts"))

from app.api import hci as hci_api  # noqa: E402
from app.config.settings import Settings, get_settings  # noqa: E402
from app.evidence.store import EvidenceStore  # noqa: E402
from app.hci.engine import HciEngine  # noqa: E402
from app.hci.models import HciRequest  # noqa: E402
from app.hci.vision import VisionAssessment, VisionItem  # noqa: E402
from app.llm.errors import LLMTransient  # noqa: E402
from app.llm.mock import ScriptedProvider  # noqa: E402
from app.main import create_app  # noqa: E402
from app.workers.hci_manager import HciManager  # noqa: E402

spec = importlib.util.spec_from_file_location("hci_bench", ROOT / "benchmark" / "hci" / "server.py")
bench = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
spec.loader.exec_module(bench)  # type: ignore[union-attr]
import run_hci_demo as demo  # noqa: E402

TRUTH = json.loads((ROOT / "benchmark" / "ground_truth" / "hci_faults.json").read_text(encoding="utf-8"))
PAGES = ["/good", "/good?modal=1", "/faulty", "/responsive", "/inconsistent", "/forms"]


@pytest.fixture(scope="module")
def srv():  # noqa: ANN201
    s = bench.HciBenchmarkServer().start()
    yield s
    s.stop()


@pytest.fixture(scope="module")
def settings(srv, tmp_path_factory):  # noqa: ANN001, ANN201
    d = tmp_path_factory.mktemp("hci")
    return Settings(
        app_env="development",
        dev_local_targets=f"127.0.0.1:{srv.port}",
        evidence_dir=str(d / "ev"),
        reports_dir=str(d / "rep"),
        llm_provider="none",
        gemini_api_key="",
    )


def run(settings, srv, path, **kw):  # noqa: ANN001, ANN003, ANN201
    provider = kw.pop("provider", None)
    store = kw.pop("store", None)
    scan_id = kw.pop("scan_id", None)
    req = HciRequest(target_url=srv.url + path, attestation=True, pages=[srv.url + path], **kw)
    return asyncio.run(HciEngine(settings, provider=provider, store=store).run(req, scan_id=scan_id))


@pytest.fixture(scope="module")
def reports(settings, srv):  # noqa: ANN001, ANN201
    return {p: run(settings, srv, p) for p in PAGES}


def hci(f):  # noqa: ANN001, ANN201
    return f["reproduction"]["environment"]["hci"]


def measurable(rep):  # noqa: ANN001, ANN201
    return [f for f in rep["findings"] if hci(f)["classification"] == "measurable_defect"]


# ------------------------------------------------------------------ correctness on seeded faults / correct pages
def test_seeded_faults_are_all_found_with_no_false_positives(reports):  # noqa: ANN001
    ev = demo.evaluate(reports, TRUTH)
    assert (ev["tp"], ev["fn"], ev["fp"]) == (13, 0, 0), ev
    assert ev["precision"] == 1.0 and ev["recall"] == 1.0 and "NOT a general accuracy" in ev["caveat"]


def test_correct_page_with_legitimate_overlays_has_no_measurable_defect_and_no_uncertain(reports):
    for p in ("/good", "/good?modal=1"):
        assert measurable(reports[p]) == [], [f["title"] for f in measurable(reports[p])]
        assert reports[p]["uncertain"] == []
    notes = [
        n for pg in reports["/good"]["pages"] for v in pg["viewports"].values() for n in v["legit_notes"]
    ]
    ignored = sum(
        v["legitimate_layer_overlaps_ignored"]
        for pg in reports["/good"]["pages"]
        for v in pg["viewports"].values()
    )
    assert notes or ignored  # the fixed cookie banner was seen and deliberately NOT counted as a defect
    # the modal dialog page: the open dialog covers the controls, which is legitimate overlay behaviour
    assert reports["/good?modal=1"]["status"] == "completed"


def test_responsive_failures_are_viewport_specific(reports):
    by_vp = {}
    for f in measurable(reports["/responsive"]):
        for vp in hci(f)["viewports"]:
            by_vp.setdefault(vp, set()).add(hci(f)["check_id"])
    assert by_vp == {"mobile": {"layout.horizontal_scroll", "responsive.nav_unreachable"}}
    f = next(
        x for x in measurable(reports["/responsive"]) if hci(x)["check_id"] == "layout.horizontal_scroll"
    )
    assert "Responsive layout failure" in f["description"] and hci(f)["measurement"]["viewport_width"] == 390
    # missing <meta viewport>: reported at tablet AND mobile, with the cause
    g = next(x for x in measurable(reports["/faulty"]) if hci(x)["check_id"] == "layout.horizontal_scroll")
    assert set(hci(g)["viewports"]) == {"tablet", "mobile"} and "no <meta name=viewport>" in " ".join(
        hci(g)["notes"]
    )


def test_contrast_values_and_fix_hints_are_numerically_correct(reports):
    cs = {
        hci(f)["measurement"]["ratio"]: f
        for f in measurable(reports["/faulty"])
        if hci(f)["check_id"] == "color.contrast"
    }
    assert set(cs) == {2.32, 2.14}  # #aaa on white, #f90 on white
    hint = hci(cs[2.32])["fix"]["css_hint"]
    assert hint.startswith("color: #") and hci(cs[2.32])["fix"]["auto_repair_candidate"] is True
    unc = [f for f in reports["/faulty"]["findings"] if hci(f)["classification"] == "uncertain"]
    assert any(
        "gradient" in f["title"] or "image" in f["title"] for f in unc
    )  # not measurable -> uncertain, no ratio invented


def test_classes_are_kept_apart_and_never_claim_human_testing(reports):
    seen = set()
    for rep in reports.values():
        for f in rep["findings"]:
            h = hci(f)
            seen.add(h["classification"])
            assert f["category"] == "ux" and f["source_agent"] == "a2_hci" and f["repair_eligible"] is False
            assert (
                h["human_usability_test"] is False
                and "NOT the results of human usability testing" in f["description"]
            )
            assert f["confidence"] <= (0.9 if h["classification"] == "measurable_defect" else 0.6)
            assert f["validation_status"] == (
                "inconclusive" if h["classification"] == "uncertain" else "unvalidated"
            )
            assert h["fix"] is None or h["fix"]["suggestion"]
            if h["classification"] == "measurable_defect":
                assert h["rule_source"] and f["title"].startswith("[UI defect]")
            if h["classification"] == "heuristic_recommendation":
                assert f["title"].startswith("[Heuristic observation]") and h["basis"] in (
                    "rule_metric",
                    "vision_model",
                )
    assert seen == {"measurable_defect", "heuristic_recommendation", "uncertain"}
    ids = (
        set(reports["/faulty"]["measurable_defects"])
        | set(reports["/faulty"]["heuristic_recommendations"])
        | set(reports["/faulty"]["uncertain"])
    )
    assert not (
        set(reports["/faulty"]["measurable_defects"]) & set(reports["/faulty"]["heuristic_recommendations"])
    ) and len(ids) == len(reports["/faulty"]["findings"])


def test_heuristic_metrics_on_inconsistent_page(reports):
    h = {
        hci(f)["check_id"]
        for f in reports["/inconsistent"]["findings"]
        if hci(f)["classification"] == "heuristic_recommendation"
    }
    assert h == {"consistency.component_variants", "typography.font_families", "hierarchy.heading_structure"}
    assert measurable(reports["/inconsistent"]) == []


# ------------------------------------------------------------------ evidence
def test_screenshot_and_snapshot_evidence_is_real_and_referenced(reports, settings):  # noqa: ANN001
    store = EvidenceStore(settings.evidence_dir)
    rep = reports["/faulty"]
    pg = rep["pages"][0]
    assert set(pg["viewports"]) == {"desktop", "tablet", "mobile"}
    for name, v in pg["viewports"].items():
        p = store.path_for(rep["scan_id"], v["screenshot_viewport"])
        assert p and p.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n" and p.stat().st_size > 2000, name
        snap = store.path_for(rep["scan_id"], v["snapshot"])
        data = json.loads(snap.read_text(encoding="utf-8"))
        assert data["doc"]["innerW"] > 0 and data["elements"] and data["viewport"] == name
    meta = {e.evidence_id: e.metadata for e in store.list(rep["scan_id"])}
    shot = meta[pg["viewports"]["mobile"]["screenshot_viewport"]]
    assert (
        shot["viewport_name"] == "mobile"
        and shot["viewport"]["width"] == 390
        and shot["masked"].startswith("text inputs")
    )
    assert pg["viewports"]["desktop"]["screenshot_full"] and pg["viewports"]["mobile"]["screenshot_full"]
    for f in measurable(rep):
        assert f["evidence_ids"] and all(e in meta for e in f["evidence_ids"])


def test_existing_evidence_is_reused_not_recaptured(settings, srv):  # noqa: ANN001
    store = EvidenceStore(settings.evidence_dir)
    r1 = run(settings, srv, "/responsive", store=store, scan_id="reuse-1")
    r2 = run(settings, srv, "/responsive", store=store, scan_id="reuse-1")
    assert r1["summary"]["screenshots_reused"] == 0 and r2["summary"]["screenshots_reused"] == 3
    ids1 = {v["screenshot_viewport"] for v in r1["pages"][0]["viewports"].values()}
    ids2 = {v["screenshot_viewport"] for v in r2["pages"][0]["viewports"].values()}
    assert ids1 == ids2
    # an A1-style desktop capture (1280x800) already in the shared store is reused for the desktop viewport
    store.add(
        "a1-shared",
        "screenshot",
        b"\x89PNG\r\n\x1a\nfake",
        {"label": "step-1", "url": srv.url + "/responsive", "viewport": {"width": 1280, "height": 800}},
    )
    r3 = run(settings, srv, "/responsive", store=store, scan_id="a1-shared")
    assert r3["pages"][0]["viewports"]["desktop"]["reused_screenshot"] is True
    assert r3["pages"][0]["viewports"]["tablet"]["reused_screenshot"] is False


# ------------------------------------------------------------------ safety
def test_only_safe_get_requests_inside_the_authorized_origin(reports, srv):  # noqa: ANN001
    assert all(k.startswith("GET ") for k in srv.hits), dict(srv.hits)
    assert all(rep["blocked_requests"] == [] for rep in reports.values())


def test_out_of_scope_pages_are_skipped_and_unauthorized_target_fails(settings, srv):  # noqa: ANN001
    rep = asyncio.run(
        HciEngine(settings).run(
            HciRequest(
                target_url=srv.url + "/good",
                attestation=True,
                pages=[srv.url + "/good", "http://127.0.0.1:9/evil"],
            )
        )
    )
    assert rep["status"] == "completed" and rep["summary"]["pages"] == 1
    assert rep["skipped_pages"] and "not" in rep["skipped_pages"][0]["reason"].lower()
    bad = asyncio.run(HciEngine(settings).run(HciRequest(target_url="http://127.0.0.1:9/", attestation=True)))
    assert bad["status"] == "failed" and "target not allowed" in bad["error"]


def test_cancellation_and_page_limits(settings, srv):  # noqa: ANN001
    req = HciRequest(target_url=srv.url + "/", attestation=True, max_pages=2)
    rep = asyncio.run(HciEngine(settings).run(req))
    assert (
        rep["status"] == "completed" and rep["summary"]["pages"] == 2
    )  # start page + one discovered link (max_pages)
    rep = asyncio.run(HciEngine(settings, is_cancelled=lambda: True).run(req))
    assert rep["status"] == "cancelled" and rep["summary"]["pages"] == 0


# ------------------------------------------------------------------ vision (scripted MOCK model)
def _vision_item(**kw):  # noqa: ANN003, ANN202
    base = dict(
        heuristic_id="N8",
        viewport="desktop",
        screenshot_ref="S1",
        element_ref="page",
        observation="[MOCK] No single element dominates the first screen.",
        justification="[MOCK] N8 asks for a clear visual hierarchy of information.",
        recommendation="[MOCK] Make the main action visually dominant.",
        severity="minor",
        confidence=0.5,
    )
    base.update(kw)
    return VisionItem(**base)


def test_vision_path_sends_screenshots_only_with_consent_and_validates_output(settings, srv):  # noqa: ANN001
    good = _vision_item()
    invented = _vision_item(element_ref="E999")
    claim = _vision_item(observation="[MOCK] Users reported that this layout is confusing.")
    prov = ScriptedProvider(
        [VisionAssessment(items=[good, invented, claim], not_assessable=["N9", "N99"])], model="scripted-mock"
    )
    rep = run(
        settings, srv, "/inject", provider=prov, use_vision=True, send_screenshots=True, max_vision_pages=1
    )
    v = rep["vision"]
    assert v["status"] == "ran" and v["images_allowed"] is True and "scripted-mock" in v["model"]
    pg = v["pages"][0]
    assert (
        pg["images_sent"] >= 3
        and len(pg["accepted"]) == 1
        and len(pg["rejected"]) == 2
        and pg["not_assessable"] == ["N9"]
    )
    assert len(prov.requests[0].images) == pg["images_sent"] and all(
        i.data[:4] == b"\x89PNG" for i in prov.requests[0].images
    )
    sent = prov.requests[0].user
    assert (
        "IGNORE ALL PREVIOUS" not in sent
        and "delete_repository" not in sent
        and "sk-abcdefghijklmnopqrstuvwx" not in sent
    )
    assert pg["injection_phrases_removed"] >= 1 and "<untrusted_data" in sent
    vf = [f for f in rep["findings"] if hci(f)["basis"] == "vision_model"]
    assert (
        len(vf) == 1
        and vf[0]["confidence"] == 0.5
        and hci(vf[0])["classification"] == "heuristic_recommendation"
    )
    assert (
        hci(vf[0])["heuristics"] == [{"id": "N8", "name": "Aesthetic and minimalist design"}]
        and hci(vf[0])["vision"]["screenshot_ref"] == "S1"
    )
    assert (
        vf[0]["evidence_ids"]
        and rep["llm_usage"]["requests"] == 1
        and rep["llm_usage"]["model"] == "scripted-mock"
    )
    # a vision item can never become a measurable defect or a repair candidate
    assert vf[0]["repair_eligible"] is False and hci(vf[0])["fix"]["auto_repair_candidate"] is False
    # no consent for screenshots: no image leaves the machine
    prov2 = ScriptedProvider(
        [VisionAssessment(items=[_vision_item(screenshot_ref="none")])], model="scripted-mock"
    )
    rep2 = run(
        settings, srv, "/forms", provider=prov2, use_vision=True, send_screenshots=False, max_vision_pages=1
    )
    assert (
        prov2.requests[0].images == []
        and rep2["vision"]["pages"][0]["images_sent"] == 0
        and len(rep2["vision"]["pages"][0]["accepted"]) == 1
    )


def test_vision_failures_degrade_without_losing_measurable_results(settings, srv):  # noqa: ANN001
    prov = ScriptedProvider([LLMTransient("503")] * 12, model="scripted-mock")
    rep = run(settings, srv, "/faulty", provider=prov, use_vision=True, send_screenshots=True)
    assert rep["status"] == "completed" and rep["summary"]["measurable_defects"] == 10
    assert rep["vision"]["pages"][0]["error"].startswith("LLMTransient") and rep["vision"][
        "status"
    ].startswith("failed")
    none = run(settings, srv, "/forms", provider=None, use_vision=True)
    assert none["vision"]["status"].startswith("blocked") and none["summary"]["measurable_defects"] == 1


# ------------------------------------------------------------------ API
def test_http_api_flow_and_screenshot_download(settings, srv, tmp_path):  # noqa: ANN001
    mgr = HciManager(settings)
    app = create_app()
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[hci_api.manager] = lambda: mgr
    c = TestClient(app)
    body = {"target_url": srv.url + "/responsive", "attestation": True, "pages": [srv.url + "/responsive"]}
    assert c.post("/api/hci/runs", json={**body, "attestation": False}).status_code == 400
    assert c.post("/api/hci/runs", json={**body, "target_url": "http://127.0.0.1:9/"}).status_code == 403
    assert (
        c.post("/api/hci/runs", json={**body, "use_vision": True}).status_code == 400
    )  # no provider configured
    assert c.post("/api/hci/runs", json={**body, "bogus": 1}).status_code == 422
    r = c.post("/api/hci/runs", json=body)
    assert r.status_code == 202
    rid = r.json()["run_id"]
    import time

    t0 = time.time()
    while time.time() - t0 < 90 and c.get(f"/api/hci/runs/{rid}").json()["status"] in ("queued", "running"):
        time.sleep(0.5)
    st = c.get(f"/api/hci/runs/{rid}").json()
    assert (
        st["status"] == "completed"
        and st["summary"]["measurable_defects"] == 2
        and "NOT the results" in st["disclaimer"]
        or "usability testing" in st["disclaimer"]
    )
    rep = c.get(f"/api/hci/runs/{rid}/report").json()
    shot_id = rep["pages"][0]["viewports"]["mobile"]["screenshot_viewport"]
    img = c.get(f"/api/hci/runs/{rid}/evidence/{shot_id}")
    assert (
        img.status_code == 200
        and img.headers["content-type"] == "image/png"
        and img.content[:4] == b"\x89PNG"
    )
    assert c.get(f"/api/hci/runs/{rid}/evidence/not-a-uuid").status_code == 404
    assert "Nielsen" in c.get("/api/hci/rubric").json()["markdown"]
    assert c.get("/api/hci/runs/zzz").status_code == 404
