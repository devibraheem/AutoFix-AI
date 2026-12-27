"""Phase 7A: consistency of the Expo benchmark dataset (manifest, overlays, oracle tags, scenarios, ground-truth separation).

The expensive checks (Jest oracle on 36 variants, Metro/Hermes export) are run by benchmark/expo-apps/scripts/verify.mjs and export_check.mjs; their saved
results are checked here, so this test stays fast and needs only Node.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
EXPO = ROOT / "benchmark" / "expo-apps"
MANIFEST = ROOT / "benchmark" / "ground_truth" / "android_cases.json"
EVIDENCE = ROOT / "experiments" / "phase7a"

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")


def _manifest() -> dict:
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


def test_manifest_consistency_script_passes() -> None:
    r = subprocess.run(
        ["node", str(EXPO / "scripts" / "check_manifest.mjs")], capture_output=True, text=True, timeout=60
    )
    assert r.returncode == 0, r.stdout + r.stderr


def test_manifest_has_the_expected_coverage() -> None:
    m = _manifest()
    assert set(m["apps"]) == {"login", "shopping", "tasks", "profile", "api"}
    assert len(m["cases"]) == 31
    assert len({c["case_id"] for c in m["cases"]}) == 31
    cats = {c["category"] for c in m["cases"]}
    assert {
        "functional_defect",
        "incorrect_validation",
        "navigation_failure",
        "network_failure",
        "expected_rejection",
        "hci_measurable",
        "performance_heavy_resource",
    } <= cats
    for c in m["cases"]:
        assert c["reference_version"]["project"].endswith("__ref")
        assert c["evidence"]["reference_version_passes_all"] is True


def test_every_variant_was_verified_by_the_oracle_and_bundles() -> None:
    oracle = json.loads((EVIDENCE / "oracle_results.json").read_text(encoding="utf-8"))
    assert len(oracle["results"]) == 36 and all(r["verdict"] == "OK" for r in oracle["results"])
    bundled = 0
    for app in ("login", "shopping", "tasks", "profile", "api"):
        rep = json.loads((EVIDENCE / f"bundle_results_{app}.json").read_text(encoding="utf-8"))
        assert all(r["ok"] and r["hermes_bundle_bytes"] > 0 for r in rep["results"])
        bundled += len(rep["results"])
    assert bundled == 36


def test_scenarios_do_not_leak_the_ground_truth() -> None:
    text = (EXPO / "scenarios" / "scenarios.json").read_text(encoding="utf-8")
    for c in _manifest()["cases"]:
        assert c["case_id"] not in text
    data = json.loads(text)
    assert len(data["scenarios"]) >= 30 and all(s["steps"] and s["expected"] for s in data["scenarios"])


def test_every_apk_artifact_has_provenance_and_none_is_claimed_installed() -> None:
    d = ROOT / "benchmark" / "android-apks"
    for apk in d.glob("*.apk"):
        prov = json.loads((d / f"{apk.name}.provenance.json").read_text(encoding="utf-8"))
        assert prov["file"] == apk.name and prov["built_with"] and prov["installed_on_a_device"] is False
