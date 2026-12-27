"""Agent catalogue for the product UI: what exists, what can run now, and the dependency rules the server enforces (the UI can not bypass them)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.config.settings import Settings

ORDER = [
    "a1_functional",
    "a2_hci",
    "a3_security",
    "a4_performance",
    "a5_validation",
    "a6_repair",
    "a7_verification",
]


@dataclass(frozen=True)
class AgentSpec:
    id: str
    name: str
    description: str
    platforms: tuple[str, ...]
    requires: tuple[str, ...] = ()
    started_from_repair_center: bool = False
    notes: list[str] = field(default_factory=list)


SPECS: dict[str, AgentSpec] = {
    s.id: s
    for s in [
        AgentSpec(
            "a1_functional",
            "Functional Testing",
            "Explores the application and reports functional defects, errors and crashes with evidence.",
            ("web", "android"),
        ),
        AgentSpec(
            "a2_hci",
            "HCI & UX",
            "Measurable UI defects against published guidelines, plus clearly separated heuristic recommendations.",
            ("web", "android"),
        ),
        AgentSpec(
            "a3_security",
            "Security Analysis",
            "Passive web security analysis (ZAP) / static APK analysis. Potential weaknesses are never presented as confirmed exploits.",
            ("web", "android"),
        ),
        AgentSpec(
            "a4_performance",
            "Performance Testing",
            "Real Lighthouse lab measurements (web) / device startup, memory and frame statistics (Android).",
            ("web", "android"),
        ),
        AgentSpec(
            "a5_validation",
            "AIBV Validation",
            "Independent validation of suspected defects (separates real bugs from agent mistakes, environment failures and expected behavior).",
            ("web", "android"),
            requires=("a1_functional",),
        ),
        AgentSpec(
            "a6_repair",
            "Automatic Repair",
            "Suggested solutions and, for supported projects, patches that need developer approval.",
            ("web", "android"),
            requires=("a5_validation",),
            started_from_repair_center=True,
        ),
        AgentSpec(
            "a7_verification",
            "Verification",
            "Re-tests a repaired build (web re-run / standalone APK rebuild) and the regression checks.",
            ("web", "android"),
            requires=("a6_repair",),
            started_from_repair_center=True,
        ),
    ]
}


def dependency_closure(selected: list[str]) -> tuple[list[str], list[str]]:
    """Adds every (transitive) requirement. Returns (ordered full list, auto-added ids)."""
    out = set(selected)
    changed = True
    while changed:
        changed = False
        for a in list(out):
            for r in SPECS[a].requires:
                if r not in out:
                    out.add(r)
                    changed = True
    full = [a for a in ORDER if a in out]
    return full, [a for a in full if a not in selected]


def _zap_ok(settings: Settings) -> tuple[bool, str]:
    try:
        from app.appsec.zap import locate_zap

        locate_zap(settings)
        return True, ""
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {str(getattr(exc, 'reason', exc))[:120]}"


def _lighthouse_ok(settings: Settings) -> tuple[bool, str]:
    try:
        from app.perf.lighthouse import LighthouseUnavailable, locate

        locate(settings)
        return True, ""
    except LighthouseUnavailable as exc:
        return False, exc.reason
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)[:120]


def platform_status(settings: Settings, android_online: bool) -> dict[str, dict[str, tuple[bool, str]]]:
    """{agent: {platform: (available, reason)}} computed from the real installation state."""
    zap_ok, zap_why = _zap_ok(settings)
    lh_ok, lh_why = _lighthouse_ok(settings)
    off = "no Android worker with an authorized physical device is online"
    web: dict[str, tuple[bool, str]] = {
        "a1_functional": (True, ""),
        "a2_hci": (True, ""),
        "a3_security": (zap_ok, zap_why or ""),
        "a4_performance": (lh_ok, lh_why or ""),
        "a5_validation": (True, ""),
        "a6_repair": (
            False,
            "runs from the Repair Center on a validated finding (not part of a scan): run Functional Testing + AIBV first, then open Repair Center",
        ),
        "a7_verification": (
            False,
            "runs from the Repair Center on an approved repair (not part of a scan): use Start verification on the repair",
        ),
    }
    and_: dict[str, tuple[bool, str]] = {
        k: (android_online, "" if android_online else off) for k in ORDER[:5]
    }
    and_["a6_repair"], and_["a7_verification"] = web["a6_repair"], web["a7_verification"]
    return {a: {"web": web[a], "android": and_[a]} for a in ORDER}


def capabilities(
    settings: Settings, android_online: bool, queue: dict[str, Any], llm: dict[str, Any]
) -> dict[str, Any]:
    ps = platform_status(settings, android_online)
    agents = []
    for a in ORDER:
        sp = SPECS[a]
        avail = [p for p in sp.platforms if ps[a][p][0]]
        reasons = {p: ps[a][p][1] for p in sp.platforms if not ps[a][p][0]}
        agents.append(
            {
                "id": a,
                "name": sp.name,
                "description": sp.description,
                "platforms": list(sp.platforms),
                "implemented": True,
                "available": bool(avail),
                "reason": None if avail else "; ".join(f"{p}: {r}" for p, r in reasons.items()),
                "requires": list(sp.requires),
                "selectable": bool(avail) and not sp.started_from_repair_center,
                "platform_status": {
                    p: {"available": ps[a][p][0], "reason": ps[a][p][1] or None} for p in sp.platforms
                },
            }
        )
    return {
        "agents": agents,
        "integrations": {
            "llm": llm,
            "mobsf": {"configured": bool(settings.mobsf_url and settings.mobsf_api_key)},
            "queue": queue,
            "android_worker": {"online": android_online},
        },
        "limits": {
            "max_apk_mb": settings.android_max_apk_mb,
            "scan_max_agents": settings.product_scan_max_agents,
        },
    }
