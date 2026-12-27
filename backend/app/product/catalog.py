"""Suggested solutions for findings. Deterministic catalogue (Android suggestions reuse A6's catalogue); the text is advice, never applied automatically."""

from __future__ import annotations

from typing import Any

from app.android.repair import SUGGESTIONS

WEB = {
    "http_error": "Fix or remove the failing request, or declare the response as expected behavior if it is intended (expected status codes).",
    "api_error": "Make the endpoint return a success status for valid input, or handle the error state in the UI with a clear message and retry.",
    "resource_error": "Restore the missing file or correct its URL; remove references to resources that no longer exist.",
    "js_exception": "Open the stored console/log evidence, fix the failing code path and add a regression test for it.",
    "console_error": "Investigate the logged error; if it is expected, add it to the allowed console messages.",
    "request_failed": "Check the network target of the failed request (DNS/CORS/availability) and handle failures gracefully.",
    "nav_failure": "Check the link or route target and the server routing for this path.",
    "assertion_failed": "Compare the observed behavior with the declared expectation and fix the logic that produced it.",
}
HCI = {
    "touch_target_small": "Give the control a hit area of at least 48 x 48 dp (24 x 24 CSS px minimum on the web, WCAG 2.5.8).",
    "low_contrast_text": "Use a text/background pair with at least 4.5:1 contrast (3:1 for large text).",
    "missing_label": "Add an accessible name (aria-label / label element / accessibilityLabel).",
}


def solution_for(f: dict[str, Any]) -> dict[str, Any] | None:
    env = (f.get("reproduction") or {}).get("environment") or {}
    keys = [
        (env.get("hci") or {}).get("wtype"),
        (env.get("security") or {}).get("rule"),
        env.get("metric"),
        env.get("kind"),
        ((env.get("signature") or {}).get("kind")),
    ]
    for k in keys:
        if not k:
            continue
        if k in SUGGESTIONS:
            text, auto = SUGGESTIONS[k]
            return {"text": text, "automatic_repair_possible": auto}
        if k in HCI:
            return {"text": HCI[k], "automatic_repair_possible": False}
        if k in WEB:
            return {"text": WEB[k], "automatic_repair_possible": False}
    if f.get("category") in ("security", "performance", "ux"):
        env_key = {"security": "security", "performance": "performance", "ux": "hci"}[f["category"]]
        note = (env.get(env_key) or {}).get("recommendation") or (env.get(env_key) or {}).get("fix")
        if note:
            return {"text": str(note), "automatic_repair_possible": False}
    return None
