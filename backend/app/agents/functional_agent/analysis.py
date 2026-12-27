"""Turns raw browser observations into deduplicated *suspected* findings.

Policy: every finding is `unvalidated`. Nothing here claims a confirmed bug - confirming is A5's job
(AIBV). A single failed request or an unexpected status code on an unknown business rule gets low
confidence and a description that says so.
"""

from __future__ import annotations

import re
from collections import OrderedDict
from urllib.parse import urlsplit

from app.evidence.collector import Observation
from app.schemas import AgentId, Finding, FindingCategory, ReproductionInfo, Severity, ValidationStatus

MAX_EVIDENCE_PER_FINDING = 10
_DIGITS = re.compile(r"\d+")


def _path(url: str) -> str:
    p = urlsplit(url)
    return f"{p.netloc}{p.path}"


def _msg_key(msg: str) -> str:
    return _DIGITS.sub("N", msg.strip().splitlines()[0] if msg.strip() else "")[:200]


def dedup_key(o: Observation) -> tuple:
    k = o.kind
    if k in ("http_error", "api_error", "resource_error"):
        return (k, o.extra.get("status"), o.extra.get("method"), _path(o.url))
    if k == "request_failed":
        return (k, _path(o.url), o.extra.get("failure"))
    if k in ("js_exception", "console_error"):
        return (k, _msg_key(o.message))
    if k == "nav_failure":
        return (k, _path(o.url))
    if k == "assertion_failed":
        return (k, o.extra.get("scenario"), o.extra.get("assertion"))
    return (k, _path(o.url), _msg_key(o.message))


def _classify(o: Observation, count: int) -> tuple[FindingCategory, Severity, float, str]:
    """(category, severity, confidence, title). Confidence is capped well below certainty."""
    status = o.extra.get("status") or 0
    rtype = o.extra.get("resource_type", "")
    k = o.kind
    bump = 0.1 if count >= 2 else 0.0
    if k == "http_error":
        if status >= 500:
            return (
                FindingCategory.FUNCTIONAL,
                Severity.HIGH,
                0.6 + bump,
                f"Page returns HTTP {status}: {_path(o.url)}",
            )
        if status in (401, 403):
            return (
                FindingCategory.FUNCTIONAL,
                Severity.LOW,
                0.25,
                f"Page requires authorization (HTTP {status}): {_path(o.url)}",
            )
        title = "Broken link" if o.extra.get("referrer_path") else "Page not reachable"
        return (
            FindingCategory.FUNCTIONAL,
            Severity.MEDIUM,
            0.65 + bump,
            f"{title} (HTTP {status}): {_path(o.url)}",
        )
    if k == "api_error":
        if status >= 500:
            return (
                FindingCategory.FUNCTIONAL,
                Severity.HIGH,
                0.55 + bump,
                f"API request fails with HTTP {status}: {_path(o.url)}",
            )
        if status in (401, 403):
            return (
                FindingCategory.FUNCTIONAL,
                Severity.LOW,
                0.25,
                f"API request unauthorized (HTTP {status}): {_path(o.url)}",
            )
        return (
            FindingCategory.FUNCTIONAL,
            Severity.MEDIUM,
            0.45 + bump,
            f"API request fails with HTTP {status}: {_path(o.url)}",
        )
    if k == "resource_error":
        sev = Severity.LOW if rtype in ("image", "media", "font") else Severity.MEDIUM
        return (
            FindingCategory.FUNCTIONAL,
            sev,
            0.55 + bump,
            f"Missing resource ({rtype or 'resource'}, HTTP {status}): {_path(o.url)}",
        )
    if k == "request_failed":
        return (
            FindingCategory.FUNCTIONAL,
            Severity.MEDIUM,
            0.4 + bump,
            f"Network request failed: {_path(o.url)}",
        )
    if k == "js_exception":
        return (
            FindingCategory.RUNTIME_ERROR,
            Severity.HIGH,
            0.7,
            f"Uncaught JavaScript exception: {o.message[:90]}",
        )
    if k == "console_error":
        return FindingCategory.RUNTIME_ERROR, Severity.LOW, 0.4 + bump, f"Console error: {o.message[:90]}"
    if k == "nav_failure":
        return FindingCategory.FUNCTIONAL, Severity.HIGH, 0.5, f"Navigation failed: {_path(o.url)}"
    if k == "assertion_failed":
        return (
            FindingCategory.FUNCTIONAL,
            Severity.HIGH,
            0.6,
            f"Expected behavior not met: {o.extra.get('assertion', o.message)[:100]}",
        )
    return (
        FindingCategory.FUNCTIONAL,
        Severity.LOW,
        0.3,
        f"{k.replace('_', ' ').capitalize()}: {o.message[:90]}",
    )


def build_findings(scan_id: str, observations: list[Observation], environment: dict) -> list[Finding]:
    groups: OrderedDict[tuple, list[Observation]] = OrderedDict()
    for o in observations:
        groups.setdefault(dedup_key(o), []).append(o)
    findings: list[Finding] = []
    for group in groups.values():
        first = group[0]
        count = len(group)
        category, severity, conf, title = _classify(first, count)
        pages = sorted({o.page_url for o in group if o.page_url})
        ev_ids: list[str] = []
        for o in group:
            for e in o.evidence_ids:
                if e not in ev_ids:
                    ev_ids.append(e)
        steps = list(first.extra.get("path") or [])
        if not steps:
            steps = [f"Open {first.page_url or first.url}"]
        if first.kind == "http_error" and first.extra.get("referrer_path"):
            steps = ["Open the start page", first.extra["referrer_path"]]
        note = (
            "Observed once; this single occurrence is weak evidence and may be transient."
            if count == 1 and first.kind in ("request_failed", "api_error", "resource_error", "console_error")
            else f"Observed {count} time(s) across {len(pages) or 1} page(s)."
        )
        desc = (
            f"{first.message}\n\n{note}\nThis is a SUSPECTED defect detected from browser observations. "
            "It has not been independently validated and no business rule is assumed."
        )
        expected = first.extra.get("expected")
        actual = first.extra.get("actual")
        if first.kind in ("http_error", "api_error", "resource_error"):
            expected = expected or "Request succeeds (2xx/3xx)"
            actual = actual or f"HTTP {first.extra.get('status')}"
        elif first.kind == "js_exception":
            expected, actual = "No uncaught exceptions", first.message[:300]
        elif first.kind == "request_failed":
            expected, actual = "Request completes", str(first.extra.get("failure"))
        elif first.kind == "nav_failure":
            expected, actual = "Page loads", first.message[:300]
        findings.append(
            Finding(
                scan_id=scan_id,
                title=title[:200],
                description=desc,
                category=category,
                source_agent=AgentId.A1_FUNCTIONAL,
                severity=severity,
                confidence=round(min(conf, 0.75), 3),
                affected_resource=first.url or first.page_url,
                evidence_ids=ev_ids[:MAX_EVIDENCE_PER_FINDING],
                reproduction=ReproductionInfo(
                    steps=steps,
                    expected=expected,
                    actual=actual,
                    environment={
                        **environment,
                        "occurrences": count,
                        "pages": pages[:10],
                        "first_seen": first.timestamp,
                        "kind": first.kind,
                        # machine-readable claim, consumed by A5 (AIBV) for independent replay
                        "signature": {
                            "kind": first.kind,
                            "status": first.extra.get("status"),
                            "method": first.extra.get("method"),
                            "resource_type": first.extra.get("resource_type"),
                            "failure": first.extra.get("failure"),
                            "resource_url": first.url,
                            "page_url": first.page_url,
                            "message": first.message[:300],
                            "trigger": first.extra.get("trigger"),
                        },
                    },
                ),
                validation_status=ValidationStatus.UNVALIDATED,
                repair_eligible=False,  # only after AIBV confirms
            )
        )
    return findings
