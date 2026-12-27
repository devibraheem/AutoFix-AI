"""Normalization of scanner alerts and A3's own observations into one comparable form, and duplicate handling.

* ZAP's original alert data (plugin id, alertRef, message id, CWE/WASC, risk text, confidence text, URL, method, parameter, solution,
  reference) is preserved verbatim in a `SourceRecord`; only the evidence text is sanitized (cookie values and secrets removed).
* ZAP alerts marked "False Positive" are dropped and counted; informational alerts about the application (not a weakness) and alerts
  for rules A3 does not map are KEPT in the report (`informational_alerts`, `unmapped_alerts`) but never become findings.
* Duplicates are merged: the same weakness type on the same scope (origin for site-wide configuration, path for page-level issues) and
  the same cookie name is ONE candidate finding with all its source records, affected URLs and an occurrence count.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from app.appsec.catalog import CATALOG, ZAP_INFORMATIONAL, ZAP_PLUGIN_TO_WTYPE
from app.appsec.native import Observation
from app.evidence.redaction import Redactor
from app.schemas import Severity

SEV_RANK = {Severity.INFO: 0, Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}
ZAP_RISK = {
    "informational": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
}
# confidence of an UNCONFIRMED passive alert is capped: a passive rule is a lead, not proof
ZAP_CONFIDENCE = {"low": 0.3, "medium": 0.5, "high": 0.6, "user confirmed": 0.9}
NATIVE_CONFIDENCE = 0.6
VARIANT_TYPES = frozenset({"disclosure.version_known_vulns"})
MAX_URLS = 20
MAX_SOURCES = 60
_COOKIE_EVIDENCE = re.compile(r"(?i)(set-cookie:\s*[^=;\s]+)=[^;\r\n]*")


def sanitize_evidence(text: str | None, redactor: Redactor, limit: int = 300) -> str:
    if not text:
        return ""
    t = _COOKIE_EVIDENCE.sub(r"\1=[REDACTED]", text)
    return re.sub(r"\s+", " ", redactor.text(t)).strip()[:limit]


@dataclass
class SourceRecord:
    source: str  # "zap" | "a3_native"
    original_id: str  # ZAP pluginId or A3 check id
    name: str
    url: str
    alert_ref: str | None = None
    message_id: str | None = None
    risk: str | None = None  # ZAP's own wording, unchanged
    confidence: str | None = None
    cwe: str | None = None
    wasc: str | None = None
    method: str | None = None
    param: str | None = None
    evidence: str = ""
    other: str = ""
    solution: str = ""
    reference: str = ""
    wtype: str = ""
    severity: Severity = Severity.INFO
    score: float = 0.3

    def to_dict(self) -> dict[str, Any]:
        d = dict(self.__dict__)
        d["severity"] = self.severity.value
        return d


@dataclass
class Normalized:
    sources: list[SourceRecord] = field(default_factory=list)
    informational: list[dict[str, Any]] = field(default_factory=list)
    unmapped: list[dict[str, Any]] = field(default_factory=list)
    false_positives: int = 0
    raw_alert_count: int = 0


def normalize_zap(alerts: list[dict[str, Any]], redactor: Redactor) -> Normalized:
    n = Normalized(raw_alert_count=len(alerts))
    info_seen: dict[tuple[str, str], dict[str, Any]] = {}
    unmapped_seen: dict[tuple[str, str], dict[str, Any]] = {}
    for a in alerts:
        pid = str(a.get("pluginId", ""))
        conf = str(a.get("confidence", "")).strip().lower()
        if conf == "false positive":
            n.false_positives += 1
            continue
        brief = {
            "pluginId": pid,
            "alert": a.get("alert") or a.get("name"),
            "risk": a.get("risk"),
            "confidence": a.get("confidence"),
            "url": a.get("url"),
        }
        if pid in ZAP_INFORMATIONAL:
            info_seen.setdefault((pid, str(a.get("param", ""))), {**brief, "count": 0})["count"] += 1
            continue
        wtype = ZAP_PLUGIN_TO_WTYPE.get(pid)
        if wtype is None:
            unmapped_seen.setdefault((pid, str(a.get("alert"))), {**brief, "count": 0})["count"] += 1
            continue
        risk = str(a.get("risk", "")).strip()
        n.sources.append(
            SourceRecord(
                source="zap",
                original_id=pid,
                name=str(a.get("alert") or a.get("name") or pid)[:200],
                url=str(a.get("url", "")),
                alert_ref=str(a.get("alertRef") or "") or None,
                message_id=str(a.get("sourceMessageId") or a.get("messageId") or "") or None,
                risk=risk,
                confidence=str(a.get("confidence", "")),
                cwe=str(a.get("cweid", "")) if str(a.get("cweid", "-1")) not in ("", "-1", "0") else None,
                wasc=str(a.get("wascid", "")) if str(a.get("wascid", "-1")) not in ("", "-1", "0") else None,
                method=a.get("method") or None,
                param=str(a.get("param", "")) or None,
                evidence=sanitize_evidence(a.get("evidence"), redactor),
                other=sanitize_evidence(a.get("other"), redactor, 400),
                solution=sanitize_evidence(a.get("solution"), redactor, 600),
                reference=str(a.get("reference", ""))[:400],
                wtype=wtype,
                severity=ZAP_RISK.get(risk.lower(), CATALOG[wtype].severity),
                score=ZAP_CONFIDENCE.get(conf, 0.3),
            )
        )
    n.informational = list(info_seen.values())
    n.unmapped = list(unmapped_seen.values())
    return n


def sources_from_observations(obs: list[Observation], redactor: Redactor) -> list[SourceRecord]:
    out = []
    for o in obs:
        w = CATALOG[o.wtype]
        out.append(
            SourceRecord(
                source="a3_native",
                original_id=o.check_id or o.wtype,
                name=w.title,
                url=o.url,
                cwe=w.cwe,
                param=o.name or None,
                evidence=sanitize_evidence(o.evidence, redactor),
                other=sanitize_evidence(o.detail, redactor),
                wtype=o.wtype,
                severity=w.severity,
                score=NATIVE_CONFIDENCE,
            )
        )
    return out


def _origin(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}"


def _page_key(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}{p.path or '/'}"


@dataclass
class Candidate:
    key: str
    wtype: str
    scope_value: str  # origin (site) or normalized page URL (page)
    name: str  # cookie name for cookie.* types
    severity: Severity
    score: float
    sources: list[SourceRecord] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    occurrences: int = 0
    source_counts: dict[str, int] = field(default_factory=dict)
    variant: str = ""

    @property
    def representative_url(self) -> str:
        return self.urls[0] if self.urls else self.scope_value


def group_sources(sources: list[SourceRecord]) -> list[Candidate]:
    groups: dict[str, Candidate] = {}
    for s in sources:
        w = CATALOG[s.wtype]
        scope_value = _origin(s.url) if w.scope == "site" else _page_key(s.url)
        name = (s.param or "").lower() if s.wtype.startswith("cookie.") else ""
        # the scanner's alert name distinguishes products/libraries that share one weakness type (e.g. "PHP ..." vs "Apache ...")
        variant = s.name if s.wtype in VARIANT_TYPES else ""
        key = f"{s.wtype}|{scope_value}|{name}|{variant.lower()}"
        g = groups.get(key)
        if g is None:
            g = groups[key] = Candidate(
                key=key,
                wtype=s.wtype,
                scope_value=scope_value,
                name=name,
                severity=s.severity,
                score=s.score,
                variant=variant,
            )
        g.occurrences += 1
        g.source_counts[s.source] = g.source_counts.get(s.source, 0) + 1
        g.score = max(g.score, s.score)
        if s.url not in g.urls and len(g.urls) < MAX_URLS:
            g.urls.append(s.url)
        if len(g.sources) < MAX_SOURCES:
            g.sources.append(s)
    for g in (
        groups.values()
    ):  # the scanner's own rating wins over A3's catalog default; otherwise the highest rating
        zap = [x.severity for x in g.sources if x.source == "zap"]
        pool = zap or [x.severity for x in g.sources]
        g.severity = max(pool, key=lambda v: SEV_RANK[v])
    return sorted(groups.values(), key=lambda g: (-SEV_RANK[g.severity], g.wtype, g.scope_value, g.name))
