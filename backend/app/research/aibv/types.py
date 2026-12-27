"""Inputs/outputs shared by the AIBV engine, tools and baselines."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from app.evidence.store import EvidenceStore
from app.schemas import Finding
from app.security.target_guard import TargetPolicy


@dataclass
class Expectations:
    """Declared expected behaviour (never inferred). Paths are matched without host; `*` wildcards allowed."""

    expected_statuses: dict[str, list[int]] = field(default_factory=dict)
    allowed_console_substrings: list[str] = field(default_factory=list)

    def statuses_for(self, path: str) -> list[int] | None:
        for pattern, statuses in self.expected_statuses.items():
            if fnmatch.fnmatchcase(path, pattern):
                return statuses
        return None


@dataclass
class ValidationContext:
    finding: Finding
    scan_report: dict[str, Any]  # the Phase-2 JSON report of the scan that produced the finding
    store: EvidenceStore
    policy: TargetPolicy
    scope_origin: str  # origin to replay against (scheme://host[:port])
    expectations: Expectations = field(default_factory=Expectations)

    @property
    def signature(self) -> dict[str, Any]:
        return dict(self.finding.reproduction.environment.get("signature") or {})

    @property
    def kind(self) -> str:
        return str(self.signature.get("kind") or self.finding.reproduction.environment.get("kind") or "")


@dataclass
class ToolResult:
    outcome: str
    details: dict[str, Any] = field(default_factory=dict)
    duration: float = 0.0


def path_of(url: str) -> str:
    return urlsplit(url).path or "/"


NETWORK_KINDS = {"http_error", "api_error", "resource_error", "request_failed"}
RUNTIME_KINDS = {"js_exception", "console_error"}
