"""MobSF (Android) adapter INTERFACE for Phase 7.

Phase 6B prepares the contract only: a provider-neutral `MobileScanner` protocol, a normalized result model and a `MobsfAdapter` that knows
how to describe itself and reports itself as UNAVAILABLE. It performs no upload, no scan and returns no findings: APK analysis is
integrated in Phase 7 and nothing here pretends otherwise. The REST paths below are the documented MobSF REST API v1 endpoints and have
NOT been exercised against a live MobSF in this phase.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

from app.schemas import Severity

MOBSF_ENDPOINTS = {  # documented MobSF REST API v1 (unverified here)
    "upload": "/api/v1/upload",
    "scan": "/api/v1/scan",
    "report_json": "/api/v1/report_json",
    "delete": "/api/v1/delete_scan",
}


class MobileScannerUnavailable(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class MobileFinding(BaseModel):
    """Normalized form of one MobSF/other mobile scanner result. Original ids/severity/confidence are preserved, as for ZAP alerts."""

    model_config = ConfigDict(extra="forbid")
    scanner: str
    original_id: str
    title: str
    original_severity: str
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    affected_component: str  # manifest entry, class, file ...
    evidence: str = ""  # sanitized
    cwe: str | None = None
    classification: Literal["potential_weakness", "confirmed_issue"] = "potential_weakness"


class MobileScanResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scanner: str
    scanner_version: str = ""
    status: Literal["completed", "failed", "unavailable"]
    findings: list[MobileFinding] = Field(default_factory=list)
    reason: str = ""


@runtime_checkable
class MobileScanner(Protocol):
    name: str

    def availability(self) -> tuple[bool, str]: ...

    async def scan_apk(
        self, apk_path: str, *, scan_id: str, is_cancelled: Callable[[], bool] = ...
    ) -> MobileScanResult: ...


class MobsfAdapter:
    name = "mobsf"

    def __init__(self, base_url: str = "", api_key: str = "") -> None:
        self.base_url, self._api_key = base_url, api_key

    def availability(self) -> tuple[bool, str]:
        return (
            False,
            "MobSF/APK analysis is not integrated yet: it is planned for Phase 7 (this phase only defines the adapter interface)",
        )

    async def scan_apk(
        self, apk_path: str, *, scan_id: str, is_cancelled: Callable[[], bool] = lambda: False
    ) -> MobileScanResult:
        ok, reason = self.availability()
        if not ok:
            raise MobileScannerUnavailable(reason)
        raise MobileScannerUnavailable(reason)  # pragma: no cover - reserved for Phase 7


def get_mobile_scanner(settings=None) -> MobsfAdapter:  # noqa: ANN001
    return MobsfAdapter(
        getattr(settings, "mobsf_url", "") if settings else "",
        getattr(settings, "mobsf_api_key", "") if settings else "",
    )
