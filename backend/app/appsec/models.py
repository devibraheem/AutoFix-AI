"""Request models for security (A3) runs."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_HOST = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")


class AuthorizationEvidence(BaseModel):
    """Why the caller may test this site. Two accepted forms:

    * `verified_ownership`: the site serves the ownership token issued by A3 at /.well-known/autofix-security.txt
      (checked by A3 itself during the run);
    * `documented_authorization`: a reference to a written testing authorization (contract, ticket, e-mail) with the
      approver and the exact host names it covers. A3 records it; it cannot verify the document itself, so the host must
      ALSO be in the operator's authorized host list (AUTHORIZED_TARGET_HOSTS / dev allowlist).
    """

    model_config = ConfigDict(extra="forbid")

    basis: Literal["verified_ownership", "documented_authorization"]
    reference: str = Field(default="", max_length=300)  # document / ticket id
    authorized_by: str = Field(default="", max_length=200)  # person or role that granted the permission
    scope_domains: list[str] = Field(
        default_factory=list, max_length=10
    )  # exact host names covered (no wildcards)
    valid_until: datetime | None = None

    @field_validator("scope_domains")
    @classmethod
    def _hosts(cls, v: list[str]) -> list[str]:
        out = []
        for h in v:
            h = h.strip().lower()
            if not _HOST.match(h) or "*" in h:
                raise ValueError(
                    f"scope domain '{h}' must be an exact host name (no wildcards, ports or paths)"
                )
            out.append(h)
        return out

    @model_validator(mode="after")
    def _documented_fields(self) -> AuthorizationEvidence:
        if self.basis == "documented_authorization" and not (
            self.reference.strip() and self.authorized_by.strip() and self.scope_domains
        ):
            raise ValueError(
                "documented_authorization needs reference, authorized_by and at least one scope domain"
            )
        return self


class SecurityRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_url: str = Field(min_length=8, max_length=2048)
    attestation: bool = False  # caller states they are authorized to test this target
    authorization: AuthorizationEvidence | None = None
    max_pages: int = Field(default=12, ge=1, le=40)
    max_requests: int = Field(
        default=80, ge=5, le=300
    )  # hard cap on HTTP requests this run may issue through the scanner
    max_seconds: int = Field(default=300, ge=60, le=1200)
    confirm: bool = True  # independently re-observe supported findings with A3's own requests
    # send the (redacted) scanner findings to the LLM for explanation/remediation text: explicit opt-in
    use_llm: bool = False
    require_zap: bool = False  # fail instead of degrading to A3's native checks when ZAP is unavailable
