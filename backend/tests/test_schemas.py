import asyncio
import re
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.agents import ALL_AGENTS
from app.schemas import (
    AgentId,
    AgentStatus,
    DiagnosticTest,
    Finding,
    FindingCategory,
    Platform,
    ScanContext,
    ScanRequest,
    Severity,
    ValidationStatus,
    models,
)

TS_FILE = Path(__file__).resolve().parents[2] / "frontend" / "src" / "types" / "autofix.ts"


def _req(**kw):
    base = dict(platform=Platform.WEB, target_url="https://example.com", project_id="p", authorization_id="a")
    base.update(kw)
    return ScanRequest(**base)


def test_scan_request_requires_target():
    with pytest.raises(ValidationError):
        _req(target_url=None)
    with pytest.raises(ValidationError):
        _req(platform=Platform.ANDROID, target_url=None)


def test_scan_request_rejects_non_http():
    with pytest.raises(ValidationError):
        _req(target_url="file:///etc/passwd")


def test_finding_has_required_fields_and_unique_ids():
    kw = dict(
        scan_id="s",
        title="t",
        category=FindingCategory.FUNCTIONAL,
        source_agent=AgentId.A1_FUNCTIONAL,
        severity=Severity.HIGH,
        confidence=0.8,
        affected_resource="https://example.com/x",
    )
    a, b = Finding(**kw), Finding(**kw)
    assert a.finding_id != b.finding_id
    assert a.validation_status == ValidationStatus.UNVALIDATED
    assert a.repair_eligible is False
    with pytest.raises(ValidationError):
        Finding(**{**kw, "confidence": 1.5})


def test_priority_formula():
    t = DiagnosticTest(
        finding_id="f", description="d", diagnostic_gain=0.8, estimated_cost=2.0, previous_attempts=1
    )
    assert t.priority == pytest.approx(0.8 / (2.0 * 2))


def test_seven_agents_registered_and_only_a1_a2_a3_a4_a5_implemented():
    assert len(ALL_AGENTS) == 7
    assert {a.agent_id for a in ALL_AGENTS} == set(AgentId)
    ctx = ScanContext(request=_req())
    for cls in ALL_AGENTS:
        if cls.agent_id in (
            AgentId.A1_FUNCTIONAL,
            AgentId.A2_HCI,
            AgentId.A3_SECURITY,
            AgentId.A4_PERFORMANCE,
            AgentId.A5_VALIDATION,
        ):
            assert cls.implemented is True
            continue
        agent = cls()
        assert agent.status == AgentStatus.UNAVAILABLE
        res = asyncio.run(agent.run(ctx))
        assert res.status == AgentStatus.UNAVAILABLE and res.error


@pytest.mark.parametrize(
    "name",
    [
        "ScanRequest",
        "ScanContext",
        "AgentResult",
        "Finding",
        "Evidence",
        "DiagnosticTest",
        "ValidationDecision",
        "RepairPatch",
        "VerificationResult",
    ],
)
def test_typescript_parity(name):
    """Every Pydantic field must exist in the matching TypeScript interface."""
    ts = TS_FILE.read_text(encoding="utf-8")
    m = re.search(rf"export interface {name} \{{(.*?)\n\}}", ts, re.S)
    assert m, f"{name} missing in autofix.ts"
    ts_fields = set(re.findall(r"^\s*(\w+)\??:", m.group(1), re.M))
    assert set(getattr(models, name).model_fields) == ts_fields
