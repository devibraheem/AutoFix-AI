# Agent communication flow (target design; Phase 1 implements only schemas/interfaces)

```mermaid
flowchart TD
  U[ScanRequest + authorization] --> O[LangGraph Orchestrator]
  O --> A1[A1 Functional]
  O --> A2[A2 HCI/UX]
  O --> A3[A3 Security]
  O --> A4[A4 Performance]
  A1 & A2 & A3 & A4 -->|Finding + Evidence| A5[A5 Validation - AIBV]
  A5 -->|ValidationDecision| O
  O -->|confirmed + repair_eligible + repo authorized| A6[A6 Repair]
  A6 -->|RepairPatch on branch| A7[A7 Verification]
  A7 -->|VerificationResult| O
  O --> R[Report]
```

Contracts: agents receive `ScanContext`, return `AgentResult` (findings, evidence, error, status). A5 emits `DiagnosticTest`s and a `ValidationDecision` per finding. A6 emits `RepairPatch` (diff only). A7 emits `VerificationResult`. All payloads are the Pydantic models in `backend/app/schemas`.
