# Research methodology — Adaptive Independent Bug Validation (AIBV)

**Status: proposed methodology; nothing here is validated yet. No experimental results exist.**

## Problem
Agent-detected "bugs" are often (a) real defects, (b) mistakes of the AI agent itself, (c) transient environment failures, or (d) expected behavior. AIBV validates each suspected defect independently of the agent that reported it.

## Outcome classes
`confirmed_bug`, `agent_error`, `environment_failure`, `expected_behavior`, `inconclusive`.

## Diagnostic test prioritization (experimental heuristic)
`P(t) = G(t) / [C(t) × (1 + N(t))]`
- G: diagnostic gain (expected reduction in uncertainty about the finding's class)
- C: estimated execution cost
- N: previous attempts in the same diagnostic context

This is a heuristic under evaluation, **not** a proven or original-invention claim. Implementation: `DiagnosticTest.priority` and the generated column `validation_tests.priority`.

## Planned evaluation (later phases)
Benchmark apps with injected, known faults and ground truth in `benchmark/ground_truth`; compare AIBV against baselines (no validation; simple retry) on precision/recall of confirmed bugs, false-positive rate and cost. Results will be recorded in the `experiments` table only from real runs.
