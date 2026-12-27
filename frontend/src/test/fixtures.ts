import type { AgentCapability, Finding, Scan } from '../types/api'

const agent = (id: string, requires: string[] = [], over: Partial<AgentCapability> = {}): AgentCapability => ({
  id,
  name: id,
  description: `desc ${id}`,
  platforms: ['web'],
  implemented: true,
  available: true,
  reason: null,
  requires,
  selectable: true,
  ...over,
})

export const makeAgents = (over: Record<string, Partial<AgentCapability>> = {}): AgentCapability[] =>
  [
    agent('a1_functional'),
    agent('a2_hci'),
    agent('a3_security'),
    agent('a4_performance'),
    agent('a5_validation', ['a1_functional']),
    agent('a6_repair', ['a5_validation']),
    agent('a7_verification', ['a6_repair']),
  ].map((a) => ({ ...a, ...(over[a.id] ?? {}) }))

export const makeFinding = (over: Partial<Finding> = {}): Finding => ({
  id: 'f1',
  scan_id: 's1',
  title: 'Finding',
  description: null,
  category: 'functional',
  source_agent: 'a1_functional',
  severity: 'medium',
  confidence: 0.8,
  affected_resource: null,
  evidence: [],
  reproduction: null,
  validation_status: 'unvalidated',
  repair_eligible: false,
  classification: null,
  solution: null,
  ...over,
})

export const makeScan = (over: Partial<Scan> = {}): Scan => ({
  id: 's1',
  project_id: 'p1',
  platform: 'web',
  target: 'https://example.com',
  status: 'running',
  enabled_agents: ['a1_functional'],
  created_at: '2026-01-01T00:00:00Z',
  started_at: null,
  finished_at: null,
  error: null,
  progress: { agents: [], current_step: null },
  counts: null,
  ...over,
})
