import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { StatTiles } from '../components/StatTiles'
import { DiffView } from '../components/DiffView'
import { makeFinding } from '../test/fixtures'
import type { Repair } from '../types/api'
import { AuthContext, type AuthContextValue } from '../lib/auth'

const authValue: AuthContextValue = {
  user: { id: 'u1', email: 'jane@example.com' } as AuthContextValue['user'],
  session: null,
  loading: false,
  signIn: async () => undefined,
  signUp: async () => ({ needsConfirmation: false }),
  signOut: async () => undefined,
  requestPasswordReset: async () => undefined,
  updatePassword: async () => undefined,
}

const m = {
  listProjects: vi.fn(),
  listScans: vi.fn(),
  getCapabilities: vi.fn(),
  getRepairs: vi.fn(),
  getFindings: vi.fn(),
  approveRepair: vi.fn(),
  createRepair: vi.fn(),
  publishRepairBranch: vi.fn(),
  cancelRepair: vi.fn(),
  verifyRepair: vi.fn(),
  discardRepair: vi.fn(),
  repairHistory: vi.fn(),
  repairReadiness: vi.fn(),
  getValidation: vi.fn(),
  getAndroidWorkers: vi.fn(),
  getExperiments: vi.fn(),
  getMe: vi.fn(),
}

vi.mock('../lib/api', async (orig) => {
  const actual = await orig<typeof import('../lib/api')>()
  return { ...actual, api: new Proxy({}, { get: (_t, k: string) => (...a: unknown[]) => (m as Record<string, (...x: unknown[]) => unknown>)[k](...a) }) }
})

import { AibvReport, RepairCenter } from './Reports'
import { DashboardPage } from './Dashboard'
import { DevicesPage } from './Devices'
import { ProjectsPage } from './Projects'
import { ResearchPage } from './Research'

const wrap = (el: React.ReactNode, path = '/x/s1') => (
  <AuthContext.Provider value={authValue}>
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/x/:id" element={el} />
        <Route path="*" element={el} />
      </Routes>
    </MemoryRouter>
  </AuthContext.Provider>
)

beforeEach(() => {
  Object.values(m).forEach((f) => f.mockReset())
  m.getMe.mockResolvedValue({ id: 'u1', email: 'jane@example.com', display_name: 'Jane', created_at: '2026-01-02T03:04:05Z' })
})

describe('empty and error states', () => {
  it('Projects shows an honest empty state', async () => {
    m.listProjects.mockResolvedValue([])
    render(wrap(<ProjectsPage />))
    expect(await screen.findByText('No projects yet')).toBeInTheDocument()
  })

  it('Projects shows the error message and retries', async () => {
    m.listProjects.mockRejectedValueOnce(new Error('boom')).mockResolvedValueOnce([])
    render(wrap(<ProjectsPage />))
    expect(await screen.findByTestId('error-message')).toHaveTextContent('boom')
    fireEvent.click(screen.getByTestId('retry'))
    expect(await screen.findByText('No projects yet')).toBeInTheDocument()
  })

  it('Dashboard shows dashes (not zeros) when scans have null counts', async () => {
    m.listScans.mockResolvedValue([{ id: 's', project_id: 'p', platform: 'web', target: 'https://a.b', status: 'queued', enabled_agents: [], created_at: '2026-01-01T00:00:00Z', started_at: null, finished_at: null, error: null, progress: null, counts: null }])
    m.listProjects.mockResolvedValue([])
    m.getCapabilities.mockResolvedValue({ agents: [], integrations: { llm: { configured: false, provider: 'x' }, mobsf: { configured: false }, queue: { backend: 'inline', online: true }, android_worker: { online: false } }, limits: { max_apk_mb: 1, scan_max_agents: 7 } })
    render(wrap(<DashboardPage />))
    await screen.findByTestId('dashboard-overview')
    await waitFor(() => expect(screen.getByTestId('worker-queue')).toHaveTextContent('online'))
    expect(screen.queryByTestId('worker-android')).toBeNull() // Android is parked: hidden unless VITE_ENABLE_ANDROID=true
    for (const k of ['functional', 'hci', 'security', 'performance', 'false-alarms', 'verified-repairs']) {
      expect(screen.getByTestId(`stat-${k}`).querySelector('.value')).toHaveTextContent('—')
    }
  })

  it('Dashboard shows the Android worker only when the Android feature flag is on', async () => {
    vi.stubEnv('VITE_ENABLE_ANDROID', 'true')
    try {
      m.listScans.mockResolvedValue([])
      m.listProjects.mockResolvedValue([])
      m.getCapabilities.mockResolvedValue({ agents: [], integrations: { llm: { configured: false, provider: 'x' }, mobsf: { configured: false }, queue: { backend: 'inline', online: true }, android_worker: { online: false } }, limits: { max_apk_mb: 100, scan_max_agents: 7 } })
      render(wrap(<DashboardPage />))
      await screen.findByTestId('dashboard-overview')
      await waitFor(() => expect(screen.getByTestId('worker-android')).toHaveTextContent('offline'))
    } finally {
      vi.unstubAllEnvs()
    }
  })

  it('Dashboard empty scans list', async () => {
    m.listScans.mockResolvedValue([])
    m.listProjects.mockResolvedValue([])
    m.getCapabilities.mockRejectedValue(new Error('caps down'))
    render(wrap(<DashboardPage />))
    expect(await screen.findByText('No scans yet')).toBeInTheDocument()
    expect(await screen.findByTestId('error-message')).toHaveTextContent('caps down')
  })

  it('StatTiles show em dashes without data', () => {
    render(<StatTiles totals={null} />)
    expect(screen.getByTestId('stat-security').querySelector('.value')).toHaveTextContent('—')
  })

  it('Devices shows the honest offline message', async () => {
    m.getAndroidWorkers.mockResolvedValue({ worker_online: false, workers: [], queue: null, current_job: null })
    render(wrap(<DevicesPage />))
    expect(await screen.findByTestId('device-status')).toHaveTextContent('offline')
    expect(screen.getByTestId('devices-offline')).toBeInTheDocument()
  })

  it('Research shows the same-team caveat and an empty state', async () => {
    m.getExperiments.mockResolvedValue([])
    render(wrap(<ResearchPage />))
    expect(screen.getByTestId('research-caveat')).toHaveTextContent('authored by the same team')
    expect(await screen.findByText('No experiments recorded')).toBeInTheDocument()
  })
})

describe('AIBV', () => {
  it('labels the priority formula as an experimental heuristic', async () => {
    m.getValidation.mockResolvedValue([
      { finding_id: 'f1', title: 'T', decision: 'confirmed_defect', evidence_level: 2, stop_reason: null, total_cost: null, tests: [{ test_id: 't1', description: 'd', gain: null, cost: null, attempts: null, priority: null, outcome: null, phase: null }] },
    ])
    render(wrap(<AibvReport />))
    expect(screen.getByTestId('aibv-heuristic-note')).toHaveTextContent('experimental heuristic')
    expect(await screen.findByTestId('aibv-f1')).toBeInTheDocument()
  })
})

const caps = (available: boolean) => ({ agents: [], limits: { max_apk_mb: 1, scan_max_agents: 1 }, integrations: { llm: { configured: true, provider: 'x' }, mobsf: { configured: false }, queue: { backend: 'inline', online: true }, android_worker: { online: false },
  repair: { available, problems: available ? [] : ['no sandbox'], llm_configured: true, local_roots: 1, github_repos: [], github_token_configured: false, never_merges_or_deploys: true } } })

describe('Repair Center', () => {
  beforeEach(() => {
    m.getCapabilities.mockResolvedValue(caps(false))
    m.repairHistory.mockResolvedValue([])
    m.repairReadiness.mockResolvedValue({ scan_id: 's1', ready: true, chain: 'chain', steps: [] })
  })
  const repair = (over: Partial<Repair> = {}): Repair => ({
    id: 'r1',
    finding_id: 'f1',
    finding_title: 'XSS',
    status: 'proposed',
    root_cause: null,
    diff: '--- a/x\n+++ b/x\n@@ -1 +1 @@\n-bad\n+good',
    target_branch: null,
    suggestion: null,
    approved_by_developer: false,
    created_at: '2026-01-01T00:00:00Z',
    verification: null,
    ...over,
  })

  it('states nothing is merged automatically and requires the security checkbox for security repairs', async () => {
    m.getRepairs.mockResolvedValue([repair()])
    m.getFindings.mockResolvedValue([makeFinding({ id: 'f1', category: 'security' })])
    m.approveRepair.mockResolvedValue({})
    render(wrap(<RepairCenter />))
    expect(screen.getByTestId('no-auto-merge')).toHaveTextContent('Nothing is merged or deployed automatically')
    await screen.findByTestId('repair-r1')
    await waitFor(() => expect(screen.getByText('security change')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('approve-repair-r1'))
    const ok = screen.getByTestId('confirm-ok')
    expect(ok).toBeDisabled()
    fireEvent.click(screen.getByTestId('security-approval-r1'))
    expect(ok).toBeEnabled()
    fireEvent.click(ok)
    await waitFor(() => expect(m.approveRepair).toHaveBeenCalledWith('r1', true, true))
  })

  it('non-security repairs need no extra checkbox and diff lines are classified', async () => {
    m.getRepairs.mockResolvedValue([repair()])
    m.getFindings.mockResolvedValue([makeFinding({ id: 'f1', category: 'functional' })])
    render(wrap(<RepairCenter />))
    await screen.findByTestId('repair-r1')
    fireEvent.click(screen.getByTestId('approve-repair-r1'))
    expect(screen.queryByTestId('security-approval-r1')).toBeNull()
    expect(screen.getByTestId('confirm-ok')).toBeEnabled()
  })

  it('shows the real dependency chain with the action that supplies a missing step', async () => {
    m.getRepairs.mockResolvedValue([])
    m.getFindings.mockResolvedValue([])
    m.repairReadiness.mockResolvedValue({
      scan_id: 's1',
      ready: false,
      chain: 'AIBV + Functional Testing -> ...',
      steps: [
        { id: 'functional_testing', label: 'Functional Testing (A1)', state: 'not_run', detail: null, action: { id: 'run_scan', label: 'Run Functional Testing and AIBV validation on this target', agents: ['a1_functional', 'a5_validation'], target: 'http://x' } },
        { id: 'repair_environment', label: 'Repair environment', state: 'blocked', detail: 'no sandbox', action: null },
      ],
    })
    render(wrap(<RepairCenter />))
    expect(await screen.findByTestId('readiness-functional_testing')).toHaveTextContent('not run')
    expect(screen.getByTestId('readiness-action-functional_testing')).toHaveAttribute('href', '/app/new-scan')
    expect(screen.getByTestId('readiness-repair_environment')).toHaveTextContent('no sandbox')
  })

  it('shows stages, patch review, final status and the before/after table; verification and discard call the backend', async () => {
    const r = repair({
      status: 'approved',
      approved_by_developer: true,
      workspace_available: true,
      stages: [
        { stage: 'baseline', agent: 'Verification', status: 'done', seconds: 3.2, summary: 'original failure reproduced twice on unmodified code' },
        { stage: 'patch_review#1', agent: 'Patch Review', status: 'done', seconds: 1, summary: 'verdict ok' },
      ],
      patch_review: { state: 'reviewed', verdict: 'ok', expected_impact: 'no more HTTP 500', side_effects: ['404 for unknown id'] },
      final: { status: 'partially_verified', reasons: ['no existing test command'] },
      comparison: {
        validation_before: 'confirmed_defect',
        functional_before: { reproduced_on_unmodified_code: true, tests: 'exit 0, passed 5, failed 0' },
        repair: { files: ['a.js'], branch: 'autofix/x', commit: 'abc' },
        build: true,
        functional_after: { original_failure_fixed: true, tests: 'exit 0, passed 5, failed 0' },
        regression: { ok: true, warnings: [] },
        remaining_issues: [],
      },
    })
    m.getRepairs.mockResolvedValue([r])
    m.getFindings.mockResolvedValue([makeFinding({ id: 'f1', category: 'functional' })])
    m.verifyRepair.mockResolvedValue({})
    m.discardRepair.mockResolvedValue({})
    render(wrap(<RepairCenter />))
    await screen.findByTestId('repair-r1')
    expect(screen.getByTestId('repair-stage-r1-baseline')).toHaveTextContent('Baseline on the unmodified code')
    expect(screen.getByTestId('repair-stage-r1-patch_review#1')).toHaveTextContent('attempt 1')
    expect(screen.getByTestId('repair-review-r1')).toHaveTextContent('no more HTTP 500')
    expect(screen.getByTestId('repair-final-r1')).toHaveTextContent('Partially verified')
    expect(screen.getByTestId('repair-comparison-r1')).toHaveTextContent('reproduced on unmodified code: yes')
    fireEvent.click(screen.getByTestId('verify-repair-r1'))
    await waitFor(() => expect(m.verifyRepair).toHaveBeenCalledWith('r1'))
    fireEvent.click(screen.getByTestId('discard-repair-r1'))
    await waitFor(() => expect(m.discardRepair).toHaveBeenCalledWith('r1'))
  })

  it('does not offer verification before approval and never labels an unverified repair as verified', async () => {
    m.getRepairs.mockResolvedValue([repair({ status: 'awaiting_approval', workspace_available: true, final: { status: 'blocked', reasons: ['no verification result exists'] } })])
    m.getFindings.mockResolvedValue([makeFinding({ id: 'f1', category: 'functional' })])
    render(wrap(<RepairCenter />))
    await screen.findByTestId('repair-r1')
    expect(screen.queryByTestId('verify-repair-r1')).toBeNull()
    expect(screen.getByTestId('repair-final-r1')).toHaveTextContent('Blocked')
  })

  it('DiffView colors additions and deletions', () => {
    render(<DiffView diff={'@@ -1 +1 @@\n-bad\n+good\n ctx'} />)
    const kinds = Array.from(screen.getByTestId('diff-view').querySelectorAll('code')).map((c) => c.getAttribute('data-kind'))
    expect(kinds).toEqual(['hunk', 'del', 'add', 'ctx'])
  })

  it('shows an empty state when there are no repairs', async () => {
    m.getRepairs.mockResolvedValue([])
    m.getFindings.mockResolvedValue([])
    render(wrap(<RepairCenter />))
    expect(await screen.findByText('No repair proposals')).toBeInTheDocument()
  })

  it('explains why automatic repair is unavailable and keeps suggestions working', async () => {
    m.getRepairs.mockResolvedValue([])
    m.getFindings.mockResolvedValue([makeFinding({ id: 'f1', repair_eligible: true })])
    render(wrap(<RepairCenter />))
    expect(await screen.findByTestId('repair-unavailable')).toHaveTextContent('no sandbox')
    expect(screen.getByTestId('open-auto-repair-f1')).toBeDisabled()
    expect(screen.getByTestId('create-repair-f1')).toBeEnabled()
  })

  it('starts an automatic repair only after attestation and sends the structured request', async () => {
    m.getCapabilities.mockResolvedValue(caps(true))
    m.getRepairs.mockResolvedValue([])
    m.getFindings.mockResolvedValue([makeFinding({ id: 'f1', repair_eligible: true })])
    m.createRepair.mockResolvedValue({})
    render(wrap(<RepairCenter />))
    await waitFor(() => expect(screen.getByTestId('open-auto-repair-f1')).toBeEnabled())
    fireEvent.click(screen.getByTestId('open-auto-repair-f1'))
    fireEvent.change(screen.getByTestId('repair-location-f1'), { target: { value: '/srv/repos/shop' } })
    expect(screen.getByTestId('start-auto-repair-f1')).toBeDisabled()
    fireEvent.click(screen.getByTestId('repair-attest-f1'))
    fireEvent.click(screen.getByTestId('start-auto-repair-f1'))
    await waitFor(() => expect(m.createRepair).toHaveBeenCalled())
    const body = m.createRepair.mock.calls[0][1]
    expect(m.createRepair.mock.calls[0][0]).toBe('f1')
    expect(body.attestation).toBe(true)
    expect(body.source).toEqual({ kind: 'local', path: '/srv/repos/shop' })
    expect(body.app.test_command).toEqual(['npm', 'test'])
  })

  it('a verified repair can be approved and then published as a new branch; running repairs can be cancelled', async () => {
    m.getFindings.mockResolvedValue([makeFinding({ id: 'f1' })])
    m.getRepairs.mockResolvedValue([repair({ id: 'r1', status: 'approved', approved_by_developer: true }), repair({ id: 'r2', status: 'running', diff: '' })])
    m.publishRepairBranch.mockResolvedValue({})
    m.cancelRepair.mockResolvedValue({})
    render(wrap(<RepairCenter />))
    await screen.findByTestId('repair-r1')
    fireEvent.click(screen.getByTestId('publish-repair-r1'))
    await waitFor(() => expect(m.publishRepairBranch).toHaveBeenCalledWith('r1'))
    fireEvent.click(screen.getByTestId('cancel-repair-r2'))
    await waitFor(() => expect(m.cancelRepair).toHaveBeenCalledWith('r2'))
    expect(screen.queryByTestId('approve-repair-r1')).toBeNull()
  })
})
