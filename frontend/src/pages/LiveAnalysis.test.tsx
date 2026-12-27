import { render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { makeScan } from '../test/fixtures'
import type { AgentProgress, Scan } from '../types/api'

const getScan = vi.fn()
const getEvents = vi.fn()
const cancelScan = vi.fn()

vi.mock('../lib/api', async (orig) => {
  const actual = await orig<typeof import('../lib/api')>()
  return { ...actual, api: { getScan: (...a: unknown[]) => getScan(...a), getEvents: (...a: unknown[]) => getEvents(...a), cancelScan: (...a: unknown[]) => cancelScan(...a) } }
})

import { LivePage } from './LiveAnalysis'

const p = (agent_id: string, state: AgentProgress['state'], over: Partial<AgentProgress> = {}): AgentProgress => ({
  agent_id,
  state,
  started_at: null,
  finished_at: null,
  duration_seconds: null,
  findings_count: null,
  detail: null,
  ...over,
})

function renderLive() {
  return render(
    <MemoryRouter initialEntries={['/app/scans/s1/live']}>
      <Routes>
        <Route path="/app/scans/:id/live" element={<LivePage />} />
      </Routes>
    </MemoryRouter>,
  )
}

const scanWith = (status: Scan['status'], agents: AgentProgress[], enabled?: string[]) =>
  makeScan({ status, enabled_agents: enabled ?? agents.map((a) => a.agent_id), progress: { agents, current_step: null } })

beforeEach(() => {
  getScan.mockReset()
  getEvents.mockReset()
  cancelScan.mockReset()
  getEvents.mockResolvedValue([])
})

describe('Live Analysis', () => {
  it('renders every agent state from the API and no invented numbers', async () => {
    getScan.mockResolvedValue(
      scanWith('completed', [
        p('a1_functional', 'completed', { duration_seconds: 4.2, findings_count: 3 }),
        p('a2_hci', 'running'),
        p('a3_security', 'queued'),
        p('a4_performance', 'failed', { detail: 'timeout' }),
        p('a5_validation', 'skipped'),
        p('a6_repair', 'unavailable', { detail: 'no repository' }),
      ]),
    )
    renderLive()
    await screen.findByTestId('agent-card-a1_functional')
    const state = (id: string) => screen.getByTestId(`agent-card-${id}`).getAttribute('data-state')
    expect(state('a1_functional')).toBe('completed')
    expect(state('a2_hci')).toBe('running')
    expect(state('a3_security')).toBe('queued')
    expect(state('a4_performance')).toBe('failed')
    expect(state('a5_validation')).toBe('skipped')
    expect(state('a6_repair')).toBe('unavailable')
    expect(screen.getByTestId('agent-findings-a1_functional')).toHaveTextContent('3')
    // null counts / durations render nothing
    expect(screen.queryByTestId('agent-findings-a2_hci')).toBeNull()
    expect(screen.queryByTestId('agent-duration-a2_hci')).toBeNull()
    expect(screen.getByTestId('agent-detail-a6_repair')).toHaveTextContent('no repository')
    expect(screen.getByTestId('progress-label')).toHaveTextContent('4 of 6 agents finished')
  })

  it('shows reports link once the scan has finished and no cancel button', async () => {
    getScan.mockResolvedValue(scanWith('completed', [p('a1_functional', 'completed')]))
    renderLive()
    expect(await screen.findByTestId('open-reports')).toHaveAttribute('href', '/app/scans/s1/functional')
    expect(screen.queryByTestId('cancel-scan')).toBeNull()
  })

  it('offers cancel while running and lists events', async () => {
    getScan.mockResolvedValue(scanWith('running', [p('a1_functional', 'running')]))
    getEvents.mockResolvedValue([{ seq: 1, ts: '2026-01-01T00:00:00Z', agent_id: 'a1_functional', type: 'info', message: 'opened page' }])
    renderLive()
    expect(await screen.findByTestId('cancel-scan')).toBeInTheDocument()
    expect(await screen.findByTestId('event-1')).toHaveTextContent('opened page')
    expect(screen.queryByTestId('open-reports')).toBeNull()
  })

  it('shows a skeleton while loading then an error with retry on failure', async () => {
    getScan.mockRejectedValue(new Error('Scan service down'))
    renderLive()
    expect(screen.getByTestId('skeleton')).toBeInTheDocument()
    expect(await screen.findByTestId('error-message')).toHaveTextContent('Scan service down')
    expect(screen.getByTestId('retry')).toBeInTheDocument()
  })

  it('shows a calm empty message when no events were recorded', async () => {
    getScan.mockResolvedValue(scanWith('failed', [p('a1_functional', 'failed')]))
    renderLive()
    await waitFor(() => expect(screen.getByTestId('events-empty')).toHaveTextContent('No events'))
  })
})
